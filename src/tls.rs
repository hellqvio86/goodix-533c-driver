//! Pure-Rust TLS 1.2 PSK server (`TLS_PSK_WITH_AES_128_CBC_SHA256`, RFC 5487 / RFC 5246)
//! for Goodix `27c6:533c` (`GM168SEC_APP_13016`) over USB. Zero OpenSSL / C crypto dependencies.
//!
//! Security note: Goodix factory sensors ship with an all-zero 32-byte PSK (`DEFAULT_PSK`).
//! Checking the PSK SHA-256 hash verifies the sensor uses the expected factory key, but does
//! NOT authenticate the USB peer against an active attacker who knows the public all-zero key.

use std::error::Error;
use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::Aes128;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::protocol::{
    self, ProtocolError, CMD_REQUEST_TLS_CONNECTION, FLAGS_TLS_HANDSHAKE, USB_CHUNK_SIZE,
};
use crate::usb::UsbError;

type HmacSha256 = Hmac<Sha256>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

/// Default all-zero 32-byte PSK provisioned on Goodix `27c6:533c` devices.
pub const DEFAULT_PSK: [u8; 32] = [0u8; 32];

/// SHA-256 of `DEFAULT_PSK`, returned by `preset_psk_read(0xbb020001, 32, 0)`.
pub const DEFAULT_PSK_SHA256: [u8; 32] = [
    0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77, 0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f, 0x8e, 0x20,
    0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3, 0x90, 0x2a, 0x59, 0x1d, 0x0d, 0x5f, 0x29, 0x25,
];

const TLS_VERSION_1_0: [u8; 2] = [0x03, 0x01];
const TLS_VERSION_1_2: [u8; 2] = [0x03, 0x03];
const CIPHER_PSK_AES128_CBC_SHA256: [u8; 2] = [0x00, 0xae];

/// RFC 5246 §6.2.3 maximum encrypted TLS record payload length (16 KiB + 2 KiB overhead).
const MAX_TLS_RECORD_LEN: usize = 16 * 1024 + 2048;

const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const HS_FINISHED: u8 = 20;

const MAC_LEN: usize = 32;
const BLOCK_LEN: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Brief settle delay after sending Server Finished before issuing capture commands.
const POST_FINISHED_SETTLE_DELAY: Duration = Duration::from_millis(10);

#[derive(Debug)]
pub enum TlsError {
    Usb(UsbError),
    Handshake(String),
    RecordAuthFailed,
    Decrypt(String),
    SessionPoisoned,
    PskMismatch { actual_sha256: Vec<u8> },
    Io(io::Error),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usb(err) => write!(f, "USB error during TLS: {err}"),
            Self::Handshake(msg) => write!(f, "TLS-PSK handshake failed: {msg}"),
            Self::RecordAuthFailed => write!(f, "TLS record authentication failed"),
            Self::Decrypt(msg) => write!(f, "TLS record decryption failed: {msg}"),
            Self::SessionPoisoned => {
                write!(f, "TLS session is poisoned and must be re-established")
            }
            Self::PskMismatch { actual_sha256 } => {
                let hex: String = actual_sha256.iter().map(|b| format!("{b:02x}")).collect();
                write!(
                    f,
                    "device PSK SHA-256 ({hex}) does not match the factory all-zero PSK; \
                     non-default PSK provisioning is not enabled for safety"
                )
            }
            Self::Io(err) => write!(f, "TLS I/O error: {err}"),
        }
    }
}

impl Error for TlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Usb(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<UsbError> for TlsError {
    fn from(value: UsbError) -> Self {
        Self::Usb(value)
    }
}

impl From<io::Error> for TlsError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Active TLS 1.2 `PSK-AES128-CBC-SHA256` server session. Keys are zeroized on drop.
#[derive(ZeroizeOnDrop)]
pub struct GoodixTlsSession {
    client_mac_key: [u8; 32],
    client_enc_key: [u8; 16],
    client_seq: u64,
    #[zeroize(skip)]
    rx_buf: Vec<u8>,
    #[zeroize(skip)]
    poisoned: bool,
}

/// Verify that the sensor's stored PSK SHA-256 matches `DEFAULT_PSK_SHA256`.
pub fn verify_default_psk<T: crate::usb::GoodixTransport + ?Sized>(
    usb: &T,
) -> Result<(), TlsError> {
    let raw = usb.preset_psk_read(0xbb02_0001, Some(32), Some(0))?;
    // Response layout: [status(1), flags(4), len(4), sha256(32)] = 41 bytes
    if raw.len() < 41 || raw[0] != 0x00 {
        return Err(TlsError::PskMismatch { actual_sha256: raw });
    }
    let hash = &raw[9..41];
    if hash != DEFAULT_PSK_SHA256 {
        return Err(TlsError::PskMismatch {
            actual_sha256: hash.to_vec(),
        });
    }
    Ok(())
}

impl GoodixTlsSession {
    /// Perform the Goodix TLS-PSK handshake over `usb` (MCU is TLS client, host is TLS server).
    pub fn connect<T: crate::usb::GoodixTransport + ?Sized>(
        usb: &T,
        mut psk: [u8; 32],
    ) -> Result<Self, TlsError> {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;

        // 1. Tell MCU to initiate TLS connection (0xd0), verify ACK, then read ClientHello in 0xb0 pack.
        let pkt = protocol::encode_mcu_usb_packet(CMD_REQUEST_TLS_CONNECTION, &[0x00, 0x00], true)
            .map_err(UsbError::Protocol)?;
        usb.write_raw(&pkt)?;
        let ack_msg = usb.read_mcu_message(true)?;
        protocol::verify_ack_message(&ack_msg, CMD_REQUEST_TLS_CONNECTION)
            .map_err(UsbError::Protocol)?;

        let mut rx_buf = Vec::new();
        read_tls_usb_pack(usb, &mut rx_buf, deadline)?;

        // 2. Parse ClientHello and send ServerHello + ServerHelloDone.
        let mut hs = ServerHandshake::new(psk)?;
        psk.zeroize();
        let (rec_type, ch_record) = next_record_from_usb(usb, &mut rx_buf, true, deadline)?;
        if rec_type != RECORD_HANDSHAKE {
            return Err(TlsError::Handshake(format!(
                "expected Handshake record (22) for ClientHello, got {rec_type}"
            )));
        }
        let server_flight_1 = hs.handle_client_hello(&ch_record)?;
        send_tls_usb_pack(usb, &server_flight_1)?;

        // 3. Receive ClientKeyExchange -> ChangeCipherSpec -> encrypted Finished.
        let server_flight_2 = loop {
            let (rtype, payload) = next_record_from_usb(usb, &mut rx_buf, false, deadline)?;
            match (hs.state, rtype) {
                (HandshakeState::AwaitClientKeyExchange, RECORD_HANDSHAKE) => {
                    hs.handle_client_key_exchange(&payload)?;
                }
                (HandshakeState::AwaitChangeCipherSpec, RECORD_CHANGE_CIPHER_SPEC) => {
                    hs.handle_change_cipher_spec(&payload)?;
                }
                (HandshakeState::AwaitClientFinished, RECORD_HANDSHAKE) => {
                    break hs.handle_client_finished(&payload)?;
                }
                (_, RECORD_ALERT) => {
                    return Err(TlsError::Handshake(format!(
                        "MCU sent TLS alert: {payload:02x?}"
                    )));
                }
                (state, other) => {
                    return Err(TlsError::Handshake(format!(
                        "unexpected TLS record type {other} in state {state:?}"
                    )));
                }
            }
        };

        // 4. Send Server ChangeCipherSpec + encrypted Finished.
        send_tls_usb_pack(usb, &server_flight_2)?;
        std::thread::sleep(POST_FINISHED_SETTLE_DELAY);

        hs.into_session(rx_buf)
    }

    /// Returns `true` if a data-phase error has poisoned this session.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Return the negotiated TLS version and cipher name derived from protocol constants.
    pub fn cipher_info(&self) -> String {
        let ver = match TLS_VERSION_1_2 {
            [0x03, 0x03] => "TLSv1.2",
            _ => "TLSv1.x",
        };
        let cipher = match CIPHER_PSK_AES128_CBC_SHA256 {
            [0x00, 0xae] => "PSK-AES128-CBC-SHA256",
            _ => "UNKNOWN",
        };
        format!("{ver} / {cipher}")
    }

    /// Decrypt one self-contained TLS Application Data frame from a `0xb2` USB payload.
    ///
    /// Never buffers partial records across calls and never returns `Ok(empty)`. Any framing,
    /// record-type, or authentication error marks the session as `poisoned` so the caller must
    /// re-establish the TLS session before capturing again.
    pub fn decrypt_frame(&mut self, payload: &[u8]) -> Result<Vec<u8>, TlsError> {
        if self.poisoned {
            return Err(TlsError::SessionPoisoned);
        }
        self.rx_buf.clear();

        let mut frame_buf = payload.to_vec();
        let (rec_type, rec_payload) = match take_tls_record(&mut frame_buf, false) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                self.poisoned = true;
                return Err(TlsError::Decrypt(
                    "incomplete TLS record in data frame".into(),
                ));
            }
            Err(err) => {
                self.poisoned = true;
                return Err(err);
            }
        };

        if !frame_buf.is_empty() {
            self.poisoned = true;
            return Err(TlsError::Decrypt(format!(
                "unexpected {} trailing bytes after TLS data record",
                frame_buf.len()
            )));
        }
        if rec_type != RECORD_APPLICATION_DATA {
            self.poisoned = true;
            return Err(TlsError::Decrypt(format!(
                "unexpected TLS record type {rec_type} during data phase"
            )));
        }

        let mut plain = match decrypt_tls_record(
            &self.client_enc_key,
            &self.client_mac_key,
            self.client_seq,
            RECORD_APPLICATION_DATA,
            &rec_payload,
        ) {
            Ok(p) => p,
            Err(err) => {
                self.poisoned = true;
                return Err(err);
            }
        };
        // Advance sequence number strictly after authenticated decryption succeeds.
        self.client_seq = match self.client_seq.checked_add(1) {
            Some(next) => next,
            None => {
                plain.zeroize();
                self.poisoned = true;
                return Err(TlsError::Decrypt("TLS sequence number overflow".into()));
            }
        };
        Ok(plain)
    }

    /// Feed one or more encrypted TLS Application Data records from the MCU and decrypt all plaintext bytes.
    ///
    /// Incomplete records are buffered until more bytes arrive (`Ok(vec![])`). Any framing,
    /// alert, record-type, authentication, or sequence-number error clears the receive buffer and
    /// marks the session as `poisoned` (`TlsError::SessionPoisoned` on all subsequent calls).
    pub fn decrypt_record(&mut self, record: &[u8]) -> Result<Vec<u8>, TlsError> {
        if self.poisoned {
            return Err(TlsError::SessionPoisoned);
        }
        if self.rx_buf.len().saturating_add(record.len()) > MAX_TLS_RECORD_LEN * 4 {
            self.rx_buf.clear();
            self.poisoned = true;
            return Err(TlsError::Decrypt(
                "TLS receive buffer exceeded limit".into(),
            ));
        }
        self.rx_buf.extend_from_slice(record);
        let mut out = Zeroizing::new(Vec::new());
        loop {
            let next = match take_tls_record(&mut self.rx_buf, false) {
                Ok(Some(v)) => v,
                Ok(None) => break,
                Err(err) => {
                    self.rx_buf.clear();
                    self.poisoned = true;
                    return Err(err);
                }
            };
            let (rec_type, payload) = next;
            match rec_type {
                RECORD_APPLICATION_DATA => {
                    let mut plain = match decrypt_tls_record(
                        &self.client_enc_key,
                        &self.client_mac_key,
                        self.client_seq,
                        RECORD_APPLICATION_DATA,
                        &payload,
                    ) {
                        Ok(p) => p,
                        Err(err) => {
                            self.rx_buf.clear();
                            self.poisoned = true;
                            return Err(err);
                        }
                    };
                    // Advance sequence number strictly after authenticated decryption succeeds.
                    self.client_seq = match self.client_seq.checked_add(1) {
                        Some(next) => next,
                        None => {
                            plain.zeroize();
                            self.rx_buf.clear();
                            self.poisoned = true;
                            return Err(TlsError::Decrypt("TLS sequence number overflow".into()));
                        }
                    };
                    out.extend_from_slice(&plain);
                    plain.zeroize();
                }
                RECORD_ALERT => {
                    self.rx_buf.clear();
                    self.poisoned = true;
                    return Err(TlsError::Decrypt(format!(
                        "received TLS alert during data phase: {payload:02x?}"
                    )));
                }
                other => {
                    self.rx_buf.clear();
                    self.poisoned = true;
                    return Err(TlsError::Decrypt(format!(
                        "unexpected TLS record type {other} during data phase"
                    )));
                }
            }
        }
        Ok(std::mem::take(&mut *out))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeState {
    AwaitClientHello,
    AwaitClientKeyExchange,
    AwaitChangeCipherSpec,
    AwaitClientFinished,
    Established,
}

#[derive(ZeroizeOnDrop)]
struct DerivedKeys {
    master_secret: [u8; 48],
    client_mac_key: [u8; 32],
    server_mac_key: [u8; 32],
    client_enc_key: [u8; 16],
    server_enc_key: [u8; 16],
}

/// Sans-I/O TLS 1.2 `PSK-AES128-CBC-SHA256` server handshake state machine.
/// All secret material is zeroized on drop.
#[derive(ZeroizeOnDrop)]
struct ServerHandshake {
    #[zeroize(skip)]
    state: HandshakeState,
    psk: [u8; 32],
    client_random: [u8; 32],
    server_random: [u8; 32],
    #[zeroize(skip)]
    transcript: Sha256,
    keys: Option<DerivedKeys>,
    client_seq: u64,
    server_seq: u64,
}

impl ServerHandshake {
    fn new(psk: [u8; 32]) -> Result<Self, TlsError> {
        let mut server_random = [0u8; 32];
        getrandom::fill(&mut server_random)
            .map_err(|e| TlsError::Handshake(format!("RNG failed: {e}")))?;
        Ok(Self {
            state: HandshakeState::AwaitClientHello,
            psk,
            client_random: [0u8; 32],
            server_random,
            transcript: Sha256::new(),
            keys: None,
            client_seq: 0,
            server_seq: 0,
        })
    }

    fn handle_client_hello(&mut self, record_payload: &[u8]) -> Result<Vec<u8>, TlsError> {
        if self.state != HandshakeState::AwaitClientHello {
            return Err(TlsError::Handshake("unexpected ClientHello".into()));
        }
        let (msg_type, body, raw_msg) = parse_handshake_msg(record_payload)?;
        if msg_type != HS_CLIENT_HELLO {
            return Err(TlsError::Handshake(format!(
                "expected ClientHello (1), got {msg_type}"
            )));
        }
        // ClientHello: version(2) | random(32) | sid_len(1) | sid | cs_len(2) | cs | comp_len(1) | comp | [ext_len(2) | exts]
        if body.len() < 35 {
            return Err(TlsError::Handshake("ClientHello too short".into()));
        }
        if body[0..2] != TLS_VERSION_1_2 {
            return Err(TlsError::Handshake(format!(
                "unsupported ClientHello version {:02x}{:02x}",
                body[0], body[1]
            )));
        }
        self.client_random.copy_from_slice(&body[2..34]);
        let sid_len = body[34] as usize;
        if sid_len > 32 {
            return Err(TlsError::Handshake(
                "ClientHello session_id_len > 32".into(),
            ));
        }
        let cs_offset = 35 + sid_len;
        if body.len() < cs_offset + 2 {
            return Err(TlsError::Handshake(
                "ClientHello missing cipher suites".into(),
            ));
        }
        let cs_len = u16::from_be_bytes([body[cs_offset], body[cs_offset + 1]]) as usize;
        if cs_len == 0 || !cs_len.is_multiple_of(2) || body.len() < cs_offset + 2 + cs_len {
            return Err(TlsError::Handshake(
                "malformed ClientHello cipher suites".into(),
            ));
        }
        let offered = &body[cs_offset + 2..cs_offset + 2 + cs_len];
        if !offered
            .as_chunks::<2>()
            .0
            .contains(&CIPHER_PSK_AES128_CBC_SHA256)
        {
            return Err(TlsError::Handshake(
                "client did not offer TLS_PSK_WITH_AES_128_CBC_SHA256 (0x00ae)".into(),
            ));
        }

        // Validate compression methods (must include null compression 0x00)
        let comp_offset = cs_offset + 2 + cs_len;
        if body.len() < comp_offset + 1 {
            return Err(TlsError::Handshake(
                "ClientHello missing compression methods".into(),
            ));
        }
        let comp_len = body[comp_offset] as usize;
        if comp_len == 0 || body.len() < comp_offset + 1 + comp_len {
            return Err(TlsError::Handshake(
                "malformed ClientHello compression methods".into(),
            ));
        }
        let comp_methods = &body[comp_offset + 1..comp_offset + 1 + comp_len];
        if !comp_methods.contains(&0x00) {
            return Err(TlsError::Handshake(
                "ClientHello does not offer null compression".into(),
            ));
        }

        // Validate optional extensions vector boundaries strictly
        let ext_offset = comp_offset + 1 + comp_len;
        if ext_offset != body.len() {
            if body.len() < ext_offset + 2 {
                return Err(TlsError::Handshake(
                    "truncated ClientHello extensions".into(),
                ));
            }
            let ext_total = u16::from_be_bytes([body[ext_offset], body[ext_offset + 1]]) as usize;
            if body.len() != ext_offset + 2 + ext_total {
                return Err(TlsError::Handshake(
                    "malformed ClientHello extensions length".into(),
                ));
            }
            let mut pos = ext_offset + 2;
            let end = pos + ext_total;
            let mut seen_ext_types = Vec::new();
            while pos < end {
                if pos + 4 > end {
                    return Err(TlsError::Handshake(
                        "truncated ClientHello extension header".into(),
                    ));
                }
                let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
                if seen_ext_types.contains(&ext_type) {
                    return Err(TlsError::Handshake(format!(
                        "duplicate ClientHello extension type {ext_type:#06x}"
                    )));
                }
                seen_ext_types.push(ext_type);
                let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                pos += 4;
                if pos + elen > end {
                    return Err(TlsError::Handshake(
                        "truncated ClientHello extension data".into(),
                    ));
                }
                pos += elen;
            }
        }

        self.transcript.update(raw_msg);

        // Build ServerHello (no extensions negotiated) + ServerHelloDone
        let mut sh_body = Vec::with_capacity(38);
        sh_body.extend_from_slice(&TLS_VERSION_1_2);
        sh_body.extend_from_slice(&self.server_random);
        sh_body.push(0x00); // empty session ID
        sh_body.extend_from_slice(&CIPHER_PSK_AES128_CBC_SHA256);
        sh_body.push(0x00); // null compression
        let sh_msg = wrap_handshake_msg(HS_SERVER_HELLO, &sh_body);
        let shd_msg = wrap_handshake_msg(HS_SERVER_HELLO_DONE, &[]);

        self.transcript.update(&sh_msg);
        self.transcript.update(&shd_msg);
        self.state = HandshakeState::AwaitClientKeyExchange;

        let mut flight = Vec::new();
        flight.extend_from_slice(&wrap_tls_record(RECORD_HANDSHAKE, &sh_msg)?);
        flight.extend_from_slice(&wrap_tls_record(RECORD_HANDSHAKE, &shd_msg)?);
        Ok(flight)
    }

    fn handle_client_key_exchange(&mut self, record_payload: &[u8]) -> Result<(), TlsError> {
        if self.state != HandshakeState::AwaitClientKeyExchange {
            return Err(TlsError::Handshake("unexpected ClientKeyExchange".into()));
        }
        let (msg_type, body, raw_msg) = parse_handshake_msg(record_payload)?;
        if msg_type != HS_CLIENT_KEY_EXCHANGE {
            return Err(TlsError::Handshake(format!(
                "expected ClientKeyExchange (16), got {msg_type}"
            )));
        }
        if body.len() < 2 {
            return Err(TlsError::Handshake("ClientKeyExchange too short".into()));
        }
        let id_len = u16::from_be_bytes([body[0], body[1]]) as usize;
        if body.len() != 2 + id_len {
            return Err(TlsError::Handshake(
                "malformed PSK identity in ClientKeyExchange".into(),
            ));
        }

        self.transcript.update(raw_msg);
        self.derive_keys()?;
        self.state = HandshakeState::AwaitChangeCipherSpec;
        Ok(())
    }

    fn handle_change_cipher_spec(&mut self, payload: &[u8]) -> Result<(), TlsError> {
        if self.state != HandshakeState::AwaitChangeCipherSpec {
            return Err(TlsError::Handshake("unexpected ChangeCipherSpec".into()));
        }
        if payload != [0x01] {
            return Err(TlsError::Handshake(
                "invalid ChangeCipherSpec payload".into(),
            ));
        }
        self.state = HandshakeState::AwaitClientFinished;
        Ok(())
    }

    fn derive_keys(&mut self) -> Result<(), TlsError> {
        let premaster = Zeroizing::new(build_psk_premaster(&self.psk));
        self.psk.zeroize();

        let mut ms_seed = [0u8; 64];
        ms_seed[..32].copy_from_slice(&self.client_random);
        ms_seed[32..].copy_from_slice(&self.server_random);
        let ms = Zeroizing::new(prf_sha256(&premaster, b"master secret", &ms_seed, 48)?);
        let master_secret: [u8; 48] = ms
            .as_slice()
            .try_into()
            .map_err(|_| TlsError::Handshake("invalid master secret length".into()))?;

        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&self.server_random);
        kb_seed[32..].copy_from_slice(&self.client_random);
        let kb = Zeroizing::new(prf_sha256(&master_secret, b"key expansion", &kb_seed, 96)?);
        let client_mac_key: [u8; 32] = kb[0..32]
            .try_into()
            .map_err(|_| TlsError::Handshake("invalid key block".into()))?;
        let server_mac_key: [u8; 32] = kb[32..64]
            .try_into()
            .map_err(|_| TlsError::Handshake("invalid key block".into()))?;
        let client_enc_key: [u8; 16] = kb[64..80]
            .try_into()
            .map_err(|_| TlsError::Handshake("invalid key block".into()))?;
        let server_enc_key: [u8; 16] = kb[80..96]
            .try_into()
            .map_err(|_| TlsError::Handshake("invalid key block".into()))?;

        self.keys = Some(DerivedKeys {
            master_secret,
            client_mac_key,
            server_mac_key,
            client_enc_key,
            server_enc_key,
        });

        Ok(())
    }

    fn handle_client_finished(&mut self, encrypted_record: &[u8]) -> Result<Vec<u8>, TlsError> {
        if self.state != HandshakeState::AwaitClientFinished {
            return Err(TlsError::Handshake("unexpected client Finished".into()));
        }
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| TlsError::Handshake("missing derived TLS keys".into()))?;
        let plain = Zeroizing::new(decrypt_tls_record(
            &keys.client_enc_key,
            &keys.client_mac_key,
            self.client_seq,
            RECORD_HANDSHAKE,
            encrypted_record,
        )?);
        self.client_seq += 1;

        let (msg_type, verify_data, raw_msg) = parse_handshake_msg(&plain)?;
        if msg_type != HS_FINISHED || verify_data.len() != 12 {
            return Err(TlsError::Handshake(
                "invalid client Finished message".into(),
            ));
        }

        let transcript_hash = self.transcript.clone().finalize();
        let expected = Zeroizing::new(prf_sha256(
            &keys.master_secret,
            b"client finished",
            &transcript_hash,
            12,
        )?);
        if !bool::from(verify_data.ct_eq(&expected)) {
            return Err(TlsError::Handshake(
                "client Finished verification failed".into(),
            ));
        }

        self.transcript.update(raw_msg);

        // Compute Server Finished
        let server_hash = self.transcript.clone().finalize();
        let server_verify = Zeroizing::new(prf_sha256(
            &keys.master_secret,
            b"server finished",
            &server_hash,
            12,
        )?);
        let fin_msg = Zeroizing::new(wrap_handshake_msg(HS_FINISHED, &server_verify));
        let encrypted_fin = encrypt_tls_record(
            &keys.server_enc_key,
            &keys.server_mac_key,
            self.server_seq,
            RECORD_HANDSHAKE,
            &fin_msg,
        )?;
        self.server_seq += 1;
        self.state = HandshakeState::Established;

        let mut flight = Vec::new();
        flight.extend_from_slice(&wrap_tls_record(RECORD_CHANGE_CIPHER_SPEC, &[0x01])?);
        flight.extend_from_slice(&wrap_tls_record(RECORD_HANDSHAKE, &encrypted_fin)?);
        Ok(flight)
    }

    fn into_session(self, rx_buf: Vec<u8>) -> Result<GoodixTlsSession, TlsError> {
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| TlsError::Handshake("missing derived TLS keys".into()))?;
        Ok(GoodixTlsSession {
            client_mac_key: keys.client_mac_key,
            client_enc_key: keys.client_enc_key,
            client_seq: self.client_seq,
            rx_buf,
            poisoned: false,
        })
    }
}

/// RFC 4279 Section 2 PSK premaster secret: `[len(2B BE), 0x00 * N, len(2B BE), psk[0..N]]`.
fn build_psk_premaster(psk: &[u8]) -> Vec<u8> {
    let n = psk.len();
    let len_be = (n as u16).to_be_bytes();
    let mut premaster = Vec::with_capacity(4 + n * 2);
    premaster.extend_from_slice(&len_be);
    premaster.resize(2 + n, 0u8);
    premaster.extend_from_slice(&len_be);
    premaster.extend_from_slice(psk);
    premaster
}

/// TLS 1.2 PRF using HMAC-SHA256 (RFC 5246 Section 5).
fn prf_sha256(
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, TlsError> {
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac_sha256(secret, &[&label_seed])?;
    while out.len() < out_len {
        let mut block = hmac_sha256(secret, &[&a, &label_seed])?;
        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        block.zeroize();
        a = hmac_sha256(secret, &[&a])?;
    }
    a.zeroize();
    label_seed.zeroize();
    Ok(out)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], TlsError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| TlsError::Decrypt("invalid HMAC key length".into()))?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

fn record_mac(
    mac_key: &[u8; 32],
    seq: u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<[u8; 32], TlsError> {
    let len = u16::try_from(plaintext.len()).map_err(|_| TlsError::RecordAuthFailed)?;
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&seq.to_be_bytes());
    header[8] = content_type;
    header[9..11].copy_from_slice(&TLS_VERSION_1_2);
    header[11..13].copy_from_slice(&len.to_be_bytes());
    hmac_sha256(mac_key, &[&header, plaintext])
}

fn encrypt_tls_record(
    enc_key: &[u8; 16],
    mac_key: &[u8; 32],
    seq: u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let mac = record_mac(mac_key, seq, content_type, plaintext)?;
    let mut iv = [0u8; BLOCK_LEN];
    getrandom::fill(&mut iv).map_err(|e| TlsError::Handshake(format!("RNG failed: {e}")))?;

    let unpadded_len = plaintext.len() + MAC_LEN;
    let pad_len = BLOCK_LEN - (unpadded_len % BLOCK_LEN);
    let pad_byte = (pad_len - 1) as u8;

    let mut buf = Vec::with_capacity(BLOCK_LEN + unpadded_len + pad_len);
    buf.extend_from_slice(&iv);
    buf.extend_from_slice(plaintext);
    buf.extend_from_slice(&mac);
    buf.resize(BLOCK_LEN + unpadded_len + pad_len, pad_byte);

    let mut enc = Aes128CbcEnc::new(enc_key.into(), (&iv).into());
    for chunk in buf[BLOCK_LEN..].as_chunks_mut::<BLOCK_LEN>().0 {
        enc.encrypt_block(chunk.into());
    }
    Ok(buf)
}

/// Decrypt and authenticate a TLS 1.2 AES-128-CBC-SHA256 record.
///
/// Validates CBC padding and HMAC-SHA256 together and returns a single generic
/// `TlsError::RecordAuthFailed` so padding failures are never externally distinguishable
/// from MAC failures.
fn decrypt_tls_record(
    enc_key: &[u8; 16],
    mac_key: &[u8; 32],
    seq: u64,
    content_type: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, TlsError> {
    // Minimum valid TLS 1.2 CBC record: 16B IV + at least 48B (32B MAC + >=1B pad, block-aligned).
    if ciphertext.len() < BLOCK_LEN + MAC_LEN + BLOCK_LEN
        || !ciphertext.len().is_multiple_of(BLOCK_LEN)
    {
        return Err(TlsError::RecordAuthFailed);
    }
    let iv: &[u8; BLOCK_LEN] = ciphertext[..BLOCK_LEN]
        .try_into()
        .map_err(|_| TlsError::RecordAuthFailed)?;
    let mut data = ciphertext[BLOCK_LEN..].to_vec();
    let mut dec = Aes128CbcDec::new(enc_key.into(), iv.into());
    for chunk in data.as_chunks_mut::<BLOCK_LEN>().0 {
        dec.decrypt_block(chunk.into());
    }

    let data_len = data.len();
    let pad_byte = data[data_len - 1];
    let raw_pad_total = usize::from(pad_byte) + 1;
    let pad_in_bounds = Choice::from(u8::from(raw_pad_total + MAC_LEN <= data_len));

    // Check up to the full 256-byte TLS CBC padding window in constant time.
    let check_window = data_len.min(256);
    let mut pad_bytes_ok = Choice::from(1u8);
    for i in 0..check_window {
        let idx = data_len - 1 - i;
        let in_pad = Choice::from(u8::from(i < raw_pad_total));
        let matches = data[idx].ct_eq(&pad_byte);
        pad_bytes_ok &= (!in_pad) | matches;
    }
    let pad_ok = pad_in_bounds & pad_bytes_ok;

    // Always compute HMAC-SHA256 even when padding is invalid to avoid early-exit oracle.
    let safe_pad_total = if bool::from(pad_in_bounds) {
        raw_pad_total
    } else {
        1
    };
    let pad_start = data_len - safe_pad_total;
    let content_end = pad_start - MAC_LEN;
    let plaintext = &data[..content_end];
    let received_mac = &data[content_end..pad_start];
    let expected_mac = record_mac(mac_key, seq, content_type, plaintext)?;
    let mac_ok = received_mac.ct_eq(&expected_mac);

    let result = if bool::from(pad_ok & mac_ok) {
        Ok(plaintext.to_vec())
    } else {
        Err(TlsError::RecordAuthFailed)
    };
    data.zeroize();
    result
}

fn wrap_handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn parse_handshake_msg(data: &[u8]) -> Result<(u8, &[u8], &[u8]), TlsError> {
    if data.len() < 4 {
        return Err(TlsError::Handshake(
            "handshake message shorter than 4 bytes".into(),
        ));
    }
    let msg_type = data[0];
    let len = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | (data[3] as usize);
    if data.len() != 4 + len {
        return Err(TlsError::Handshake(format!(
            "handshake message length mismatch (expected {}, have {})",
            4 + len,
            data.len()
        )));
    }
    Ok((msg_type, &data[4..4 + len], &data[..4 + len]))
}

fn wrap_tls_record(content_type: u8, payload: &[u8]) -> Result<Vec<u8>, TlsError> {
    let len = u16::try_from(payload.len())
        .map_err(|_| TlsError::Handshake("TLS record payload exceeds u16::MAX".into()))?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&TLS_VERSION_1_2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn take_tls_record(
    buf: &mut Vec<u8>,
    allow_tls10_record_version: bool,
) -> Result<Option<(u8, Vec<u8>)>, TlsError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let rec_type = buf[0];
    if !matches!(
        rec_type,
        RECORD_CHANGE_CIPHER_SPEC | RECORD_ALERT | RECORD_HANDSHAKE | RECORD_APPLICATION_DATA
    ) {
        return Err(TlsError::Handshake(format!(
            "unsupported TLS record content type {rec_type}"
        )));
    }
    let ver = [buf[1], buf[2]];
    let ver_ok = ver == TLS_VERSION_1_2 || (allow_tls10_record_version && ver == TLS_VERSION_1_0);
    if !ver_ok {
        return Err(TlsError::Handshake(format!(
            "unsupported TLS record version {:02x}{:02x}",
            ver[0], ver[1]
        )));
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if len > MAX_TLS_RECORD_LEN {
        return Err(TlsError::Handshake(format!(
            "TLS record length {len} exceeds maximum {MAX_TLS_RECORD_LEN}"
        )));
    }
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let payload = buf[5..5 + len].to_vec();
    buf.drain(..5 + len);
    Ok(Some((rec_type, payload)))
}

fn read_tls_usb_pack<T: crate::usb::GoodixTransport + ?Sized>(
    usb: &T,
    rx_buf: &mut Vec<u8>,
    deadline: Instant,
) -> Result<(), TlsError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| TlsError::Handshake("TLS handshake deadline exceeded".into()))?;
    let pack = usb.read_pack_timeout(remaining.min(Duration::from_secs(2)))?;
    if pack.flags != FLAGS_TLS_HANDSHAKE {
        return Err(UsbError::Protocol(ProtocolError::UnexpectedFlags {
            expected: FLAGS_TLS_HANDSHAKE,
            actual: pack.flags,
        })
        .into());
    }
    if rx_buf.len().saturating_add(pack.payload.len()) > MAX_TLS_RECORD_LEN * 4 {
        return Err(TlsError::Handshake(
            "TLS handshake buffer exceeded limit".into(),
        ));
    }
    rx_buf.extend_from_slice(&pack.payload);
    Ok(())
}

fn next_record_from_usb<T: crate::usb::GoodixTransport + ?Sized>(
    usb: &T,
    rx_buf: &mut Vec<u8>,
    allow_tls10_record_version: bool,
    deadline: Instant,
) -> Result<(u8, Vec<u8>), TlsError> {
    for _ in 0..8 {
        if let Some(rec) = take_tls_record(rx_buf, allow_tls10_record_version)? {
            return Ok(rec);
        }
        read_tls_usb_pack(usb, rx_buf, deadline)?;
    }
    Err(TlsError::Handshake(
        "timed out waiting for complete TLS record over USB".into(),
    ))
}

fn send_tls_usb_pack<T: crate::usb::GoodixTransport + ?Sized>(
    usb: &T,
    data: &[u8],
) -> Result<(), TlsError> {
    let mut packed =
        protocol::encode_message_pack(FLAGS_TLS_HANDSHAKE, data).map_err(UsbError::Protocol)?;
    let rem = packed.len() % USB_CHUNK_SIZE;
    if rem != 0 {
        packed.resize(packed.len() + (USB_CHUNK_SIZE - rem), 0);
    }
    usb.write_raw(&packed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestClient {
        client_mac_key: [u8; 32],
        client_enc_key: [u8; 16],
        client_seq: u64,
    }

    impl TestClient {
        fn encrypt_app_data(&mut self, plaintext: &[u8]) -> Vec<u8> {
            let enc = encrypt_tls_record(
                &self.client_enc_key,
                &self.client_mac_key,
                self.client_seq,
                RECORD_APPLICATION_DATA,
                plaintext,
            )
            .unwrap();
            self.client_seq = self.client_seq.wrapping_add(1);
            wrap_tls_record(RECORD_APPLICATION_DATA, &enc).unwrap()
        }
    }

    fn run_loopback_handshake(
        server_psk: [u8; 32],
        client_psk: [u8; 32],
    ) -> Result<(GoodixTlsSession, TestClient), TlsError> {
        let mut hs = ServerHandshake::new(server_psk)?;
        let mut client_transcript = Sha256::new();
        let client_random = [0x42u8; 32];

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&TLS_VERSION_1_2);
        ch_body.extend_from_slice(&client_random);
        ch_body.push(0x00);
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&CIPHER_PSK_AES128_CBC_SHA256);
        ch_body.push(1);
        ch_body.push(0);
        let ch_msg = wrap_handshake_msg(HS_CLIENT_HELLO, &ch_body);
        client_transcript.update(&ch_msg);

        let mut s_flight1 = hs.handle_client_hello(&ch_msg)?;
        let (t1, sh_msg) = take_tls_record(&mut s_flight1, false)?.unwrap();
        let (t2, shd_msg) = take_tls_record(&mut s_flight1, false)?.unwrap();
        assert_eq!(t1, RECORD_HANDSHAKE);
        assert_eq!(t2, RECORD_HANDSHAKE);
        client_transcript.update(&sh_msg);
        client_transcript.update(&shd_msg);
        let (_, sh_body, _) = parse_handshake_msg(&sh_msg)?;
        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&sh_body[2..34]);

        let id = b"goodix";
        let mut cke_body = Vec::new();
        cke_body.extend_from_slice(&(id.len() as u16).to_be_bytes());
        cke_body.extend_from_slice(id);
        let cke_msg = wrap_handshake_msg(HS_CLIENT_KEY_EXCHANGE, &cke_body);
        client_transcript.update(&cke_msg);
        hs.handle_client_key_exchange(&cke_msg)?;
        hs.handle_change_cipher_spec(&[0x01])?;

        let premaster = build_psk_premaster(&client_psk);
        let mut ms_seed = [0u8; 64];
        ms_seed[..32].copy_from_slice(&client_random);
        ms_seed[32..].copy_from_slice(&server_random);
        let ms = prf_sha256(&premaster, b"master secret", &ms_seed, 48).unwrap();
        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&server_random);
        kb_seed[32..].copy_from_slice(&client_random);
        let kb = prf_sha256(&ms, b"key expansion", &kb_seed, 96).unwrap();
        let client_mac_key: [u8; 32] = kb[0..32].try_into().unwrap();
        let server_mac_key: [u8; 32] = kb[32..64].try_into().unwrap();
        let client_enc_key: [u8; 16] = kb[64..80].try_into().unwrap();
        let server_enc_key: [u8; 16] = kb[80..96].try_into().unwrap();

        let chash = client_transcript.clone().finalize();
        let cfin_verify = prf_sha256(&ms, b"client finished", &chash, 12).unwrap();
        let cfin_msg = wrap_handshake_msg(HS_FINISHED, &cfin_verify);
        let cfin_enc = encrypt_tls_record(
            &client_enc_key,
            &client_mac_key,
            0,
            RECORD_HANDSHAKE,
            &cfin_msg,
        )?;
        client_transcript.update(&cfin_msg);

        let mut s_flight2 = hs.handle_client_finished(&cfin_enc)?;

        let (rt_ccs, ccs) = take_tls_record(&mut s_flight2, false)?.unwrap();
        assert_eq!(rt_ccs, RECORD_CHANGE_CIPHER_SPEC);
        assert_eq!(ccs, vec![0x01]);
        let (rt_fin, sfin_enc) = take_tls_record(&mut s_flight2, false)?.unwrap();
        assert_eq!(rt_fin, RECORD_HANDSHAKE);
        let sfin_plain = decrypt_tls_record(
            &server_enc_key,
            &server_mac_key,
            0,
            RECORD_HANDSHAKE,
            &sfin_enc,
        )?;
        let (ft, sfin_verify, _) = parse_handshake_msg(&sfin_plain)?;
        assert_eq!(ft, HS_FINISHED);
        let shash = client_transcript.finalize();
        let expected_sfin = prf_sha256(&ms, b"server finished", &shash, 12).unwrap();
        assert_eq!(sfin_verify, expected_sfin.as_slice());

        Ok((
            hs.into_session(Vec::new())?,
            TestClient {
                client_mac_key,
                client_enc_key,
                client_seq: 1,
            },
        ))
    }

    #[test]
    fn tls12_prf_sha256_known_answer_vector() {
        // Widely circulated TLS 1.2 PRF-SHA256 test vector (from NIST/IETF TLS WG examples,
        // matching OpenSSL/Go/rustls PRF-SHA256 output).
        let secret = [
            0x9b, 0xbe, 0x43, 0x6b, 0xa9, 0x40, 0xf0, 0x17, 0xb1, 0x76, 0x52, 0x84, 0x9a, 0x71,
            0xdb, 0x35,
        ];
        let seed = [
            0xa0, 0xba, 0x9f, 0x93, 0x6c, 0xda, 0x31, 0x18, 0x27, 0xa6, 0xf7, 0x96, 0xff, 0xd5,
            0x19, 0x8c,
        ];
        let expected = [
            0xe3, 0xf2, 0x29, 0xba, 0x72, 0x7b, 0xe1, 0x7b, 0x8d, 0x12, 0x26, 0x20, 0x55, 0x7c,
            0xd4, 0x53, 0xc2, 0xaa, 0xb2, 0x1d, 0x07, 0xc3, 0xd4, 0x95, 0x32, 0x9b, 0x52, 0xd4,
            0xe6, 0x1e, 0xdb, 0x5a,
        ];
        assert_eq!(
            prf_sha256(&secret, b"test label", &seed, 32).unwrap(),
            expected
        );
    }

    #[test]
    fn rfc4279_psk_premaster_layout_vector() {
        let psk = [0xaa, 0xbb, 0xcc, 0xdd];
        let expected = [
            0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd,
        ];
        assert_eq!(build_psk_premaster(&psk), expected);
    }

    #[test]
    fn loopback_tls_psk_handshake_and_image_decrypt() {
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        assert_eq!(session.cipher_info(), "TLSv1.2 / PSK-AES128-CBC-SHA256");

        let sample_image: Vec<u8> = (0..14256).map(|i| (i % 251) as u8).collect();
        let mut records = client.encrypt_app_data(&sample_image[..8192]);
        records.extend_from_slice(&client.encrypt_app_data(&sample_image[8192..]));

        let decrypted = session.decrypt_record(&records).unwrap();
        assert_eq!(decrypted, sample_image);
    }

    #[test]
    fn loopback_tls_psk_rejects_wrong_key() {
        let wrong_psk = [0x11u8; 32];
        assert!(run_loopback_handshake(DEFAULT_PSK, wrong_psk).is_err());
    }

    #[test]
    fn cbc_padding_and_mac_failures_return_indistinguishable_error_and_preserve_seq() {
        let (mut session_pad, mut client_pad) =
            run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        let valid_rec = client_pad.encrypt_app_data(b"goodix frame payload");

        // Tamper last byte (breaks CBC padding)
        let mut bad_pad = valid_rec.clone();
        let last = bad_pad.len() - 1;
        bad_pad[last] ^= 0x01;
        assert!(matches!(
            session_pad.decrypt_record(&bad_pad),
            Err(TlsError::RecordAuthFailed)
        ));
        assert_eq!(session_pad.client_seq, 1);
        assert!(session_pad.is_poisoned());
        assert!(matches!(
            session_pad.decrypt_record(&valid_rec),
            Err(TlsError::SessionPoisoned)
        ));

        // Tamper earlier ciphertext byte (breaks plaintext/MAC while keeping seq unchanged)
        let (mut session_mac, mut client_mac) =
            run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        let mut bad_mac = client_mac.encrypt_app_data(b"goodix frame payload");
        bad_mac[25] ^= 0x80;
        assert!(matches!(
            session_mac.decrypt_record(&bad_mac),
            Err(TlsError::RecordAuthFailed)
        ));
        assert_eq!(session_mac.client_seq, 1);
        assert!(session_mac.is_poisoned());

        // Valid record advances sequence number; replaying it fails and poisons the session
        let (mut session_ok, mut client_ok) =
            run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        let ok_rec = client_ok.encrypt_app_data(b"goodix frame payload");
        assert_eq!(
            session_ok.decrypt_record(&ok_rec).unwrap(),
            b"goodix frame payload"
        );
        assert_eq!(session_ok.client_seq, 2);
        assert!(matches!(
            session_ok.decrypt_record(&ok_rec),
            Err(TlsError::RecordAuthFailed)
        ));
        assert!(session_ok.is_poisoned());
    }

    #[test]
    fn rejects_bad_record_version_oversized_and_out_of_order_handshake() {
        // Bad record version (TLS 1.1 = 0x0302)
        let mut bad_ver = vec![RECORD_HANDSHAKE, 0x03, 0x02, 0x00, 0x04, 1, 2, 3, 4];
        assert!(take_tls_record(&mut bad_ver, false).is_err());

        // Oversized record length (> MAX_TLS_RECORD_LEN)
        let oversized_len = ((MAX_TLS_RECORD_LEN + 1) as u16).to_be_bytes();
        let mut oversized = vec![
            RECORD_APPLICATION_DATA,
            0x03,
            0x03,
            oversized_len[0],
            oversized_len[1],
        ];
        assert!(take_tls_record(&mut oversized, false).is_err());

        // Out-of-order ChangeCipherSpec before ClientHello
        let mut hs = ServerHandshake::new(DEFAULT_PSK).unwrap();
        assert!(hs.handle_change_cipher_spec(&[0x01]).is_err());

        // Trailing bytes in handshake message
        assert!(parse_handshake_msg(&[HS_SERVER_HELLO_DONE, 0, 0, 0, 0xff]).is_err());
    }

    #[test]
    fn decrypt_frame_rejects_partial_record_and_poisons_session() {
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        let valid = client.encrypt_app_data(b"frame-1");
        let partial = &valid[..valid.len() - 5];

        // Partial record must return Err, never Ok(empty), and poison the session.
        assert!(matches!(
            session.decrypt_frame(partial),
            Err(TlsError::Decrypt(_))
        ));
        assert!(session.is_poisoned());

        // Subsequent calls must deterministically fail with SessionPoisoned.
        let next = client.encrypt_app_data(b"frame-2");
        assert!(matches!(
            session.decrypt_frame(&next),
            Err(TlsError::SessionPoisoned)
        ));
    }

    #[test]
    fn decrypt_frame_rejects_trailing_bytes_and_poisons_session() {
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        let mut two = client.encrypt_app_data(b"frame-1");
        two.push(0x00);
        assert!(matches!(
            session.decrypt_frame(&two),
            Err(TlsError::Decrypt(_))
        ));
        assert!(session.is_poisoned());
    }

    #[test]
    fn decrypt_record_poisons_session_on_alert_auth_failure_and_seq_overflow() {
        // 1. Alert during data phase poisons session and returns SessionPoisoned afterwards.
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        let alert = wrap_tls_record(RECORD_ALERT, &[2, 10]).unwrap();
        assert!(matches!(
            session.decrypt_record(&alert),
            Err(TlsError::Decrypt(_))
        ));
        assert!(session.is_poisoned());
        let valid = client.encrypt_app_data(b"after-alert");
        assert!(matches!(
            session.decrypt_record(&valid),
            Err(TlsError::SessionPoisoned)
        ));

        // 2. Tampered record MAC in decrypt_record poisons session.
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        let mut tampered = client.encrypt_app_data(b"hello");
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            session.decrypt_record(&tampered),
            Err(TlsError::RecordAuthFailed)
        ));
        assert!(session.is_poisoned());
        assert!(matches!(
            session.decrypt_record(&[]),
            Err(TlsError::SessionPoisoned)
        ));

        // 3. Sequence number overflow poisons session.
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        session.client_seq = u64::MAX;
        client.client_seq = u64::MAX;
        let overflow_rec = client.encrypt_app_data(b"overflow");
        assert!(matches!(
            session.decrypt_record(&overflow_rec),
            Err(TlsError::Decrypt(_))
        ));
        assert!(session.is_poisoned());
    }

    #[test]
    fn handshake_rejects_malformed_cke_ccs_and_finished() {
        let mut hs = ServerHandshake::new(DEFAULT_PSK).unwrap();
        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&TLS_VERSION_1_2);
        ch_body.extend_from_slice(&[0x22u8; 32]);
        ch_body.push(0x00); // session_id len
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&CIPHER_PSK_AES128_CBC_SHA256);
        ch_body.push(1);
        ch_body.push(0); // null compression
        let ch_msg = wrap_handshake_msg(HS_CLIENT_HELLO, &ch_body);
        assert!(hs.handle_client_hello(&ch_msg).is_ok());

        // Malformed ClientKeyExchange (declared identity length exceeds body)
        let bad_cke = wrap_handshake_msg(HS_CLIENT_KEY_EXCHANGE, &[0x00, 0x05, 0x41]);
        assert!(hs.handle_client_key_exchange(&bad_cke).is_err());

        // Valid ClientKeyExchange transitions to AwaitChangeCipherSpec
        let good_cke = wrap_handshake_msg(HS_CLIENT_KEY_EXCHANGE, &[0x00, 0x00]);
        assert!(hs.handle_client_key_exchange(&good_cke).is_ok());

        // Invalid ChangeCipherSpec payload (must be [0x01])
        assert!(hs.handle_change_cipher_spec(&[0x02]).is_err());
        assert!(hs.handle_change_cipher_spec(&[]).is_err());

        // ClientHello negative cases: session_id > 32, odd cipher_suites, missing null compression,
        // duplicate extension
        let mut bad_sid = Vec::new();
        bad_sid.extend_from_slice(&TLS_VERSION_1_2);
        bad_sid.extend_from_slice(&[0x11u8; 32]);
        bad_sid.push(33); // > 32
        bad_sid.extend_from_slice(&[0u8; 33]);
        assert!(ServerHandshake::new(DEFAULT_PSK)
            .unwrap()
            .handle_client_hello(&wrap_handshake_msg(HS_CLIENT_HELLO, &bad_sid))
            .is_err());

        let mut odd_cs = Vec::new();
        odd_cs.extend_from_slice(&TLS_VERSION_1_2);
        odd_cs.extend_from_slice(&[0x11u8; 32]);
        odd_cs.push(0);
        odd_cs.extend_from_slice(&3u16.to_be_bytes());
        odd_cs.extend_from_slice(&[0x00, 0xae, 0x00]);
        assert!(ServerHandshake::new(DEFAULT_PSK)
            .unwrap()
            .handle_client_hello(&wrap_handshake_msg(HS_CLIENT_HELLO, &odd_cs))
            .is_err());

        let mut no_null_comp = Vec::new();
        no_null_comp.extend_from_slice(&TLS_VERSION_1_2);
        no_null_comp.extend_from_slice(&[0x11u8; 32]);
        no_null_comp.push(0);
        no_null_comp.extend_from_slice(&2u16.to_be_bytes());
        no_null_comp.extend_from_slice(&CIPHER_PSK_AES128_CBC_SHA256);
        no_null_comp.push(1);
        no_null_comp.push(1); // deflate only, no null compression
        assert!(ServerHandshake::new(DEFAULT_PSK)
            .unwrap()
            .handle_client_hello(&wrap_handshake_msg(HS_CLIENT_HELLO, &no_null_comp))
            .is_err());

        let mut dup_ext = ch_body.clone();
        dup_ext.extend_from_slice(&8u16.to_be_bytes()); // total ext len = 8
        dup_ext.extend_from_slice(&[0x00, 0x0d, 0x00, 0x00]); // ext 0x000d
        dup_ext.extend_from_slice(&[0x00, 0x0d, 0x00, 0x00]); // duplicate ext 0x000d
        assert!(ServerHandshake::new(DEFAULT_PSK)
            .unwrap()
            .handle_client_hello(&wrap_handshake_msg(HS_CLIENT_HELLO, &dup_ext))
            .is_err());
    }
}
