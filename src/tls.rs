//! Pure-Rust TLS 1.2 PSK server (`TLS_PSK_WITH_AES_128_CBC_SHA256`, RFC 5487 / RFC 5246)
//! for Goodix 53xc (`GM168SEC_APP_13016`) over USB. Zero OpenSSL / C crypto dependencies.

use std::fmt;
use std::io;
use std::time::Duration;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::protocol::{
    self, ProtocolError, CMD_REQUEST_TLS_CONNECTION, FLAGS_TLS_HANDSHAKE, USB_CHUNK_SIZE,
};
use crate::usb::UsbError;

type HmacSha256 = Hmac<Sha256>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

/// Default all-zero 32-byte PSK provisioned on Goodix 53xc devices.
pub const DEFAULT_PSK: [u8; 32] = [0u8; 32];

/// SHA-256 of `DEFAULT_PSK`, returned by `preset_psk_read(0xbb020001, 32, 0)`.
pub const DEFAULT_PSK_SHA256: [u8; 32] = [
    0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77, 0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f, 0x8e, 0x20,
    0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3, 0x90, 0x2a, 0x59, 0x1d, 0x0d, 0x5f, 0x29, 0x25,
];

const TLS_VERSION_1_2: [u8; 2] = [0x03, 0x03];
const CIPHER_PSK_AES128_CBC_SHA256: [u8; 2] = [0x00, 0xae];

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

#[derive(Debug)]
pub enum TlsError {
    Usb(UsbError),
    Handshake(String),
    Decrypt(String),
    PskMismatch { actual_sha256: Vec<u8> },
    Io(io::Error),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usb(err) => write!(f, "USB error during TLS: {err}"),
            Self::Handshake(msg) => write!(f, "TLS-PSK handshake failed: {msg}"),
            Self::Decrypt(msg) => write!(f, "TLS record decryption failed: {msg}"),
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

impl std::error::Error for TlsError {}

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

/// Active TLS 1.2 `PSK-AES128-CBC-SHA256` server session.
pub struct GoodixTlsSession {
    client_mac_key: [u8; 32],
    client_enc_key: [u8; 16],
    client_seq: u64,
    rx_buf: Vec<u8>,
}

/// Verify that the sensor's stored PSK SHA-256 matches `DEFAULT_PSK_SHA256`.
pub fn verify_default_psk<T: crate::usb::GoodixTransport>(usb: &T) -> Result<(), TlsError> {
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
    pub fn connect<T: crate::usb::GoodixTransport>(
        usb: &T,
        psk: [u8; 32],
    ) -> Result<Self, TlsError> {
        // 1. Tell MCU to initiate TLS connection (0xd0), verify ACK, then read ClientHello in 0xb0 pack.
        let pkt = protocol::encode_mcu_usb_packet(CMD_REQUEST_TLS_CONNECTION, &[0x00, 0x00], true)
            .map_err(UsbError::Protocol)?;
        usb.write_raw(&pkt)?;
        let ack_msg = usb.read_mcu_message(true)?;
        let ack = protocol::decode_ack(&ack_msg.payload).map_err(UsbError::Protocol)?;
        if ack.command != CMD_REQUEST_TLS_CONNECTION {
            return Err(UsbError::Protocol(ProtocolError::UnexpectedCommand {
                expected: CMD_REQUEST_TLS_CONNECTION,
                actual: ack.command,
            })
            .into());
        }

        let mut rx_buf = Vec::new();
        read_tls_usb_pack(usb, &mut rx_buf)?;

        // 2. Parse ClientHello and send ServerHello + ServerHelloDone.
        let mut hs = ServerHandshake::new(psk)?;
        let (rec_type, ch_record) = next_record_from_usb(usb, &mut rx_buf)?;
        if rec_type != RECORD_HANDSHAKE {
            return Err(TlsError::Handshake(format!(
                "expected Handshake record (22) for ClientHello, got {rec_type}"
            )));
        }
        let server_flight_1 = hs.handle_client_hello(&ch_record)?;
        send_tls_usb_pack(usb, &server_flight_1)?;

        // 3. Receive ClientKeyExchange + ChangeCipherSpec + encrypted Finished.
        let mut got_cke = false;
        let mut got_ccs = false;
        let server_flight_2 = loop {
            let (rtype, payload) = next_record_from_usb(usb, &mut rx_buf)?;
            match rtype {
                RECORD_HANDSHAKE if !got_cke => {
                    hs.handle_client_key_exchange(&payload)?;
                    got_cke = true;
                }
                RECORD_CHANGE_CIPHER_SPEC if got_cke && !got_ccs => {
                    if payload != [0x01] {
                        return Err(TlsError::Handshake(
                            "invalid ChangeCipherSpec payload".into(),
                        ));
                    }
                    got_ccs = true;
                }
                RECORD_HANDSHAKE if got_cke && got_ccs => {
                    break hs.handle_client_finished(&payload)?;
                }
                RECORD_ALERT => {
                    return Err(TlsError::Handshake(format!(
                        "MCU sent TLS alert: {payload:02x?}"
                    )));
                }
                other => {
                    return Err(TlsError::Handshake(format!(
                        "unexpected TLS record type {other} (cke={got_cke}, ccs={got_ccs})"
                    )));
                }
            }
        };

        // 4. Send Server ChangeCipherSpec + encrypted Finished.
        send_tls_usb_pack(usb, &server_flight_2)?;
        std::thread::sleep(Duration::from_millis(10));

        Ok(hs.into_session(rx_buf))
    }

    /// Return the negotiated TLS version and cipher name.
    pub fn cipher_info(&self) -> String {
        "TLSv1.2 / PSK-AES128-CBC-SHA256".to_string()
    }

    /// Feed one or more encrypted TLS Application Data records from the MCU and decrypt all plaintext bytes.
    pub fn decrypt_record(&mut self, record: &[u8]) -> Result<Vec<u8>, TlsError> {
        self.rx_buf.extend_from_slice(record);
        let mut out = Vec::new();
        while let Some((rec_type, payload)) = take_tls_record(&mut self.rx_buf)? {
            match rec_type {
                RECORD_APPLICATION_DATA => {
                    let plain = decrypt_tls_record(
                        &self.client_enc_key,
                        &self.client_mac_key,
                        self.client_seq,
                        RECORD_APPLICATION_DATA,
                        &payload,
                    )?;
                    self.client_seq = self.client_seq.wrapping_add(1);
                    out.extend_from_slice(&plain);
                }
                RECORD_ALERT => {
                    return Err(TlsError::Decrypt(format!(
                        "received TLS alert during data phase: {payload:02x?}"
                    )));
                }
                other => {
                    return Err(TlsError::Decrypt(format!(
                        "unexpected TLS record type {other} during data phase"
                    )));
                }
            }
        }
        Ok(out)
    }
}

/// Sans-I/O TLS 1.2 `PSK-AES128-CBC-SHA256` server handshake state machine.
struct ServerHandshake {
    psk: [u8; 32],
    client_random: [u8; 32],
    server_random: [u8; 32],
    transcript: Sha256,
    master_secret: [u8; 48],
    client_mac_key: [u8; 32],
    server_mac_key: [u8; 32],
    client_enc_key: [u8; 16],
    server_enc_key: [u8; 16],
    client_seq: u64,
    server_seq: u64,
}

impl ServerHandshake {
    fn new(psk: [u8; 32]) -> Result<Self, TlsError> {
        let mut server_random = [0u8; 32];
        getrandom::getrandom(&mut server_random)
            .map_err(|e| TlsError::Handshake(format!("RNG failed: {e}")))?;
        Ok(Self {
            psk,
            client_random: [0u8; 32],
            server_random,
            transcript: Sha256::new(),
            master_secret: [0u8; 48],
            client_mac_key: [0u8; 32],
            server_mac_key: [0u8; 32],
            client_enc_key: [0u8; 16],
            server_enc_key: [0u8; 16],
            client_seq: 0,
            server_seq: 0,
        })
    }

    fn handle_client_hello(&mut self, record_payload: &[u8]) -> Result<Vec<u8>, TlsError> {
        let (msg_type, body, raw_msg) = parse_handshake_msg(record_payload)?;
        if msg_type != HS_CLIENT_HELLO {
            return Err(TlsError::Handshake(format!(
                "expected ClientHello (1), got {msg_type}"
            )));
        }
        // ClientHello: version(2) | random(32) | sid_len(1) | sid | cs_len(2) | cs...
        if body.len() < 35 {
            return Err(TlsError::Handshake("ClientHello too short".into()));
        }
        self.client_random.copy_from_slice(&body[2..34]);
        let sid_len = body[34] as usize;
        let cs_offset = 35 + sid_len;
        if body.len() < cs_offset + 2 {
            return Err(TlsError::Handshake(
                "ClientHello missing cipher suites".into(),
            ));
        }
        let cs_len = u16::from_be_bytes([body[cs_offset], body[cs_offset + 1]]) as usize;
        if !cs_len.is_multiple_of(2) || body.len() < cs_offset + 2 + cs_len {
            return Err(TlsError::Handshake(
                "malformed ClientHello cipher suites".into(),
            ));
        }
        let offered = &body[cs_offset + 2..cs_offset + 2 + cs_len];
        let supports_suite = offered
            .as_chunks::<2>()
            .0
            .contains(&CIPHER_PSK_AES128_CBC_SHA256);
        if !supports_suite {
            return Err(TlsError::Handshake(
                "client did not offer TLS_PSK_WITH_AES_128_CBC_SHA256 (0x00ae)".into(),
            ));
        }

        self.transcript.update(raw_msg);

        // Build ServerHello: version(2) | server_random(32) | sid_len(0) | cipher(0x00ae) | comp(0)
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

        let mut flight = Vec::new();
        flight.extend_from_slice(&wrap_tls_record(RECORD_HANDSHAKE, &sh_msg));
        flight.extend_from_slice(&wrap_tls_record(RECORD_HANDSHAKE, &shd_msg));
        Ok(flight)
    }

    fn handle_client_key_exchange(&mut self, record_payload: &[u8]) -> Result<(), TlsError> {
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
        self.derive_keys();
        Ok(())
    }

    fn derive_keys(&mut self) {
        // RFC 4279 Section 2: premaster = [len(2), zeros(N), len(2), psk(N)]
        let n = self.psk.len();
        let len_be = (n as u16).to_be_bytes();
        let mut premaster = Vec::with_capacity(4 + n * 2);
        premaster.extend_from_slice(&len_be);
        premaster.resize(2 + n, 0u8);
        premaster.extend_from_slice(&len_be);
        premaster.extend_from_slice(&self.psk);

        let mut ms_seed = [0u8; 64];
        ms_seed[..32].copy_from_slice(&self.client_random);
        ms_seed[32..].copy_from_slice(&self.server_random);
        let ms = prf_sha256(&premaster, b"master secret", &ms_seed, 48);
        self.master_secret.copy_from_slice(&ms);

        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&self.server_random);
        kb_seed[32..].copy_from_slice(&self.client_random);
        // 32 (client MAC) + 32 (server MAC) + 16 (client AES-128) + 16 (server AES-128) = 96 bytes
        let kb = prf_sha256(&self.master_secret, b"key expansion", &kb_seed, 96);
        self.client_mac_key.copy_from_slice(&kb[0..32]);
        self.server_mac_key.copy_from_slice(&kb[32..64]);
        self.client_enc_key.copy_from_slice(&kb[64..80]);
        self.server_enc_key.copy_from_slice(&kb[80..96]);
    }

    fn handle_client_finished(&mut self, encrypted_record: &[u8]) -> Result<Vec<u8>, TlsError> {
        let plain = decrypt_tls_record(
            &self.client_enc_key,
            &self.client_mac_key,
            self.client_seq,
            RECORD_HANDSHAKE,
            encrypted_record,
        )
        .map_err(|e| TlsError::Handshake(format!("client Finished decrypt failed: {e}")))?;
        self.client_seq = self.client_seq.wrapping_add(1);

        let (msg_type, verify_data, raw_msg) = parse_handshake_msg(&plain)?;
        if msg_type != HS_FINISHED || verify_data.len() != 12 {
            return Err(TlsError::Handshake(format!(
                "invalid client Finished (type={msg_type}, len={})",
                verify_data.len()
            )));
        }

        let transcript_hash = self.transcript.clone().finalize();
        let expected = prf_sha256(
            &self.master_secret,
            b"client finished",
            &transcript_hash,
            12,
        );
        if !bool::from(verify_data.ct_eq(&expected)) {
            return Err(TlsError::Handshake(
                "client Finished verify_data mismatch (wrong PSK?)".into(),
            ));
        }

        self.transcript.update(raw_msg);

        // Compute Server Finished
        let server_hash = self.transcript.clone().finalize();
        let server_verify = prf_sha256(&self.master_secret, b"server finished", &server_hash, 12);
        let fin_msg = wrap_handshake_msg(HS_FINISHED, &server_verify);
        let encrypted_fin = encrypt_tls_record(
            &self.server_enc_key,
            &self.server_mac_key,
            self.server_seq,
            RECORD_HANDSHAKE,
            &fin_msg,
        )?;
        self.server_seq = self.server_seq.wrapping_add(1);

        let mut flight = Vec::new();
        flight.extend_from_slice(&wrap_tls_record(RECORD_CHANGE_CIPHER_SPEC, &[0x01]));
        flight.extend_from_slice(&wrap_tls_record(RECORD_HANDSHAKE, &encrypted_fin));
        Ok(flight)
    }

    fn into_session(self, rx_buf: Vec<u8>) -> GoodixTlsSession {
        GoodixTlsSession {
            client_mac_key: self.client_mac_key,
            client_enc_key: self.client_enc_key,
            client_seq: self.client_seq,
            rx_buf,
        }
    }
}

/// TLS 1.2 PRF using HMAC-SHA256 (RFC 5246 Section 5).
fn prf_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac_sha256(secret, &[&label_seed]);
    while out.len() < out_len {
        let block = hmac_sha256(secret, &[&a, &label_seed]);
        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        a = hmac_sha256(secret, &[&a]);
    }
    out
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length; new_from_slice cannot fail for HmacSha256.
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn record_mac(
    mac_key: &[u8; 32],
    seq: u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<[u8; 32], TlsError> {
    let len = u16::try_from(plaintext.len())
        .map_err(|_| TlsError::Decrypt("TLS plaintext exceeds 65535 bytes".into()))?;
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&seq.to_be_bytes());
    header[8] = content_type;
    header[9..11].copy_from_slice(&TLS_VERSION_1_2);
    header[11..13].copy_from_slice(&len.to_be_bytes());
    Ok(hmac_sha256(mac_key, &[&header, plaintext]))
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
    getrandom::getrandom(&mut iv).map_err(|e| TlsError::Handshake(format!("RNG failed: {e}")))?;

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
        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }
    Ok(buf)
}

fn decrypt_tls_record(
    enc_key: &[u8; 16],
    mac_key: &[u8; 32],
    seq: u64,
    content_type: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, TlsError> {
    if ciphertext.len() < BLOCK_LEN * 2 || !ciphertext.len().is_multiple_of(BLOCK_LEN) {
        return Err(TlsError::Decrypt(format!(
            "invalid CBC ciphertext length {}",
            ciphertext.len()
        )));
    }
    let iv = &ciphertext[..BLOCK_LEN];
    let mut data = ciphertext[BLOCK_LEN..].to_vec();
    let mut dec = Aes128CbcDec::new(enc_key.into(), iv.into());
    for chunk in data.as_chunks_mut::<BLOCK_LEN>().0 {
        dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }

    let pad_byte = *data
        .last()
        .ok_or_else(|| TlsError::Decrypt("empty decrypted block".into()))?;
    let pad_total = usize::from(pad_byte) + 1;
    if pad_total + MAC_LEN > data.len() {
        return Err(TlsError::Decrypt("invalid TLS CBC padding length".into()));
    }
    let pad_start = data.len() - pad_total;
    let mut pad_ok = 1u8;
    for &b in &data[pad_start..] {
        pad_ok &= b.ct_eq(&pad_byte).unwrap_u8();
    }
    if pad_ok != 1 {
        return Err(TlsError::Decrypt("corrupted TLS CBC padding".into()));
    }

    let content_end = pad_start - MAC_LEN;
    let plaintext = &data[..content_end];
    let received_mac = &data[content_end..pad_start];
    let expected_mac = record_mac(mac_key, seq, content_type, plaintext)?;
    if !bool::from(received_mac.ct_eq(&expected_mac)) {
        return Err(TlsError::Decrypt("TLS record HMAC-SHA256 mismatch".into()));
    }
    Ok(plaintext.to_vec())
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
    if data.len() < 4 + len {
        return Err(TlsError::Handshake(format!(
            "truncated handshake message (need {}, have {})",
            4 + len,
            data.len()
        )));
    }
    Ok((msg_type, &data[4..4 + len], &data[..4 + len]))
}

fn wrap_tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u16;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&TLS_VERSION_1_2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn take_tls_record(buf: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>, TlsError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let rec_type = buf[0];
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let payload = buf[5..5 + len].to_vec();
    buf.drain(..5 + len);
    Ok(Some((rec_type, payload)))
}

fn read_tls_usb_pack<T: crate::usb::GoodixTransport>(
    usb: &T,
    rx_buf: &mut Vec<u8>,
) -> Result<(), TlsError> {
    let pack = usb.read_pack_timeout(Duration::from_secs(2))?;
    if pack.flags != FLAGS_TLS_HANDSHAKE {
        return Err(UsbError::Protocol(ProtocolError::UnexpectedFlags {
            expected: FLAGS_TLS_HANDSHAKE,
            actual: pack.flags,
        })
        .into());
    }
    rx_buf.extend_from_slice(&pack.payload);
    Ok(())
}

fn next_record_from_usb<T: crate::usb::GoodixTransport>(
    usb: &T,
    rx_buf: &mut Vec<u8>,
) -> Result<(u8, Vec<u8>), TlsError> {
    for _ in 0..8 {
        if let Some(rec) = take_tls_record(rx_buf)? {
            return Ok(rec);
        }
        read_tls_usb_pack(usb, rx_buf)?;
    }
    Err(TlsError::Handshake(
        "timed out waiting for complete TLS record over USB".into(),
    ))
}

fn send_tls_usb_pack<T: crate::usb::GoodixTransport>(usb: &T, data: &[u8]) -> Result<(), TlsError> {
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
            self.client_seq += 1;
            wrap_tls_record(RECORD_APPLICATION_DATA, &enc)
        }
    }

    fn run_loopback_handshake(
        server_psk: [u8; 32],
        client_psk: [u8; 32],
    ) -> Result<(GoodixTlsSession, TestClient), TlsError> {
        let mut hs = ServerHandshake::new(server_psk)?;
        let mut client_transcript = Sha256::new();
        let client_random = [0x42u8; 32];

        // 1. ClientHello offering 0x00ae
        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&TLS_VERSION_1_2);
        ch_body.extend_from_slice(&client_random);
        ch_body.push(0x00); // session id
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&CIPHER_PSK_AES128_CBC_SHA256);
        ch_body.push(1); // compression methods len
        ch_body.push(0); // null compression
        let ch_msg = wrap_handshake_msg(HS_CLIENT_HELLO, &ch_body);
        client_transcript.update(&ch_msg);

        // 2. Server handles ClientHello -> ServerHello + ServerHelloDone
        let mut s_flight1 = hs.handle_client_hello(&ch_msg)?;
        let (t1, sh_msg) = take_tls_record(&mut s_flight1)?.unwrap();
        let (t2, shd_msg) = take_tls_record(&mut s_flight1)?.unwrap();
        assert_eq!(t1, RECORD_HANDSHAKE);
        assert_eq!(t2, RECORD_HANDSHAKE);
        client_transcript.update(&sh_msg);
        client_transcript.update(&shd_msg);
        let (_, sh_body, _) = parse_handshake_msg(&sh_msg)?;
        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&sh_body[2..34]);

        // 3. Client sends ClientKeyExchange
        let id = b"goodix";
        let mut cke_body = Vec::new();
        cke_body.extend_from_slice(&(id.len() as u16).to_be_bytes());
        cke_body.extend_from_slice(id);
        let cke_msg = wrap_handshake_msg(HS_CLIENT_KEY_EXCHANGE, &cke_body);
        client_transcript.update(&cke_msg);
        hs.handle_client_key_exchange(&cke_msg)?;

        // Derive client-side keys independently using client_psk
        let mut premaster = Vec::new();
        premaster.extend_from_slice(&(client_psk.len() as u16).to_be_bytes());
        premaster.resize(2 + client_psk.len(), 0);
        premaster.extend_from_slice(&(client_psk.len() as u16).to_be_bytes());
        premaster.extend_from_slice(&client_psk);
        let mut ms_seed = [0u8; 64];
        ms_seed[..32].copy_from_slice(&client_random);
        ms_seed[32..].copy_from_slice(&server_random);
        let ms = prf_sha256(&premaster, b"master secret", &ms_seed, 48);
        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&server_random);
        kb_seed[32..].copy_from_slice(&client_random);
        let kb = prf_sha256(&ms, b"key expansion", &kb_seed, 96);
        let mut client_mac_key = [0u8; 32];
        let mut server_mac_key = [0u8; 32];
        let mut client_enc_key = [0u8; 16];
        let mut server_enc_key = [0u8; 16];
        client_mac_key.copy_from_slice(&kb[0..32]);
        server_mac_key.copy_from_slice(&kb[32..64]);
        client_enc_key.copy_from_slice(&kb[64..80]);
        server_enc_key.copy_from_slice(&kb[80..96]);

        // 4. Client sends encrypted Finished
        let chash = client_transcript.clone().finalize();
        let cfin_verify = prf_sha256(&ms, b"client finished", &chash, 12);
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

        // 5. Client verifies Server CCS + Server Finished
        let (rt_ccs, ccs) = take_tls_record(&mut s_flight2)?.unwrap();
        assert_eq!(rt_ccs, RECORD_CHANGE_CIPHER_SPEC);
        assert_eq!(ccs, vec![0x01]);
        let (rt_fin, sfin_enc) = take_tls_record(&mut s_flight2)?.unwrap();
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
        let expected_sfin = prf_sha256(&ms, b"server finished", &shash, 12);
        assert_eq!(sfin_verify, expected_sfin.as_slice());

        Ok((
            hs.into_session(Vec::new()),
            TestClient {
                client_mac_key,
                client_enc_key,
                client_seq: 1,
            },
        ))
    }

    #[test]
    fn loopback_tls_psk_handshake_and_image_decrypt() {
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        assert_eq!(session.cipher_info(), "TLSv1.2 / PSK-AES128-CBC-SHA256");

        let sample_image: Vec<u8> = (0..14256).map(|i| (i % 251) as u8).collect();
        // Split across 2 TLS records like a real Goodix MCU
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
    fn decrypt_record_rejects_tampered_ciphertext() {
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        let mut rec = client.encrypt_app_data(b"goodix frame payload");
        let last = rec.len() - 1;
        rec[last] ^= 0x01;
        assert!(session.decrypt_record(&rec).is_err());
    }
}
