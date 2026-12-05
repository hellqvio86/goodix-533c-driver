//! In-process TLS 1.2 PSK server for Goodix 53xc (`GM168SEC_APP_13016`) over USB.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::time::Duration;

use openssl::ssl::{HandshakeError, SslAcceptor, SslMethod, SslStream, SslVersion};

use crate::protocol::{
    self, ProtocolError, CMD_REQUEST_TLS_CONNECTION, FLAGS_TLS_HANDSHAKE, USB_CHUNK_SIZE,
};
use crate::usb::UsbError;

/// Default all-zero 32-byte PSK provisioned on Goodix 53xc devices.
pub const DEFAULT_PSK: [u8; 32] = [0u8; 32];

/// SHA-256 of `DEFAULT_PSK`, returned by `preset_psk_read(0xbb020001, 32, 0)`.
pub const DEFAULT_PSK_SHA256: [u8; 32] = [
    0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77, 0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f, 0x8e, 0x20,
    0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3, 0x90, 0x2a, 0x59, 0x1d, 0x0d, 0x5f, 0x29, 0x25,
];

#[derive(Debug)]
pub enum TlsError {
    Usb(UsbError),
    OpenSsl(openssl::error::ErrorStack),
    Handshake(String),
    PskMismatch { actual_sha256: Vec<u8> },
    Io(io::Error),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usb(err) => write!(f, "USB error during TLS: {err}"),
            Self::OpenSsl(err) => write!(f, "OpenSSL error: {err}"),
            Self::Handshake(msg) => write!(f, "TLS-PSK handshake failed: {msg}"),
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

impl From<openssl::error::ErrorStack> for TlsError {
    fn from(value: openssl::error::ErrorStack) -> Self {
        Self::OpenSsl(value)
    }
}

impl From<io::Error> for TlsError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// In-memory duplex buffer used as the OpenSSL transport BIO.
#[derive(Debug, Default)]
struct MemBio {
    incoming: VecDeque<u8>,
    outgoing: Vec<u8>,
}

impl Read for MemBio {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.incoming.is_empty() {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "no TLS data yet"));
        }
        let mut n = 0;
        for slot in buf.iter_mut() {
            let Some(byte) = self.incoming.pop_front() else {
                break;
            };
            *slot = byte;
            n += 1;
        }
        Ok(n)
    }
}

impl Write for MemBio {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.outgoing.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct GoodixTlsSession {
    stream: SslStream<MemBio>,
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
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;
        builder.set_cipher_list("PSK:@SECLEVEL=0")?;
        builder.set_psk_server_callback(move |_ssl, _identity, psk_out| {
            let n = psk.len().min(psk_out.len());
            psk_out[..n].copy_from_slice(&psk[..n]);
            Ok(n)
        });
        let acceptor = builder.build();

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
        let client_hello_pack = usb.read_pack_timeout(Duration::from_secs(2))?;
        if client_hello_pack.flags != FLAGS_TLS_HANDSHAKE {
            return Err(UsbError::Protocol(ProtocolError::UnexpectedFlags {
                expected: FLAGS_TLS_HANDSHAKE,
                actual: client_hello_pack.flags,
            })
            .into());
        }

        let mut bio = MemBio::default();
        bio.incoming.extend(client_hello_pack.payload);

        // 2. Drive the OpenSSL server handshake state machine over Goodix 0xb0 USB packs.
        let mut handshake = acceptor.accept(bio);
        loop {
            match handshake {
                Ok(mut stream) => {
                    // Flush final Server ChangeCipherSpec + Finished to MCU if buffered.
                    flush_tls_handshake_out(usb, stream.get_mut())?;
                    std::thread::sleep(Duration::from_millis(10));
                    return Ok(Self { stream });
                }
                Err(HandshakeError::WouldBlock(mut mid)) => {
                    flush_tls_handshake_out(usb, mid.get_mut())?;
                    let pack = usb.read_pack_timeout(Duration::from_secs(2))?;
                    if pack.flags != FLAGS_TLS_HANDSHAKE {
                        return Err(UsbError::Protocol(ProtocolError::UnexpectedFlags {
                            expected: FLAGS_TLS_HANDSHAKE,
                            actual: pack.flags,
                        })
                        .into());
                    }
                    mid.get_mut().incoming.extend(pack.payload);
                    handshake = mid.handshake();
                }
                Err(HandshakeError::Failure(mid)) => {
                    return Err(TlsError::Handshake(mid.error().to_string()));
                }
                Err(HandshakeError::SetupFailure(err)) => {
                    return Err(TlsError::OpenSsl(err));
                }
            }
        }
    }

    /// Return the negotiated TLS version and cipher name.
    pub fn cipher_info(&self) -> String {
        let ver = self.stream.ssl().version_str();
        let cipher = self
            .stream
            .ssl()
            .current_cipher()
            .map(|c| c.name())
            .unwrap_or("unknown");
        format!("{ver} / {cipher}")
    }

    /// Feed an encrypted TLS Application Data record from the MCU and decrypt all plaintext bytes.
    pub fn decrypt_record(&mut self, record: &[u8]) -> Result<Vec<u8>, TlsError> {
        self.stream.get_mut().incoming.extend(record);
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(TlsError::Io(err)),
            }
        }
        Ok(out)
    }
}

fn flush_tls_handshake_out<T: crate::usb::GoodixTransport>(
    usb: &T,
    bio: &mut MemBio,
) -> Result<(), TlsError> {
    if bio.outgoing.is_empty() {
        return Ok(());
    }
    let data = std::mem::take(&mut bio.outgoing);
    let mut packed =
        protocol::encode_message_pack(FLAGS_TLS_HANDSHAKE, &data).map_err(UsbError::Protocol)?;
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
    use openssl::ssl::SslConnector;

    fn build_server_acceptor(psk: [u8; 32]) -> SslAcceptor {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        builder.set_cipher_list("PSK:@SECLEVEL=0").unwrap();
        builder.set_psk_server_callback(move |_ssl, _id, psk_out| {
            psk_out[..psk.len()].copy_from_slice(&psk);
            Ok(psk.len())
        });
        builder.build()
    }

    fn build_client_connector(psk: [u8; 32]) -> SslConnector {
        let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        builder
            .set_cipher_list("PSK-AES128-CBC-SHA256:@SECLEVEL=0")
            .unwrap();
        builder.set_psk_client_callback(move |_ssl, _hint, id_out, psk_out| {
            let id = b"goodix";
            id_out[..id.len()].copy_from_slice(id);
            id_out[id.len()] = 0;
            psk_out[..psk.len()].copy_from_slice(&psk);
            Ok(psk.len())
        });
        builder.build()
    }

    fn run_loopback_handshake(
        server_psk: [u8; 32],
        client_psk: [u8; 32],
    ) -> Result<(GoodixTlsSession, SslStream<MemBio>), String> {
        let acceptor = build_server_acceptor(server_psk);
        let connector = build_client_connector(client_psk);

        let mut client_hs = connector
            .configure()
            .unwrap()
            .connect("goodix", MemBio::default());
        let mut server_hs: Option<Result<SslStream<MemBio>, HandshakeError<MemBio>>> = None;

        for _ in 0..16 {
            // Transfer client -> server
            let c2s = match &mut client_hs {
                Ok(s) => std::mem::take(&mut s.get_mut().outgoing),
                Err(HandshakeError::WouldBlock(m)) => std::mem::take(&mut m.get_mut().outgoing),
                Err(HandshakeError::Failure(m)) => return Err(m.error().to_string()),
                Err(HandshakeError::SetupFailure(e)) => return Err(e.to_string()),
            };
            if !c2s.is_empty() {
                server_hs = Some(match server_hs {
                    None => {
                        let mut bio = MemBio::default();
                        bio.incoming.extend(c2s);
                        acceptor.accept(bio)
                    }
                    Some(Err(HandshakeError::WouldBlock(mut m))) => {
                        m.get_mut().incoming.extend(c2s);
                        m.handshake()
                    }
                    Some(other) => other,
                });
            }

            // Transfer server -> client
            if let Some(shs) = &mut server_hs {
                let s2c = match shs {
                    Ok(s) => std::mem::take(&mut s.get_mut().outgoing),
                    Err(HandshakeError::WouldBlock(m)) => std::mem::take(&mut m.get_mut().outgoing),
                    Err(HandshakeError::Failure(m)) => return Err(m.error().to_string()),
                    Err(HandshakeError::SetupFailure(e)) => return Err(e.to_string()),
                };
                if !s2c.is_empty() {
                    if let Err(HandshakeError::WouldBlock(mut m)) = client_hs {
                        m.get_mut().incoming.extend(s2c);
                        client_hs = m.handshake();
                    }
                }
            }

            if client_hs.is_ok() && matches!(server_hs, Some(Ok(_))) {
                if let (Ok(client), Some(Ok(server))) = (client_hs, server_hs) {
                    return Ok((GoodixTlsSession { stream: server }, client));
                }
                unreachable!();
            }
        }
        Err("handshake did not complete".into())
    }

    #[test]
    fn loopback_tls_psk_handshake_and_image_decrypt() {
        let (mut session, mut client) = run_loopback_handshake(DEFAULT_PSK, DEFAULT_PSK).unwrap();
        assert_eq!(session.cipher_info(), "TLSv1.2 / PSK-AES128-CBC-SHA256");

        let sample_image: Vec<u8> = (0..14256).map(|i| (i % 251) as u8).collect();
        client.write_all(&sample_image).unwrap();
        let encrypted_records = std::mem::take(&mut client.get_mut().outgoing);

        let decrypted = session.decrypt_record(&encrypted_records).unwrap();
        assert_eq!(decrypted, sample_image);
    }

    #[test]
    fn loopback_tls_psk_rejects_wrong_key() {
        let wrong_psk = [0x11u8; 32];
        assert!(run_loopback_handshake(DEFAULT_PSK, wrong_psk).is_err());
    }
}
