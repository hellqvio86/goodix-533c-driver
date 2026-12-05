//! Goodix 53xc wire protocol framing (outer message pack + inner MCU protocol).

use std::fmt;

pub const USB_CHUNK_SIZE: usize = 64;
/// Maximum outer Goodix payload size (largest legitimate frame is `0xb2` TLS image ~14.4 KiB).
pub const MAX_OUTER_PAYLOAD: usize = 16 * 1024;

pub const FLAGS_MESSAGE_PROTOCOL: u8 = 0xa0;
pub const FLAGS_TLS_HANDSHAKE: u8 = 0xb0;
pub const FLAGS_TLS_DATA: u8 = 0xb2;

pub const CMD_NOP: u8 = 0x00;
pub const CMD_MCU_GET_IMAGE: u8 = 0x20;
pub const CMD_MCU_SWITCH_TO_FDT_DOWN: u8 = 0x32;
pub const CMD_MCU_SWITCH_TO_FDT_UP: u8 = 0x34;
pub const CMD_MCU_SWITCH_TO_FDT_MODE: u8 = 0x36;
pub const CMD_MCU_SWITCH_TO_SLEEP_MODE: u8 = 0x60;
pub const CMD_MCU_SWITCH_TO_IDLE_MODE: u8 = 0x70;
pub const CMD_WRITE_SENSOR_REGISTER: u8 = 0x80;
pub const CMD_READ_SENSOR_REGISTER: u8 = 0x82;
pub const CMD_UPLOAD_CONFIG_MCU: u8 = 0x90;
pub const CMD_RESET: u8 = 0xa2;
pub const CMD_READ_OTP: u8 = 0xa6;
pub const CMD_FIRMWARE_VERSION: u8 = 0xa8;
pub const CMD_QUERY_MCU_STATE: u8 = 0xae;
pub const CMD_ACK: u8 = 0xb0;
pub const CMD_SET_DRV_STATE: u8 = 0xc4;
pub const CMD_REQUEST_TLS_CONNECTION: u8 = 0xd0;
pub const CMD_TLS_SUCCESSFULLY_ESTABLISHED: u8 = 0xd4;
pub const CMD_PRESET_PSK_READ_R: u8 = 0xe4;
pub const CMD_GET_IAP_VERSION: u8 = 0xf6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Truncated { expected: usize, actual: usize },
    InvalidPackChecksum { expected: u8, actual: u8 },
    UnexpectedFlags { expected: u8, actual: u8 },
    InvalidMessageLength(u16),
    InvalidMessageChecksum { expected: u8, actual: u8 },
    UnexpectedCommand { expected: u8, actual: u8 },
    InvalidAck(Vec<u8>),
    PayloadTooLarge(usize),
    OversizedPack { max: usize, actual: usize },
    MissingReply { command: u8 },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { expected, actual } => {
                write!(
                    f,
                    "truncated packet: expected at least {expected} bytes, got {actual}"
                )
            }
            Self::InvalidPackChecksum { expected, actual } => {
                write!(
                    f,
                    "invalid message pack checksum: expected 0x{expected:02x}, got 0x{actual:02x}"
                )
            }
            Self::UnexpectedFlags { expected, actual } => {
                write!(
                    f,
                    "unexpected pack flags: expected 0x{expected:02x}, got 0x{actual:02x}"
                )
            }
            Self::InvalidMessageLength(len) => write!(f, "invalid inner message length: {len}"),
            Self::InvalidMessageChecksum { expected, actual } => {
                write!(
                    f,
                    "invalid inner message checksum: expected 0x{expected:02x}, got 0x{actual:02x}"
                )
            }
            Self::UnexpectedCommand { expected, actual } => {
                write!(
                    f,
                    "unexpected command: expected 0x{expected:02x}, got 0x{actual:02x}"
                )
            }
            Self::InvalidAck(data) => write!(f, "invalid ACK payload: {data:02x?}"),
            Self::PayloadTooLarge(len) => write!(f, "payload too large for u16 length: {len}"),
            Self::OversizedPack { max, actual } => {
                write!(
                    f,
                    "outer message pack length {actual} exceeds maximum {max} bytes"
                )
            }
            Self::MissingReply { command } => {
                write!(
                    f,
                    "missing required response payload for command 0x{command:02x}"
                )
            }
        }
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagePack {
    pub flags: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McuMessage {
    pub command: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    pub command: u8,
    pub has_data: bool,
}

/// Encode an outer Goodix message pack (`[flags, len_lo, len_hi, hdr_sum, payload...]`).
pub fn encode_message_pack(flags: u8, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let len =
        u16::try_from(payload.len()).map_err(|_| ProtocolError::PayloadTooLarge(payload.len()))?;
    let [len_lo, len_hi] = len.to_le_bytes();
    let hdr_sum = flags.wrapping_add(len_lo).wrapping_add(len_hi);

    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(flags);
    out.push(len_lo);
    out.push(len_hi);
    out.push(hdr_sum);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode an outer Goodix message pack from raw USB bytes.
pub fn decode_message_pack(data: &[u8]) -> Result<MessagePack, ProtocolError> {
    if data.len() < 4 {
        return Err(ProtocolError::Truncated {
            expected: 4,
            actual: data.len(),
        });
    }

    let flags = data[0];
    let expected_sum = data[0].wrapping_add(data[1]).wrapping_add(data[2]);
    if data[3] != expected_sum {
        return Err(ProtocolError::InvalidPackChecksum {
            expected: expected_sum,
            actual: data[3],
        });
    }

    let length = u16::from_le_bytes([data[1], data[2]]) as usize;
    if length > MAX_OUTER_PAYLOAD {
        return Err(ProtocolError::OversizedPack {
            max: MAX_OUTER_PAYLOAD,
            actual: length,
        });
    }
    let total = 4 + length;
    if data.len() < total {
        return Err(ProtocolError::Truncated {
            expected: total,
            actual: data.len(),
        });
    }

    Ok(MessagePack {
        flags,
        payload: data[4..total].to_vec(),
    })
}

/// Encode an inner MCU message (`[cmd, (len+1)_lo, (len+1)_hi, payload..., checksum]`).
pub fn encode_mcu_message(
    command: u8,
    payload: &[u8],
    use_checksum: bool,
) -> Result<Vec<u8>, ProtocolError> {
    let len_plus_1 = u16::try_from(payload.len().saturating_add(1))
        .map_err(|_| ProtocolError::PayloadTooLarge(payload.len()))?;
    let [len_lo, len_hi] = len_plus_1.to_le_bytes();

    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(command);
    out.push(len_lo);
    out.push(len_hi);
    out.extend_from_slice(payload);

    let checksum = if use_checksum {
        let sum = out.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        0xaa_u8.wrapping_sub(sum)
    } else {
        0x88
    };
    out.push(checksum);
    Ok(out)
}

/// Decode an inner MCU message from an unpacked message payload.
pub fn decode_mcu_message(data: &[u8], use_checksum: bool) -> Result<McuMessage, ProtocolError> {
    if data.len() < 4 {
        return Err(ProtocolError::Truncated {
            expected: 4,
            actual: data.len(),
        });
    }

    let command = data[0];
    let len_plus_1 = u16::from_le_bytes([data[1], data[2]]);
    if len_plus_1 == 0 {
        return Err(ProtocolError::InvalidMessageLength(0));
    }

    let payload_len = (len_plus_1 - 1) as usize;
    let total = 3 + payload_len + 1;
    if data.len() < total {
        return Err(ProtocolError::Truncated {
            expected: total,
            actual: data.len(),
        });
    }

    let checksum_idx = 3 + payload_len;
    let expected_checksum = if use_checksum {
        let sum = data[..checksum_idx]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        0xaa_u8.wrapping_sub(sum)
    } else {
        0x88
    };

    if data[checksum_idx] != expected_checksum {
        return Err(ProtocolError::InvalidMessageChecksum {
            expected: expected_checksum,
            actual: data[checksum_idx],
        });
    }

    Ok(McuMessage {
        command,
        payload: data[3..checksum_idx].to_vec(),
    })
}

/// Encode a complete USB-ready MCU command packet (outer pack + inner message, zero-padded to 64-byte chunks).
pub fn encode_mcu_usb_packet(
    command: u8,
    payload: &[u8],
    use_checksum: bool,
) -> Result<Vec<u8>, ProtocolError> {
    let inner = encode_mcu_message(command, payload, use_checksum)?;
    let mut packed = encode_message_pack(FLAGS_MESSAGE_PROTOCOL, &inner)?;
    let rem = packed.len() % USB_CHUNK_SIZE;
    if rem != 0 {
        packed.resize(packed.len() + (USB_CHUNK_SIZE - rem), 0);
    }
    Ok(packed)
}

/// Decode a Goodix ACK payload (`CMD_ACK` = `0xb0`).
/// Requires bit 0 (ACK valid) and rejects unknown/reserved upper bits (`& !0x03`).
pub fn decode_ack(payload: &[u8]) -> Result<Ack, ProtocolError> {
    if payload.len() < 2 || (payload[1] & 0x01) == 0 || (payload[1] & !0x03) != 0 {
        return Err(ProtocolError::InvalidAck(payload.to_vec()));
    }
    Ok(Ack {
        command: payload[0],
        has_data: (payload[1] & 0x02) != 0,
    })
}

/// Validate that `msg` is a `CMD_ACK` echoing `expected_command` with a valid ACK status byte.
pub fn verify_ack_message(msg: &McuMessage, expected_command: u8) -> Result<Ack, ProtocolError> {
    if msg.command != CMD_ACK {
        return Err(ProtocolError::UnexpectedCommand {
            expected: CMD_ACK,
            actual: msg.command,
        });
    }
    let ack = decode_ack(&msg.payload)?;
    if ack.command != expected_command {
        return Err(ProtocolError::UnexpectedCommand {
            expected: expected_command,
            actual: ack.command,
        });
    }
    Ok(ack)
}

/// Persistent USB receive stream framer that reassembles split transfers and retains
/// trailing bytes belonging to subsequent packets.
#[derive(Debug, Default)]
pub struct PackStream {
    buf: Vec<u8>,
}

impl PackStream {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Explicitly discard all buffered bytes (used only on destructive desync recovery).
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Attempt to extract one complete outer `MessagePack` from the stream buffer.
    ///
    /// - Returns `Ok(None)` when more USB bytes are needed.
    /// - Returns `Err(InvalidPackChecksum | OversizedPack)` immediately once the 4-byte
    ///   header is available, without allocating or waiting for invalid lengths.
    /// - Retains any trailing bytes belonging to a following packet, while stripping
    ///   Goodix's trailing zero-padding up to the 64-byte USB chunk boundary when present.
    pub fn try_take_pack(&mut self) -> Result<Option<MessagePack>, ProtocolError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }

        let flags = self.buf[0];
        let expected_sum = self.buf[0]
            .wrapping_add(self.buf[1])
            .wrapping_add(self.buf[2]);
        if self.buf[3] != expected_sum {
            return Err(ProtocolError::InvalidPackChecksum {
                expected: expected_sum,
                actual: self.buf[3],
            });
        }

        let length = u16::from_le_bytes([self.buf[1], self.buf[2]]) as usize;
        if length > MAX_OUTER_PAYLOAD {
            return Err(ProtocolError::OversizedPack {
                max: MAX_OUTER_PAYLOAD,
                actual: length,
            });
        }

        let total = 4 + length;
        if self.buf.len() < total {
            return Ok(None);
        }

        let payload = self.buf[4..total].to_vec();

        // Goodix USB bulk-IN transfers pad each outer pack with 0x00 bytes to a 64-byte
        // chunk boundary. Consume that zero padding if present, while preserving any
        // immediately following non-zero packet bytes.
        let padded_total = total.div_ceil(USB_CHUNK_SIZE) * USB_CHUNK_SIZE;
        let consume = if self.buf.len() >= padded_total
            && self.buf[total..padded_total].iter().all(|&b| b == 0)
        {
            padded_total
        } else {
            total
        };
        self.buf.drain(..consume);

        Ok(Some(MessagePack { flags, payload }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_firmware_version_packet() {
        let usb_pkt = encode_mcu_usb_packet(CMD_FIRMWARE_VERSION, &[], true).unwrap();
        assert_eq!(usb_pkt.len(), USB_CHUNK_SIZE);

        // Outer pack: flags=0xa0, len=4 (0x04, 0x00), hdr_sum=0xa4
        assert_eq!(&usb_pkt[..4], &[0xa0, 0x04, 0x00, 0xa4]);
        // Inner msg: cmd=0xa8, len_plus_1=1 (0x01, 0x00), checksum=(0xaa - (0xa8+1)) = 0x01
        assert_eq!(&usb_pkt[4..8], &[0xa8, 0x01, 0x00, 0x01]);
        assert!(usb_pkt[8..].iter().all(|&b| b == 0));

        let pack = decode_message_pack(&usb_pkt).unwrap();
        assert_eq!(pack.flags, FLAGS_MESSAGE_PROTOCOL);
        let msg = decode_mcu_message(&pack.payload, true).unwrap();
        assert_eq!(msg.command, CMD_FIRMWARE_VERSION);
        assert!(msg.payload.is_empty());
    }

    #[test]
    fn roundtrip_payload_with_checksum_disabled() {
        let inner = encode_mcu_message(CMD_NOP, &[0x01, 0x02, 0x03], false).unwrap();
        assert_eq!(inner, vec![0x00, 0x04, 0x00, 0x01, 0x02, 0x03, 0x88]);
        let decoded = decode_mcu_message(&inner, false).unwrap();
        assert_eq!(decoded.command, CMD_NOP);
        assert_eq!(decoded.payload, vec![0x01, 0x02, 0x03]);
    }

    #[test]
    fn rejects_bad_pack_checksum() {
        let mut pkt = encode_message_pack(FLAGS_MESSAGE_PROTOCOL, &[1, 2, 3, 4]).unwrap();
        pkt[3] ^= 0xff;
        assert!(matches!(
            decode_message_pack(&pkt),
            Err(ProtocolError::InvalidPackChecksum { .. })
        ));
    }

    #[test]
    fn rejects_bad_inner_checksum() {
        let mut inner = encode_mcu_message(CMD_QUERY_MCU_STATE, &[0x55], true).unwrap();
        *inner.last_mut().unwrap() ^= 0x01;
        assert!(matches!(
            decode_mcu_message(&inner, true),
            Err(ProtocolError::InvalidMessageChecksum { .. })
        ));
    }

    #[test]
    fn decodes_ack_flags() {
        let ack = decode_ack(&[CMD_FIRMWARE_VERSION, 0x03]).unwrap();
        assert_eq!(
            ack,
            Ack {
                command: CMD_FIRMWARE_VERSION,
                has_data: true
            }
        );

        let ack_no_data = decode_ack(&[CMD_NOP, 0x01]).unwrap();
        assert_eq!(
            ack_no_data,
            Ack {
                command: CMD_NOP,
                has_data: false
            }
        );

        assert!(matches!(
            decode_ack(&[CMD_NOP, 0x00]),
            Err(ProtocolError::InvalidAck(_))
        ));
        assert!(matches!(decode_ack(&[]), Err(ProtocolError::InvalidAck(_))));
        assert!(matches!(
            decode_ack(&[CMD_NOP]),
            Err(ProtocolError::InvalidAck(_))
        ));
    }

    #[test]
    fn pads_multi_chunk_usb_packets_to_64_byte_boundary() {
        let payload = vec![0x42u8; 80];
        let usb_pkt = encode_mcu_usb_packet(CMD_UPLOAD_CONFIG_MCU, &payload, true).unwrap();
        assert_eq!(usb_pkt.len(), USB_CHUNK_SIZE * 2);

        let pack = decode_message_pack(&usb_pkt).unwrap();
        assert_eq!(pack.flags, FLAGS_MESSAGE_PROTOCOL);
        let msg = decode_mcu_message(&pack.payload, true).unwrap();
        assert_eq!(msg.command, CMD_UPLOAD_CONFIG_MCU);
        assert_eq!(msg.payload, payload);
    }

    #[test]
    fn rejects_truncated_and_invalid_length_packets() {
        assert!(matches!(
            decode_message_pack(&[0xa0, 0x01, 0x00]),
            Err(ProtocolError::Truncated {
                expected: 4,
                actual: 3
            })
        ));
        assert!(matches!(
            decode_message_pack(&[0xa0, 0x05, 0x00, 0xa5, 0x01, 0x02]),
            Err(ProtocolError::Truncated {
                expected: 9,
                actual: 6
            })
        ));
        assert!(matches!(
            decode_mcu_message(&[0xa8, 0x00, 0x00, 0x00], true),
            Err(ProtocolError::InvalidMessageLength(0))
        ));
        assert!(matches!(
            decode_mcu_message(&[0xa8, 0x05, 0x00, 0x01], true),
            Err(ProtocolError::Truncated {
                expected: 8,
                actual: 4
            })
        ));
    }

    #[test]
    fn handles_checksum_wrapping_with_large_byte_sums() {
        let payload = vec![0xffu8; 300];
        let inner = encode_mcu_message(CMD_UPLOAD_CONFIG_MCU, &payload, true).unwrap();
        let decoded = decode_mcu_message(&inner, true).unwrap();
        assert_eq!(decoded.command, CMD_UPLOAD_CONFIG_MCU);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn rejects_payload_larger_than_u16() {
        let huge = vec![0u8; (u16::MAX as usize) + 1];
        assert!(matches!(
            encode_message_pack(FLAGS_MESSAGE_PROTOCOL, &huge),
            Err(ProtocolError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            encode_mcu_message(CMD_NOP, &huge, true),
            Err(ProtocolError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn verify_ack_message_enforces_cmd_ack_and_valid_bits() {
        assert!(matches!(
            decode_ack(&[CMD_RESET, 0x05]),
            Err(ProtocolError::InvalidAck(_))
        ));
        let non_ack = McuMessage {
            command: CMD_RESET,
            payload: vec![CMD_RESET, 0x01],
        };
        assert!(matches!(
            verify_ack_message(&non_ack, CMD_RESET),
            Err(ProtocolError::UnexpectedCommand {
                expected: CMD_ACK,
                actual: CMD_RESET
            })
        ));
    }

    #[test]
    fn pack_stream_handles_split_coalesced_and_partial_transfers() {
        let p1 = encode_message_pack(FLAGS_MESSAGE_PROTOCOL, b"hello").unwrap();
        let p2 = encode_message_pack(FLAGS_TLS_HANDSHAKE, b"world123").unwrap();
        let p3 = encode_message_pack(FLAGS_TLS_DATA, &[0x55; 90]).unwrap();

        // Two complete unpadded packets in one transfer
        let mut s = PackStream::new();
        let mut combined = p1.clone();
        combined.extend_from_slice(&p2);
        s.push(&combined);
        assert_eq!(s.try_take_pack().unwrap().unwrap().payload, b"hello");
        assert_eq!(s.try_take_pack().unwrap().unwrap().payload, b"world123");
        assert_eq!(s.try_take_pack().unwrap(), None);

        // Two 64-byte padded packets in one transfer
        let mut padded1 = p1.clone();
        padded1.resize(USB_CHUNK_SIZE, 0);
        let mut padded2 = p2.clone();
        padded2.resize(USB_CHUNK_SIZE, 0);
        s.push(&padded1);
        s.push(&padded2);
        assert_eq!(s.try_take_pack().unwrap().unwrap().payload, b"hello");
        assert_eq!(s.try_take_pack().unwrap().unwrap().payload, b"world123");
        assert_eq!(s.buffered_len(), 0);

        // Split packet + complete packet + partial next packet
        s.push(&p3[..20]);
        assert_eq!(s.try_take_pack().unwrap(), None);
        let mut chunk2 = p3[20..].to_vec();
        chunk2.extend_from_slice(&p1[..3]);
        s.push(&chunk2);
        assert_eq!(s.try_take_pack().unwrap().unwrap().payload, vec![0x55; 90]);
        assert_eq!(s.try_take_pack().unwrap(), None);
        s.push(&p1[3..]);
        assert_eq!(s.try_take_pack().unwrap().unwrap().payload, b"hello");
        assert_eq!(s.buffered_len(), 0);
    }

    #[test]
    fn pack_stream_rejects_oversized_and_bad_checksum_immediately() {
        let mut s = PackStream::new();
        let len_bytes = 20000u16.to_le_bytes();
        let hdr_sum = FLAGS_TLS_DATA
            .wrapping_add(len_bytes[0])
            .wrapping_add(len_bytes[1]);
        s.push(&[FLAGS_TLS_DATA, len_bytes[0], len_bytes[1], hdr_sum]);
        assert!(matches!(
            s.try_take_pack(),
            Err(ProtocolError::OversizedPack {
                max: MAX_OUTER_PAYLOAD,
                actual: 20000
            })
        ));
        s.clear();
        assert_eq!(s.buffered_len(), 0);

        s.push(&[FLAGS_MESSAGE_PROTOCOL, 0x04, 0x00, 0xff]);
        assert!(matches!(
            s.try_take_pack(),
            Err(ProtocolError::InvalidPackChecksum { .. })
        ));
    }
}
