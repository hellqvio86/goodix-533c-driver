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
pub const CMD_READ_SENSOR_REGISTER: u8 = 0x82;
pub const CMD_UPLOAD_CONFIG_MCU: u8 = 0x90;
pub const CMD_RESET: u8 = 0xa2;
pub const CMD_READ_OTP: u8 = 0xa6;
pub const CMD_FIRMWARE_VERSION: u8 = 0xa8;
pub const CMD_QUERY_MCU_STATE: u8 = 0xae;
pub const CMD_ACK: u8 = 0xb0;
pub const CMD_REQUEST_TLS_CONNECTION: u8 = 0xd0;
pub const CMD_PRESET_PSK_READ_R: u8 = 0xe4;

/// Provisioning-only opcodes, excluded from `ALLOWED_OPCODES` and only reachable
/// through the explicit opt-in `provision` CLI flow.
pub const CMD_MCU_ERASE_APP: u8 = 0xa4;
pub const CMD_WRITE_FIRMWARE: u8 = 0xf0;
pub const CMD_COMMIT_FIRMWARE: u8 = 0xf4;

pub const PROVISION_OPCODES: &[u8] = &[CMD_MCU_ERASE_APP, CMD_WRITE_FIRMWARE, CMD_COMMIT_FIRMWARE];

/// Strictly allowlisted MCU command opcodes that this driver is permitted to encode/send.
/// Flash/firmware/PSK-write opcodes (`0xa4` MCU_ERASE_APP, `0xe0` PRESET_PSK_WRITE_R,
/// `0xf0` WRITE_FIRMWARE, `0x80` WRITE_SENSOR_REGISTER) are intentionally excluded.
pub const ALLOWED_OPCODES: &[u8] = &[
    CMD_NOP,
    CMD_MCU_GET_IMAGE,
    CMD_MCU_SWITCH_TO_FDT_DOWN,
    CMD_MCU_SWITCH_TO_FDT_UP,
    CMD_MCU_SWITCH_TO_FDT_MODE,
    CMD_MCU_SWITCH_TO_SLEEP_MODE,
    CMD_READ_SENSOR_REGISTER,
    CMD_UPLOAD_CONFIG_MCU,
    CMD_RESET,
    CMD_READ_OTP,
    CMD_FIRMWARE_VERSION,
    CMD_QUERY_MCU_STATE,
    CMD_REQUEST_TLS_CONNECTION,
    CMD_PRESET_PSK_READ_R,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Truncated {
        expected: usize,
        actual: usize,
    },
    InvalidPackFlags(u8),
    InvalidPackChecksum {
        expected: u8,
        actual: u8,
    },
    UnexpectedFlags {
        expected: u8,
        actual: u8,
    },
    InvalidMessageLength(u16),
    InvalidMessageChecksum {
        expected: u8,
        actual: u8,
    },
    UnexpectedCommand {
        expected: u8,
        actual: u8,
    },
    InvalidAck(Vec<u8>),
    PayloadTooLarge(usize),
    OversizedPack {
        max: usize,
        actual: usize,
    },
    MissingReply {
        command: u8,
    },
    InvalidFdtReply {
        expected_len: usize,
        actual_len: usize,
    },
    UnexpectedEvent {
        expected_cmd: u8,
        actual_cmd: u8,
    },
    ForbiddenCommand(u8),
    ResetFailed,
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
            Self::InvalidPackFlags(flags) => {
                write!(f, "invalid message pack flags: 0x{flags:02x}")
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
            Self::InvalidFdtReply {
                expected_len,
                actual_len,
            } => {
                write!(
                    f,
                    "invalid FDT reply length: expected {expected_len} bytes, got {actual_len}"
                )
            }
            Self::UnexpectedEvent {
                expected_cmd,
                actual_cmd,
            } => {
                write!(
                    f,
                    "unexpected MCU event command: expected 0x{expected_cmd:02x}, got 0x{actual_cmd:02x}"
                )
            }
            Self::ForbiddenCommand(cmd) => {
                write!(
                    f,
                    "forbidden MCU opcode 0x{cmd:02x} (not in ALLOWED_OPCODES)"
                )
            }
            Self::ResetFailed => write!(f, "sensor reset failed"),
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

fn is_valid_pack_flags(flags: u8) -> bool {
    matches!(
        flags,
        FLAGS_MESSAGE_PROTOCOL | FLAGS_TLS_HANDSHAKE | FLAGS_TLS_DATA
    )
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
    if !is_valid_pack_flags(flags) {
        return Err(ProtocolError::InvalidPackFlags(flags));
    }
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
/// Rejects any opcode not in `ALLOWED_OPCODES`.
pub fn encode_mcu_message(
    command: u8,
    payload: &[u8],
    use_checksum: bool,
) -> Result<Vec<u8>, ProtocolError> {
    encode_mcu_message_with_allowlist(command, payload, use_checksum, ALLOWED_OPCODES)
}

fn encode_mcu_message_with_allowlist(
    command: u8,
    payload: &[u8],
    use_checksum: bool,
    allowlist: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if !allowlist.contains(&command) {
        return Err(ProtocolError::ForbiddenCommand(command));
    }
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
    pack_and_pad_usb(&inner)
}

/// Encode a provisioning-only MCU command (`0xa4`, `0xf0`, `0xf4`) into a 64-byte-padded USB packet.
pub fn encode_provision_usb_packet(command: u8, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let inner = encode_mcu_message_with_allowlist(command, payload, true, PROVISION_OPCODES)?;
    pack_and_pad_usb(&inner)
}

fn pack_and_pad_usb(inner: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut packed = encode_message_pack(FLAGS_MESSAGE_PROTOCOL, inner)?;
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
///
/// Header errors (`InvalidPackFlags`, `InvalidPackChecksum`, `OversizedPack`) are sticky:
/// subsequent `try_take_pack()` calls return the same error until `clear()` is called.
#[derive(Debug, Default)]
pub struct PackStream {
    buf: Vec<u8>,
    pad_owed: usize,
    sticky_error: Option<ProtocolError>,
}

impl PackStream {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            pad_owed: 0,
            sticky_error: None,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        self.consume_pending_padding();
    }

    /// Explicitly discard all buffered bytes, pending padding state, and any sticky error.
    pub fn clear(&mut self) {
        self.buf.clear();
        self.pad_owed = 0;
        self.sticky_error = None;
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    fn consume_pending_padding(&mut self) {
        if self.pad_owed == 0 || self.buf.is_empty() {
            return;
        }
        let limit = self.pad_owed.min(self.buf.len());
        let zero_len = self.buf[..limit].iter().take_while(|&&b| b == 0).count();
        if zero_len > 0 {
            self.buf.drain(..zero_len);
        }
        if zero_len < limit {
            // Encountered a non-zero byte (start of the next unpadded packet).
            self.pad_owed = 0;
        } else {
            self.pad_owed -= zero_len;
        }
    }

    /// Attempt to extract one complete outer `MessagePack` from the stream buffer.
    ///
    /// - Returns `Ok(None)` when more USB bytes are needed.
    /// - Returns `Err(InvalidPackFlags | InvalidPackChecksum | OversizedPack)` immediately once
    ///   the 4-byte header is available, without allocating or waiting for invalid lengths.
    ///   Header errors are sticky until `clear()` is called.
    /// - Retains any trailing bytes belonging to a following packet, while tracking and stripping
    ///   Goodix's trailing zero-padding up to the 64-byte USB chunk boundary even across splits.
    pub fn try_take_pack(&mut self) -> Result<Option<MessagePack>, ProtocolError> {
        if let Some(err) = &self.sticky_error {
            return Err(err.clone());
        }
        self.consume_pending_padding();
        if self.buf.len() < 4 {
            return Ok(None);
        }

        let flags = self.buf[0];
        if !is_valid_pack_flags(flags) {
            let err = ProtocolError::InvalidPackFlags(flags);
            self.sticky_error = Some(err.clone());
            return Err(err);
        }
        let expected_sum = self.buf[0]
            .wrapping_add(self.buf[1])
            .wrapping_add(self.buf[2]);
        if self.buf[3] != expected_sum {
            let err = ProtocolError::InvalidPackChecksum {
                expected: expected_sum,
                actual: self.buf[3],
            };
            self.sticky_error = Some(err.clone());
            return Err(err);
        }

        let length = u16::from_le_bytes([self.buf[1], self.buf[2]]) as usize;
        if length > MAX_OUTER_PAYLOAD {
            let err = ProtocolError::OversizedPack {
                max: MAX_OUTER_PAYLOAD,
                actual: length,
            };
            self.sticky_error = Some(err.clone());
            return Err(err);
        }

        let total = 4 + length;
        if self.buf.len() < total {
            return Ok(None);
        }

        let payload = self.buf[4..total].to_vec();
        self.buf.drain(..total);

        let rem = total % USB_CHUNK_SIZE;
        self.pad_owed = if rem == 0 { 0 } else { USB_CHUNK_SIZE - rem };
        self.consume_pending_padding();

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

    #[test]
    fn late_padding_must_not_produce_phantom_pack() {
        let p1 = encode_message_pack(FLAGS_MESSAGE_PROTOCOL, b"hello").unwrap();
        let mut s = PackStream::new();
        s.push(&p1);
        assert_eq!(s.try_take_pack().unwrap().unwrap().payload, b"hello");
        s.push(&vec![0u8; USB_CHUNK_SIZE - p1.len()]);
        assert_eq!(s.try_take_pack().unwrap(), None);
        assert_eq!(s.buffered_len(), 0);
    }

    #[test]
    fn rejects_unknown_and_zero_pack_flags() {
        let mut s = PackStream::new();
        s.push(&[0x00, 0x00, 0x00, 0x00]);
        assert!(matches!(
            s.try_take_pack(),
            Err(ProtocolError::InvalidPackFlags(0x00))
        ));
        // Sticky until clear()
        assert!(matches!(
            s.try_take_pack(),
            Err(ProtocolError::InvalidPackFlags(0x00))
        ));
        s.clear();
        assert_eq!(s.try_take_pack().unwrap(), None);
    }

    #[test]
    fn bad_header_error_is_sticky_until_clear() {
        let mut s = PackStream::new();
        s.push(&[FLAGS_MESSAGE_PROTOCOL, 0x04, 0x00, 0xff]);
        assert!(matches!(
            s.try_take_pack(),
            Err(ProtocolError::InvalidPackChecksum { .. })
        ));
        let valid = encode_message_pack(FLAGS_MESSAGE_PROTOCOL, b"ok").unwrap();
        s.push(&valid);
        assert!(matches!(
            s.try_take_pack(),
            Err(ProtocolError::InvalidPackChecksum { .. })
        ));
        s.clear();
        s.push(&valid);
        assert_eq!(s.try_take_pack().unwrap().unwrap().payload, b"ok");
    }

    #[test]
    fn exhaustive_split_three_padded_packs() {
        fn pad64(mut v: Vec<u8>) -> Vec<u8> {
            let rem = v.len() % USB_CHUNK_SIZE;
            if rem != 0 {
                v.resize(v.len() + (USB_CHUNK_SIZE - rem), 0);
            }
            v
        }

        let p1 = pad64(encode_message_pack(FLAGS_MESSAGE_PROTOCOL, b"alpha").unwrap());
        let p2 = pad64(encode_message_pack(FLAGS_TLS_HANDSHAKE, &[0x33; 70]).unwrap());
        let p3 = pad64(encode_message_pack(FLAGS_TLS_DATA, b"gamma-payload").unwrap());
        assert!(p2.len() > USB_CHUNK_SIZE);

        let mut stream = Vec::new();
        stream.extend_from_slice(&p1);
        stream.extend_from_slice(&p2);
        stream.extend_from_slice(&p3);
        let n = stream.len();

        let drain_all = |s: &mut PackStream| {
            let mut out = Vec::new();
            while let Some(pack) = s.try_take_pack().unwrap() {
                out.push(pack);
            }
            out
        };

        // Every 1-split point
        for i in 0..=n {
            let mut s = PackStream::new();
            let mut got = Vec::new();
            s.push(&stream[..i]);
            got.extend(drain_all(&mut s));
            s.push(&stream[i..]);
            got.extend(drain_all(&mut s));
            assert_eq!(got.len(), 3, "1-split at {i}");
            assert_eq!(got[0].flags, FLAGS_MESSAGE_PROTOCOL);
            assert_eq!(got[0].payload, b"alpha");
            assert_eq!(got[1].flags, FLAGS_TLS_HANDSHAKE);
            assert_eq!(got[1].payload, vec![0x33; 70]);
            assert_eq!(got[2].flags, FLAGS_TLS_DATA);
            assert_eq!(got[2].payload, b"gamma-payload");
            assert_eq!(s.buffered_len(), 0);
        }

        // Every 2-split point (step by 3 to keep test runtime fast while covering all offsets mod 3)
        for i in (0..=n).step_by(3) {
            for j in (i..=n).step_by(3) {
                let mut s = PackStream::new();
                let mut got = Vec::new();
                s.push(&stream[..i]);
                got.extend(drain_all(&mut s));
                s.push(&stream[i..j]);
                got.extend(drain_all(&mut s));
                s.push(&stream[j..]);
                got.extend(drain_all(&mut s));
                assert_eq!(got.len(), 3, "2-split at ({i}, {j})");
                assert_eq!(got[0].payload, b"alpha");
                assert_eq!(got[1].payload, vec![0x33; 70]);
                assert_eq!(got[2].payload, b"gamma-payload");
                assert_eq!(s.buffered_len(), 0);
            }
        }
    }

    #[test]
    fn only_allowlisted_opcodes_can_be_encoded() {
        for op in 0u8..=u8::MAX {
            let msg_res = encode_mcu_message(op, &[], true);
            let usb_res = encode_mcu_usb_packet(op, &[], true);
            if ALLOWED_OPCODES.contains(&op) {
                assert!(msg_res.is_ok(), "allowlisted opcode 0x{op:02x} failed");
                assert!(usb_res.is_ok(), "allowlisted USB opcode 0x{op:02x} failed");
            } else {
                assert_eq!(msg_res, Err(ProtocolError::ForbiddenCommand(op)));
                assert_eq!(usb_res, Err(ProtocolError::ForbiddenCommand(op)));
            }
        }
        // Explicitly verify dangerous flash/PSK/firmware opcodes are blocked.
        for forbidden in [0xa4u8, 0xe0, 0xf0, 0x80] {
            assert_eq!(
                encode_mcu_message(forbidden, &[], true),
                Err(ProtocolError::ForbiddenCommand(forbidden))
            );
        }
    }
}
