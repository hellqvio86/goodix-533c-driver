//! Opt-in firmware provisioning helpers for unprovisioned `TESTAPP` sensors.
//!
//! Extracted from clean-room analysis of `libfprint-tod-goodix-53xc-0.0.6.so`.
//! Never embeds or ships proprietary firmware; callers must supply a local
//! vendor `.so` or raw firmware blob explicitly.

use std::error::Error;
use std::fmt;
use std::thread;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::protocol::{ProtocolError, CMD_COMMIT_FIRMWARE, CMD_MCU_ERASE_APP, CMD_WRITE_FIRMWARE};
use crate::usb::{GoodixUsb, UsbError};

type HmacSha256 = Hmac<Sha256>;

/// Target application firmware version string expected in the vendor `.so`.
pub const TARGET_FIRMWARE_VERSION: &str = "GF5288_GM168SEC_APP_13016";
/// Exact byte length of the `GF5288_GM168SEC_APP_13016` blob in `0.0.6`.
pub const EMBEDDED_APP_LEN: usize = 26_454;
/// Maximum firmware payload bytes per `0xf0` chunk.
pub const FIRMWARE_CHUNK_SIZE: usize = 256;
/// Target type field in `0xf0` chunk header (`write_app` uses `2`).
const FIRMWARE_TARGET_APP: u32 = 2;
/// Wait after sending `0xa4` (`MCU_ERASE_APP`) for the bootloader to settle.
const IAP_SWITCH_WAIT: Duration = Duration::from_millis(1000);

#[derive(Debug)]
pub enum ProvisionError {
    InvalidImage(&'static str),
    UnexpectedFirmwareState(String),
    Usb(UsbError),
    Protocol(ProtocolError),
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidImage(msg) => write!(f, "invalid firmware image: {msg}"),
            Self::UnexpectedFirmwareState(msg) => {
                write!(f, "unexpected sensor firmware state: {msg}")
            }
            Self::Usb(err) => write!(f, "USB error during provisioning: {err}"),
            Self::Protocol(err) => write!(f, "protocol error during provisioning: {err}"),
        }
    }
}

impl Error for ProvisionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Usb(err) => Some(err),
            Self::Protocol(err) => Some(err),
            Self::InvalidImage(_) | Self::UnexpectedFirmwareState(_) => None,
        }
    }
}

impl From<UsbError> for ProvisionError {
    fn from(value: UsbError) -> Self {
        Self::Usb(value)
    }
}

impl From<ProtocolError> for ProvisionError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

/// Framed `GF5288_GM168SEC_APP_13016` image ready for `0xf0` streaming and `0xf4` commit.
#[derive(Debug, Clone)]
pub struct FramedFirmware {
    pub version: String,
    pub payload_len: u32,
    pub payload_crc32: u32,
    pub header_crc32: u32,
    pub framed_bytes: Vec<u8>,
}

/// Locate and extract the `GF5288_GM168SEC_APP_13016` blob from a local `libfprint-tod-goodix` `.so`.
pub fn extract_app_from_tod_so(so_bytes: &[u8]) -> Result<Vec<u8>, ProvisionError> {
    let ver_bytes = TARGET_FIRMWARE_VERSION.as_bytes();
    let ver_len = u8::try_from(ver_bytes.len())
        .map_err(|_| ProvisionError::InvalidImage("version string exceeds 255 bytes"))?;

    let mut needle = Vec::with_capacity(1 + ver_bytes.len());
    needle.push(ver_len);
    needle.extend_from_slice(ver_bytes);

    let offset = so_bytes
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
        .ok_or(ProvisionError::InvalidImage(
            "GF5288_GM168SEC_APP_13016 blob not found in .so",
        ))?;

    let end = offset
        .checked_add(EMBEDDED_APP_LEN)
        .ok_or(ProvisionError::InvalidImage("firmware offset overflow"))?;
    let slice = so_bytes
        .get(offset..end)
        .ok_or(ProvisionError::InvalidImage(
            "truncated GF5288_GM168SEC_APP_13016 blob in .so",
        ))?;

    Ok(slice.to_vec())
}

/// CRC-32/MPEG-2 (poly `0x04c11db7`, init `0xffffffff`, no reflection, no final XOR).
pub fn crc32_mpeg2(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04c1_1db7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Frame a raw vendor firmware blob (`[len, version..., payload..., 4B trailer]`) into
/// `[hdr_crc32(u32 LE), payload_len(u32 LE), payload_crc32(u32 LE), payload...]`.
pub fn build_framed_app(raw_blob: &[u8]) -> Result<FramedFirmware, ProvisionError> {
    let &ver_len_byte = raw_blob
        .first()
        .ok_or(ProvisionError::InvalidImage("empty firmware blob"))?;
    let ver_len = usize::from(ver_len_byte);
    let prefix_len = 1usize
        .checked_add(ver_len)
        .ok_or(ProvisionError::InvalidImage("invalid version prefix"))?;
    if raw_blob.len() <= prefix_len + 4 {
        return Err(ProvisionError::InvalidImage(
            "firmware blob too short for prefix and 4-byte trailer",
        ));
    }

    let version_bytes = raw_blob
        .get(1..prefix_len)
        .ok_or(ProvisionError::InvalidImage("truncated version prefix"))?;
    let version = std::str::from_utf8(version_bytes)
        .map_err(|_| ProvisionError::InvalidImage("non-UTF8 firmware version prefix"))?
        .to_owned();

    let payload = &raw_blob[prefix_len..raw_blob.len() - 4];
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ProvisionError::InvalidImage("firmware payload exceeds u32"))?;
    let payload_crc32 = crc32_mpeg2(payload);

    let mut framed_bytes = Vec::with_capacity(12 + payload.len());
    framed_bytes.extend_from_slice(&[0u8; 4]);
    framed_bytes.extend_from_slice(&payload_len.to_le_bytes());
    framed_bytes.extend_from_slice(&payload_crc32.to_le_bytes());
    let header_crc32 = crc32_mpeg2(&framed_bytes[4..12]);
    framed_bytes[0..4].copy_from_slice(&header_crc32.to_le_bytes());
    framed_bytes.extend_from_slice(payload);

    Ok(FramedFirmware {
        version,
        payload_len,
        payload_crc32,
        header_crc32,
        framed_bytes,
    })
}

/// Derive the 32-byte PMK HMAC key (`GetPmkHmac`) from a 32-byte PSK.
pub fn pmk_hmac_key(psk: &[u8; 32]) -> [u8; 32] {
    let mut seed_buf = [0u8; 0x44];
    seed_buf[1] = 0x20;
    seed_buf[0x23] = 0x20;
    seed_buf[0x24..0x44].copy_from_slice(psk);

    let digest = Sha256::digest(seed_buf);
    let mut key_64 = [0u8; 64];
    key_64[..32].copy_from_slice(&digest);

    let mut seq = [0u8; 64];
    for (idx, slot) in seq.iter_mut().enumerate() {
        *slot = (idx + 1) as u8;
    }

    // `key_64` is always 64 bytes, valid for HMAC-SHA256.
    let Ok(mut mac) = HmacSha256::new_from_slice(&key_64) else {
        return [0u8; 32];
    };
    mac.update(&seq);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Compute the 32-byte `0xf4` commit HMAC-SHA256 over the framed firmware image.
pub fn commit_digest(framed_image: &[u8], psk: &[u8; 32]) -> [u8; 32] {
    let key = pmk_hmac_key(psk);
    let Ok(mut mac) = HmacSha256::new_from_slice(&key) else {
        return [0u8; 32];
    };
    mac.update(framed_image);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Build `0xf0` chunk payloads (`[offset(u32 LE), len(u32 LE), target(u32 LE)=2, data...]`).
pub fn firmware_chunks(framed_image: &[u8]) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    for slice in framed_image.chunks(FIRMWARE_CHUNK_SIZE) {
        let mut msg = Vec::with_capacity(12 + slice.len());
        msg.extend_from_slice(&(offset as u32).to_le_bytes());
        msg.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        msg.extend_from_slice(&FIRMWARE_TARGET_APP.to_le_bytes());
        msg.extend_from_slice(slice);
        chunks.push(msg);
        offset += slice.len();
    }
    chunks
}

/// Flash a framed application image to a `TESTAPP` / `IAP` sensor and reset.
pub fn flash_app_to_device(
    dev: &GoodixUsb,
    framed: &FramedFirmware,
    commit_mac: &[u8; 32],
    force: bool,
) -> Result<String, ProvisionError> {
    dev.nop()?;
    let current_fw = dev.firmware_version()?;

    if !force && current_fw == TARGET_FIRMWARE_VERSION {
        return Err(ProvisionError::UnexpectedFirmwareState(format!(
            "sensor is already running {current_fw}; pass --force to re-flash"
        )));
    }
    if !force && !current_fw.contains("TESTAPP") && !current_fw.contains("IAP") {
        return Err(ProvisionError::UnexpectedFirmwareState(format!(
            "expected TESTAPP or IAP firmware, got {current_fw} (pass --force to override)"
        )));
    }

    if !current_fw.contains("IAP") {
        dev.send_provision_command(CMD_MCU_ERASE_APP, &[0x00, 0x32], false)?;
        thread::sleep(IAP_SWITCH_WAIT);

        let iap_fw = dev.firmware_version()?;
        if !iap_fw.contains("IAP") {
            return Err(ProvisionError::UnexpectedFirmwareState(format!(
                "sensor did not enter IAP mode after 0xa4 (reported {iap_fw})"
            )));
        }
    }

    for chunk in &firmware_chunks(&framed.framed_bytes) {
        dev.send_provision_command(CMD_WRITE_FIRMWARE, chunk, false)?;
    }

    dev.send_provision_command(CMD_COMMIT_FIRMWARE, commit_mac, false)?;

    dev.reset_sensor(20)?;
    thread::sleep(IAP_SWITCH_WAIT);
    Ok(dev.firmware_version()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_mpeg2_matches_standard_vector() {
        assert_eq!(crc32_mpeg2(b"123456789"), 0x0376_e6e7);
    }

    #[test]
    fn extract_and_frame_synthetic_app_produces_104_chunks() {
        let mut fake_so = vec![0xaa; 1024];
        let mut blob = Vec::with_capacity(EMBEDDED_APP_LEN);
        blob.push(TARGET_FIRMWARE_VERSION.len() as u8);
        blob.extend_from_slice(TARGET_FIRMWARE_VERSION.as_bytes());
        blob.resize(EMBEDDED_APP_LEN, 0x55);
        fake_so.extend_from_slice(&blob);
        fake_so.extend_from_slice(&[0xbb; 256]);

        let extracted = extract_app_from_tod_so(&fake_so).unwrap();
        assert_eq!(extracted.len(), EMBEDDED_APP_LEN);

        let framed = build_framed_app(&extracted).unwrap();
        assert_eq!(framed.version, TARGET_FIRMWARE_VERSION);
        assert_eq!(framed.payload_len as usize, EMBEDDED_APP_LEN - 26 - 4);
        assert_eq!(framed.framed_bytes.len(), 12 + framed.payload_len as usize);

        let chunks = firmware_chunks(&framed.framed_bytes);
        assert_eq!(chunks.len(), 104);
        assert_eq!(&chunks[0][0..12], &[0, 0, 0, 0, 0, 1, 0, 0, 2, 0, 0, 0]);
        assert_eq!(chunks[0].len(), 12 + 256);

        let mac = commit_digest(&framed.framed_bytes, &[0u8; 32]);
        assert_ne!(mac, [0u8; 32]);
        assert_eq!(mac, commit_digest(&framed.framed_bytes, &[0u8; 32]));
    }

    #[test]
    fn extract_rejects_missing_blob() {
        assert!(matches!(
            extract_app_from_tod_so(b"not a tod library"),
            Err(ProvisionError::InvalidImage(_))
        ));
    }
}
