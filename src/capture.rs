//! GF5288 (`27c6:533c`) OTP calibration, sensor config, FDT, and 12-bit image capture.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::tls::{GoodixTlsSession, TlsError};
use crate::usb::{GoodixTransport, UsbError};

pub const SENSOR_WIDTH: usize = 108;
pub const SENSOR_HEIGHT: usize = 88;
pub const SENSOR_PIXELS: usize = SENSOR_WIDTH * SENSOR_HEIGHT;
pub const PACKED_IMAGE_BYTES: usize = SENSOR_PIXELS * 3 / 2; // 14256 bytes (12-bit packed)
pub const FDT_BASE_LEN: usize = 24;
pub const FDT_REPLY_LEN: usize = 4 + FDT_BASE_LEN;
pub const TLS_FRAME_PREFIX_LEN: usize = 9;
/// Delay after FDT-down before capturing a finger frame so the finger settles flat.
pub const FINGER_SETTLE_DELAY: Duration = Duration::from_millis(150);

const TCODE_TAG: u16 = 0x005c;
const DAC_L_TAG: u16 = 0x0220;
const DELTA_DOWN_TAG: u16 = 0x0082;
const HV_VALUE: u8 = 0x06;

const OTP_HASH_TABLE: [u8; 256] = [
    0x00, 0x07, 0x0e, 0x09, 0x1c, 0x1b, 0x12, 0x15, 0x38, 0x3f, 0x36, 0x31, 0x24, 0x23, 0x2a, 0x2d,
    0x70, 0x77, 0x7e, 0x79, 0x6c, 0x6b, 0x62, 0x65, 0x48, 0x4f, 0x46, 0x41, 0x54, 0x53, 0x5a, 0x5d,
    0xe0, 0xe7, 0xee, 0xe9, 0xfc, 0xfb, 0xf2, 0xf5, 0xd8, 0xdf, 0xd6, 0xd1, 0xc4, 0xc3, 0xca, 0xcd,
    0x90, 0x97, 0x9e, 0x99, 0x8c, 0x8b, 0x82, 0x85, 0xa8, 0xaf, 0xa6, 0xa1, 0xb4, 0xb3, 0xba, 0xbd,
    0xc7, 0xc0, 0xc9, 0xce, 0xdb, 0xdc, 0xd5, 0xd2, 0xff, 0xf8, 0xf1, 0xf6, 0xe3, 0xe4, 0xed, 0xea,
    0xb7, 0xb0, 0xb9, 0xbe, 0xab, 0xac, 0xa5, 0xa2, 0x8f, 0x88, 0x81, 0x86, 0x93, 0x94, 0x9d, 0x9a,
    0x27, 0x20, 0x29, 0x2e, 0x3b, 0x3c, 0x35, 0x32, 0x1f, 0x18, 0x11, 0x16, 0x03, 0x04, 0x0d, 0x0a,
    0x57, 0x50, 0x59, 0x5e, 0x4b, 0x4c, 0x45, 0x42, 0x6f, 0x68, 0x61, 0x66, 0x73, 0x74, 0x7d, 0x7a,
    0x89, 0x8e, 0x87, 0x80, 0x95, 0x92, 0x9b, 0x9c, 0xb1, 0xb6, 0xbf, 0xb8, 0xad, 0xaa, 0xa3, 0xa4,
    0xf9, 0xfe, 0xf7, 0xf0, 0xe5, 0xe2, 0xeb, 0xec, 0xc1, 0xc6, 0xcf, 0xc8, 0xdd, 0xda, 0xd3, 0xd4,
    0x69, 0x6e, 0x67, 0x60, 0x75, 0x72, 0x7b, 0x7c, 0x51, 0x56, 0x5f, 0x58, 0x4d, 0x4a, 0x43, 0x44,
    0x19, 0x1e, 0x17, 0x10, 0x05, 0x02, 0x0b, 0x0c, 0x21, 0x26, 0x2f, 0x28, 0x3d, 0x3a, 0x33, 0x34,
    0x4e, 0x49, 0x40, 0x47, 0x52, 0x55, 0x5c, 0x5b, 0x76, 0x71, 0x78, 0x7f, 0x6a, 0x6d, 0x64, 0x63,
    0x3e, 0x39, 0x30, 0x37, 0x22, 0x25, 0x2c, 0x2b, 0x06, 0x01, 0x08, 0x0f, 0x1a, 0x1d, 0x14, 0x13,
    0xae, 0xa9, 0xa0, 0xa7, 0xb2, 0xb5, 0xbc, 0xbb, 0x96, 0x91, 0x98, 0x9f, 0x8a, 0x8d, 0x84, 0x83,
    0xde, 0xd9, 0xd0, 0xd7, 0xc2, 0xc5, 0xcc, 0xcb, 0xe6, 0xe1, 0xe8, 0xef, 0xfa, 0xfd, 0xf4, 0xf3,
];

const DEFAULT_CONFIG: [u8; 256] = [
    0x40, 0x11, 0x6c, 0x7d, 0x28, 0xa5, 0x28, 0xcd, 0x1c, 0xe9, 0x10, 0xf9, 0x00, 0xf9, 0x00, 0xf9,
    0x00, 0x04, 0x02, 0x00, 0x00, 0x08, 0x00, 0x11, 0x11, 0xba, 0x00, 0x01, 0x80, 0xca, 0x00, 0x07,
    0x00, 0x84, 0x00, 0xbe, 0xb2, 0x86, 0x00, 0xc5, 0xb9, 0x88, 0x00, 0xb5, 0xad, 0x8a, 0x00, 0x9d,
    0x95, 0x8c, 0x00, 0x00, 0xbe, 0x8e, 0x00, 0x00, 0xc5, 0x90, 0x00, 0x00, 0xb5, 0x92, 0x00, 0x00,
    0x9d, 0x94, 0x00, 0x00, 0xaf, 0x96, 0x00, 0x00, 0xbf, 0x98, 0x00, 0x00, 0xb6, 0x9a, 0x00, 0x00,
    0xa7, 0x30, 0x00, 0x6c, 0x1c, 0x50, 0x00, 0x01, 0x05, 0xd0, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00,
    0x00, 0x72, 0x00, 0x78, 0x56, 0x74, 0x00, 0x34, 0x12, 0x26, 0x00, 0x00, 0x12, 0x20, 0x00, 0x10,
    0x40, 0x12, 0x00, 0x03, 0x04, 0x02, 0x02, 0x16, 0x21, 0x2c, 0x02, 0x0a, 0x03, 0x2a, 0x01, 0x02,
    0x00, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x32, 0x00, 0x80, 0x00, 0x05, 0x04, 0x5c, 0x00, 0x00,
    0x01, 0x56, 0x00, 0x28, 0x20, 0x58, 0x00, 0x01, 0x00, 0x32, 0x00, 0x24, 0x02, 0x82, 0x00, 0x80,
    0x0c, 0x20, 0x02, 0x88, 0x0d, 0x2a, 0x01, 0x92, 0x07, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x14,
    0x00, 0x80, 0x00, 0x05, 0x04, 0x5c, 0x00, 0x00, 0x01, 0x56, 0x00, 0x08, 0x20, 0x58, 0x00, 0x03,
    0x00, 0x32, 0x00, 0x08, 0x04, 0x82, 0x00, 0x80, 0x0c, 0x20, 0x02, 0x88, 0x0d, 0x2a, 0x01, 0x18,
    0x04, 0x5c, 0x00, 0x80, 0x00, 0x54, 0x00, 0x00, 0x01, 0x62, 0x00, 0x09, 0x03, 0x64, 0x00, 0x18,
    0x00, 0x82, 0x00, 0x80, 0x0c, 0x20, 0x02, 0x88, 0x0d, 0x2a, 0x01, 0x18, 0x04, 0x5c, 0x00, 0x80,
    0x00, 0x52, 0x00, 0x08, 0x00, 0x54, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x4f,
];

#[derive(Debug)]
pub enum CaptureError {
    Usb(UsbError),
    Tls(TlsError),
    InvalidOtp(&'static str),
    InvalidFdtData(usize),
    ConfigUploadFailed,
    InvalidImagePayload(usize),
    Io(std::io::Error),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usb(err) => write!(f, "USB error: {err}"),
            Self::Tls(err) => write!(f, "TLS error: {err}"),
            Self::InvalidOtp(msg) => write!(f, "invalid OTP: {msg}"),
            Self::InvalidFdtData(len) => {
                write!(
                    f,
                    "invalid FDT data length: expected {FDT_BASE_LEN} bytes, got {len}"
                )
            }
            Self::ConfigUploadFailed => write!(f, "MCU rejected sensor config upload"),
            Self::InvalidImagePayload(len) => write!(f, "unexpected decrypted image size: {len}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for CaptureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Usb(err) => Some(err),
            Self::Tls(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<UsbError> for CaptureError {
    fn from(value: UsbError) -> Self {
        Self::Usb(value)
    }
}

impl From<TlsError> for CaptureError {
    fn from(value: TlsError) -> Self {
        Self::Tls(value)
    }
}

impl From<std::io::Error> for CaptureError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug, Clone)]
pub struct CalibrationParams {
    pub tcode: u16,
    pub delta_fdt: u16,
    pub delta_down: u16,
    pub delta_up: u16,
    pub delta_img: u16,
    pub dac_h: u16,
    pub dac_l: u16,
    pub fdt_base_down: [u8; FDT_BASE_LEN],
    pub fdt_base_manual: [u8; FDT_BASE_LEN],
}

impl CalibrationParams {
    pub fn from_otp(otp: &[u8]) -> Result<Self, CaptureError> {
        if otp.len() < 32 {
            return Err(CaptureError::InvalidOtp("expected 32-byte GF5288 OTP"));
        }

        let mut checksum = 0u8;
        for (idx, &byte) in otp[..32].iter().enumerate() {
            if idx != 25 {
                checksum = OTP_HASH_TABLE[(checksum ^ byte) as usize];
            }
        }
        if (!checksum) != otp[25] {
            return Err(CaptureError::InvalidOtp("OTP checksum mismatch"));
        }

        let diff = ((otp[17] >> 1) & 0x1f) as u16;
        let tcode = if otp[23] != 0 { otp[23] as u16 + 1 } else { 0 };

        let (delta_fdt, delta_down, delta_up) = if diff == 0 {
            (0, 0x0d, 0x0b)
        } else {
            let tmp = diff + 5;
            let tmp2 = (tmp * 0x32) >> 4;
            let delta_down = tmp2 / 3;
            (tmp2 / 5, delta_down, delta_down.saturating_sub(2))
        };

        let (dac_h, dac_l) = if otp[17] == 0 || otp[22] == 0 || otp[31] == 0 {
            (0x0097, 0x00d0)
        } else {
            let dac_h = (((otp[17] as u16) << 8) ^ (otp[22] as u16)) & 0x01ff;
            let dac_l = (((otp[17] as u16 & 0x40) << 2) ^ (otp[31] as u16)) & 0x01ff;
            (dac_h, dac_l)
        };

        Ok(Self {
            tcode,
            delta_fdt,
            delta_down,
            delta_up,
            delta_img: 0x00c8,
            dac_h,
            dac_l,
            fdt_base_down: [0u8; FDT_BASE_LEN],
            fdt_base_manual: [0u8; FDT_BASE_LEN],
        })
    }

    /// Build the 256-byte GF5288 sensor config patched with OTP calibration values.
    pub fn build_config(&self) -> [u8; 256] {
        let mut cfg = DEFAULT_CONFIG;
        replace_value_in_section(&mut cfg, 2, TCODE_TAG, self.tcode);
        replace_value_in_section(&mut cfg, 3, TCODE_TAG, self.tcode);
        replace_value_in_section(&mut cfg, 4, TCODE_TAG, self.tcode);
        replace_value_in_section(&mut cfg, 2, DAC_L_TAG, (self.dac_l << 4) | 8);
        replace_value_in_section(&mut cfg, 3, DAC_L_TAG, (self.dac_l << 4) | 8);
        replace_value_in_section(&mut cfg, 2, DELTA_DOWN_TAG, (self.delta_down << 8) | 0x80);
        fix_config_checksum(&mut cfg);
        cfg
    }
}

fn replace_value_in_section(config: &mut [u8; 256], section_num: usize, tag: u16, value: u16) {
    let base = config[1 + section_num * 2] as usize;
    let size = config[1 + section_num * 2 + 1] as usize;
    let [v_lo, v_hi] = value.to_le_bytes();

    let mut pos = base;
    while pos + 4 <= base + size && pos + 4 <= config.len() {
        let entry_tag = u16::from_le_bytes([config[pos], config[pos + 1]]);
        if entry_tag == tag {
            config[pos + 2] = v_lo;
            config[pos + 3] = v_hi;
        }
        pos += 4;
    }
}

fn fix_config_checksum(config: &mut [u8; 256]) {
    let mut sum: u16 = 0xa5a5;
    for chunk in config[..254].as_chunks::<2>().0 {
        sum = sum.wrapping_add(u16::from_le_bytes(*chunk));
    }
    let checksum = 0u16.wrapping_sub(sum);
    let [lo, hi] = checksum.to_le_bytes();
    config[254] = lo;
    config[255] = hi;
}

/// Convert raw 24-byte FDT readings into the 24-byte FDT base table.
pub fn generate_fdt_base(fdt_data: &[u8]) -> Result<[u8; FDT_BASE_LEN], CaptureError> {
    if fdt_data.len() != FDT_BASE_LEN {
        return Err(CaptureError::InvalidFdtData(fdt_data.len()));
    }
    let mut base = [0u8; FDT_BASE_LEN];
    for (i, chunk) in fdt_data
        .as_chunks::<2>()
        .0
        .iter()
        .take(FDT_BASE_LEN / 2)
        .enumerate()
    {
        let val = u16::from_le_bytes(*chunk);
        let encoded = ((val & 0xfffe).wrapping_mul(0x80)) | (val >> 1);
        let [lo, hi] = encoded.to_le_bytes();
        base[i * 2] = lo;
        base[i * 2 + 1] = hi;
    }
    Ok(base)
}

/// Unpack Goodix 12-bit packed image bytes (6 bytes -> 4 pixels) into 12-bit `u16` samples.
pub fn decode_12bit_image(data: &[u8]) -> Vec<u16> {
    let mut pixels = Vec::with_capacity((data.len() / 6) * 4);
    for chunk in data.as_chunks::<6>().0 {
        pixels.push((((chunk[0] & 0x0f) as u16) << 8) | chunk[1] as u16);
        pixels.push(((chunk[3] as u16) << 4) | ((chunk[0] >> 4) as u16));
        pixels.push((((chunk[5] & 0x0f) as u16) << 8) | chunk[2] as u16);
        pixels.push(((chunk[4] as u16) << 4) | ((chunk[5] >> 4) as u16));
    }
    pixels
}

/// Capture one encrypted image frame over an active TLS-PSK session.
pub fn capture_raw_frame<T: GoodixTransport + ?Sized>(
    usb: &T,
    tls: &mut GoodixTlsSession,
    tx_enable: bool,
    is_finger: bool,
    dac: u16,
) -> Result<Vec<u16>, CaptureError> {
    let mut op_code: u8 = if tx_enable { 0x01 } else { 0x81 };
    if is_finger {
        op_code |= 0x40;
    }
    let [dac_lo, dac_hi] = dac.to_le_bytes();
    let request = [op_code, HV_VALUE, dac_lo, dac_hi];

    let tls_pack = usb.mcu_get_image_tls_payload(&request)?;
    // Goodix 0xb2 packs carry a 9-byte MCU frame prefix before the TLS Application Data record.
    if tls_pack.len() <= TLS_FRAME_PREFIX_LEN + 5 {
        return Err(CaptureError::InvalidImagePayload(tls_pack.len()));
    }
    let decrypted = Zeroizing::new(tls.decrypt_frame(&tls_pack[TLS_FRAME_PREFIX_LEN..])?);
    // GF5288_GM168SEC_APP_13016 appends a 4-byte trailer after the 14,256 packed pixel bytes (14,260 total).
    if decrypted.len() < PACKED_IMAGE_BYTES || decrypted.len() > PACKED_IMAGE_BYTES + 4 {
        return Err(CaptureError::InvalidImagePayload(decrypted.len()));
    }
    Ok(decode_12bit_image(&decrypted[..PACKED_IMAGE_BYTES]))
}

/// Upload config, calibrate FDT base + background image, and return background frame.
pub fn calibrate<T: GoodixTransport + ?Sized>(
    usb: &T,
    tls: &mut GoodixTlsSession,
    calib: &mut CalibrationParams,
) -> Result<Vec<u16>, CaptureError> {
    let cfg = calib.build_config();
    if !usb.upload_config_mcu(&cfg)? {
        return Err(CaptureError::ConfigUploadFailed);
    }

    // Manual FDT reading (TX enabled): [op_code (0x0d), 0x01, fdt_base (24 bytes)]
    // Reply is 28 bytes: [irq_status (2B), touch_flag (2B), fdt_data (24B)].
    let mut fdt_req = [0u8; 2 + FDT_BASE_LEN];
    fdt_req[0] = 0x0d;
    fdt_req[1] = 0x01;
    fdt_req[2..].copy_from_slice(&calib.fdt_base_manual);
    let fdt_reply = usb.fdt_manual(&fdt_req)?;
    if fdt_reply.len() != FDT_REPLY_LEN {
        return Err(CaptureError::InvalidFdtData(fdt_reply.len()));
    }
    let base = generate_fdt_base(&fdt_reply[4..FDT_REPLY_LEN])?;
    calib.fdt_base_down = base;
    calib.fdt_base_manual = base;

    // Background frame (no finger) must use dac_l (dac_h saturates ~95% of pixels at 4095
    // when no finger is present). Residual 4x4 channel offset is equalized in normalization.
    let bg = capture_raw_frame(usb, tls, true, false, calib.dac_l)?;
    Ok(bg)
}

/// Wait for finger down via FDT and capture a live fingerprint frame.
pub fn wait_and_capture_finger<T: GoodixTransport>(
    usb: &T,
    tls: &mut GoodixTlsSession,
    calib: &CalibrationParams,
    timeout: Duration,
) -> Result<Vec<u16>, CaptureError> {
    let mut fdt_req = [0u8; 2 + FDT_BASE_LEN];
    fdt_req[0] = 0x0c;
    fdt_req[1] = 0x01;
    fdt_req[2..].copy_from_slice(&calib.fdt_base_down);
    let fdt_reply = usb.fdt_down(&fdt_req, timeout)?;
    if fdt_reply.len() != FDT_REPLY_LEN {
        return Err(CaptureError::InvalidFdtData(fdt_reply.len()));
    }
    std::thread::sleep(FINGER_SETTLE_DELAY);
    capture_raw_frame(usb, tls, true, true, calib.dac_h)
}

/// Normalize a captured sensor frame to 8-bit grayscale for viewing/matching.
///
/// For full `108x88` GF5288 frames:
/// 1. Equalizes the 4x4 readout channel offsets directly on the 12-bit finger frame
///    (avoiding saturated `dac_h` or mismatched `dac_l` background vignettes).
/// 2. Subtracts a local 17x17 box mean (high-pass filter, radius 8) to remove spatial
///    vignetting, uneven finger pressure, and thermal drift.
/// 3. Contrast-stretches interior pixels (2nd..98th percentile) and inverts so ridges
///    are dark on a light background (NBIS `mindtct` polarity).
pub fn normalize_with_background(frame: &[u16], background: &[u16]) -> Vec<u8> {
    if frame.is_empty() {
        return Vec::new();
    }

    let mut work: Vec<i32> = if frame.len() == SENSOR_PIXELS {
        frame.iter().map(|&f| f as i32).collect()
    } else {
        frame
            .iter()
            .zip(background.iter())
            .map(|(&f, &b)| f as i32 - b as i32)
            .collect()
    };
    if work.is_empty() {
        return Vec::new();
    }

    if work.len() == SENSOR_PIXELS {
        // 1. Equalize the 4x4 sub-grid readout channel offsets using interior pixels.
        let mut sums = [[0i64; 4]; 4];
        let mut counts = [[0i64; 4]; 4];
        let mut total_sum = 0i64;
        let mut total_count = 0i64;
        for y in 6..(SENSOR_HEIGHT - 6) {
            let row = y * SENSOR_WIDTH;
            for x in 6..(SENSOR_WIDTH - 6) {
                let v = work[row + x] as i64;
                sums[y % 4][x % 4] += v;
                counts[y % 4][x % 4] += 1;
                total_sum += v;
                total_count += 1;
            }
        }
        let overall = total_sum / total_count.max(1);
        let mut offsets = [[0i32; 4]; 4];
        for dy in 0..4 {
            for dx in 0..4 {
                let mean = sums[dy][dx] / counts[dy][dx].max(1);
                offsets[dy][dx] = (mean - overall) as i32;
            }
        }
        for y in 0..SENSOR_HEIGHT {
            let row = y * SENSOR_WIDTH;
            for x in 0..SENSOR_WIDTH {
                work[row + x] -= offsets[y % 4][x % 4];
            }
        }

        // 2. Local high-pass filter (subtract 17x17 local box mean, radius 8) using
        // a summed-area table for O(W*H) speed.
        const R: usize = 8;
        let stride = SENSOR_WIDTH + 1;
        let mut sat = vec![0i64; (SENSOR_HEIGHT + 1) * stride];
        for y in 0..SENSOR_HEIGHT {
            let mut row_sum = 0i64;
            for x in 0..SENSOR_WIDTH {
                row_sum += work[y * SENSOR_WIDTH + x] as i64;
                sat[(y + 1) * stride + (x + 1)] = sat[y * stride + (x + 1)] + row_sum;
            }
        }
        let mut hp = vec![0i32; SENSOR_PIXELS];
        for y in 0..SENSOR_HEIGHT {
            let y0 = y.saturating_sub(R);
            let y1 = (y + R + 1).min(SENSOR_HEIGHT);
            for x in 0..SENSOR_WIDTH {
                let x0 = x.saturating_sub(R);
                let x1 = (x + R + 1).min(SENSOR_WIDTH);
                let area_sum =
                    sat[y1 * stride + x1] - sat[y0 * stride + x1] - sat[y1 * stride + x0]
                        + sat[y0 * stride + x0];
                let count = ((y1 - y0) * (x1 - x0)) as i64;
                let local_mean = (area_sum / count.max(1)) as i32;
                hp[y * SENSOR_WIDTH + x] = work[y * SENSOR_WIDTH + x] - local_mean;
            }
        }
        work = hp;
    }

    let mut sample: Vec<i32> = if work.len() == SENSOR_PIXELS {
        let mut interior = Vec::with_capacity((SENSOR_WIDTH - 4) * (SENSOR_HEIGHT - 4));
        for y in 2..(SENSOR_HEIGHT - 2) {
            let row = y * SENSOR_WIDTH;
            interior.extend_from_slice(&work[row + 2..row + SENSOR_WIDTH - 2]);
        }
        interior
    } else {
        work.clone()
    };
    sample.sort_unstable();

    let lo_idx = (sample.len() * 2) / 100;
    let hi_idx = ((sample.len() * 98) / 100).min(sample.len() - 1);
    let lo = sample[lo_idx];
    let hi = sample[hi_idx];
    let span = (hi - lo).max(1);

    work.into_iter()
        .map(|v| {
            let norm = (((v.clamp(lo, hi) - lo) * 255) / span) as u8;
            255u8.saturating_sub(norm)
        })
        .collect()
}

fn validate_pgm_dimensions(
    width: usize,
    height: usize,
    pixel_len: usize,
) -> Result<(), CaptureError> {
    if width == 0 || height == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PGM dimensions must be non-zero",
        )
        .into());
    }
    let expected = width.checked_mul(height).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "PGM dimensions overflowed usize",
        )
    })?;
    if pixel_len != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("PGM pixel count {pixel_len} does not match {width}x{height}"),
        )
        .into());
    }
    Ok(())
}

/// Open a biometric output file with restrictive `0600` permissions, atomic `O_NOFOLLOW`,
/// and (unless `force` is true) exclusive creation (`create_new`).
fn open_biometric_writer(path: &Path, force: bool) -> Result<BufWriter<File>, CaptureError> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        #[cfg(target_os = "linux")]
        opts.custom_flags(0o400_000 | 0o2_000_000); // O_NOFOLLOW | O_CLOEXEC
    }

    Ok(BufWriter::new(opts.open(path)?))
}

/// Write an 8-bit binary PGM (P5) image (`0600` permissions, no symlink following, no overwrite).
pub fn write_pgm_u8(
    path: &Path,
    width: usize,
    height: usize,
    pixels: &[u8],
) -> Result<(), CaptureError> {
    write_pgm_u8_with_force(path, width, height, pixels, false)
}

/// Write an 8-bit binary PGM (P5) image (`0600` permissions, no symlink following).
pub fn write_pgm_u8_with_force(
    path: &Path,
    width: usize,
    height: usize,
    pixels: &[u8],
    force: bool,
) -> Result<(), CaptureError> {
    validate_pgm_dimensions(width, height, pixels.len())?;
    let mut writer = open_biometric_writer(path, force)?;
    write!(writer, "P5\n{width} {height}\n255\n")?;
    writer.write_all(pixels)?;
    writer.flush()?;
    Ok(())
}

/// Write a 12-bit ASCII PGM (P2, maxval 4095) image (`0600` permissions, no symlink following, no overwrite).
pub fn write_pgm_u12(
    path: &Path,
    width: usize,
    height: usize,
    pixels: &[u16],
) -> Result<(), CaptureError> {
    write_pgm_u12_with_force(path, width, height, pixels, false)
}

/// Write a 12-bit ASCII PGM (P2, maxval 4095) image (`0600` permissions, no symlink following).
pub fn write_pgm_u12_with_force(
    path: &Path,
    width: usize,
    height: usize,
    pixels: &[u16],
    force: bool,
) -> Result<(), CaptureError> {
    use std::fmt::Write as _;

    validate_pgm_dimensions(width, height, pixels.len())?;
    if let Some(&bad) = pixels.iter().find(|&&px| px > 4095) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("12-bit PGM sample {bad} exceeds maxval 4095"),
        )
        .into());
    }

    let mut writer = open_biometric_writer(path, force)?;
    write!(writer, "P2\n{width} {height}\n4095\n")?;
    let mut row_buf = Zeroizing::new(String::with_capacity(width.saturating_mul(5).min(4096)));
    for row in pixels.chunks(width) {
        row_buf.clear();
        for &px in row {
            let _ = write!(&mut *row_buf, "{px:4} ");
        }
        row_buf.push('\n');
        writer.write_all(row_buf.as_bytes())?;
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parses_real_gf5288_otp() {
        let otp: [u8; 32] = [
            0x48, 0xa6, 0x06, 0x4b, 0x50, 0xec, 0xd4, 0xf1, 0x28, 0x4d, 0x92, 0x6c, 0x02, 0x08,
            0x26, 0x48, 0xda, 0x18, 0x9a, 0x63, 0xa0, 0x9c, 0x8e, 0x8c, 0xa0, 0xfa, 0x9c, 0x00,
            0xe0, 0xc3, 0x84, 0xcb,
        ];
        let calib = CalibrationParams::from_otp(&otp).unwrap();
        assert_eq!(calib.tcode, 0x8d);
        assert_eq!(calib.dac_h, 0x8e);
        assert_eq!(calib.dac_l, 0xcb);
    }

    #[test]
    fn unpacks_12bit_pixels() {
        let raw = [0x21, 0x03, 0x04, 0x56, 0x78, 0x9a];
        let px = decode_12bit_image(&raw);
        assert_eq!(px.len(), 4);
        assert_eq!(px[0], 0x103);
        assert_eq!(px[1], 0x562);
        assert_eq!(px[2], 0xa04);
        assert_eq!(px[3], 0x789);
    }

    #[test]
    fn rejects_short_or_corrupted_otp() {
        assert!(matches!(
            CalibrationParams::from_otp(&[0u8; 16]),
            Err(CaptureError::InvalidOtp(_))
        ));

        let mut bad_otp = [
            0x48, 0xa6, 0x06, 0x4b, 0x50, 0xec, 0xd4, 0xf1, 0x28, 0x4d, 0x92, 0x6c, 0x02, 0x08,
            0x26, 0x48, 0xda, 0x18, 0x9a, 0x63, 0xa0, 0x9c, 0x8e, 0x8c, 0xa0, 0xfa, 0x9c, 0x00,
            0xe0, 0xc3, 0x84, 0xcb,
        ];
        bad_otp[0] ^= 0x01;
        assert!(matches!(
            CalibrationParams::from_otp(&bad_otp),
            Err(CaptureError::InvalidOtp(_))
        ));
    }

    #[test]
    fn build_config_produces_valid_checksum() {
        let otp: [u8; 32] = [
            0x48, 0xa6, 0x06, 0x4b, 0x50, 0xec, 0xd4, 0xf1, 0x28, 0x4d, 0x92, 0x6c, 0x02, 0x08,
            0x26, 0x48, 0xda, 0x18, 0x9a, 0x63, 0xa0, 0x9c, 0x8e, 0x8c, 0xa0, 0xfa, 0x9c, 0x00,
            0xe0, 0xc3, 0x84, 0xcb,
        ];
        let calib = CalibrationParams::from_otp(&otp).unwrap();
        let cfg = calib.build_config();
        let sum = cfg
            .as_chunks::<2>()
            .0
            .iter()
            .fold(0xa5a5u16, |acc, c| acc.wrapping_add(u16::from_le_bytes(*c)));
        assert_eq!(sum, 0, "config 16-bit checksum must sum to 0 with 0xa5a5");
    }

    #[test]
    fn generates_fdt_base_from_raw_readings() {
        let mut raw = [0u8; FDT_BASE_LEN];
        raw[0] = 0x24;
        raw[1] = 0x01; // 0x0124 -> (0x0124 * 0x80) | 0x0092 = 0x9292
        let base = generate_fdt_base(&raw).unwrap();
        assert_eq!(u16::from_le_bytes([base[0], base[1]]), 0x9292);
        assert!(matches!(
            generate_fdt_base(&raw[..10]),
            Err(CaptureError::InvalidFdtData(10))
        ));
    }

    #[test]
    fn normalizes_background_and_handles_flat_frames() {
        let bg = [100u16, 100, 100, 100];
        let frame = [100u16, 150, 200, 300];
        assert_eq!(
            normalize_with_background(&frame, &bg),
            vec![255, 192, 128, 0]
        );

        // Identical frames must not divide by zero
        assert_eq!(
            normalize_with_background(&bg, &bg),
            vec![255, 255, 255, 255]
        );
    }

    #[test]
    fn full_frame_normalization_removes_4x4_grid_and_vignette_preserving_ridges() {
        let mut frame = vec![0u16; SENSOR_PIXELS];
        let bg = vec![2000u16; SENSOR_PIXELS];
        for y in 0..SENSOR_HEIGHT {
            for x in 0..SENSOR_WIDTH {
                // Strong 4x4 readout offset (+/- 200) + strong linear vignette (0..1000)
                let grid = ((y % 4) * 70 + (x % 4) * 45) as i32;
                let vignette = ((x * 8 + y * 5) as i32).min(1000);
                // Synthetic 8-pixel-period vertical ridges (amplitude 120)
                let ridge = if (x % 8) < 4 { 120 } else { 0 };
                frame[y * SENSOR_WIDTH + x] = (1500 + grid + vignette + ridge) as u16;
            }
        }
        let out = normalize_with_background(&frame, &bg);
        assert_eq!(out.len(), SENSOR_PIXELS);

        // Ridge columns (x % 8 < 4) must be consistently darker than valley columns (x % 8 >= 4)
        let mut ridge_sum = 0u64;
        let mut ridge_cnt = 0u64;
        let mut valley_sum = 0u64;
        let mut valley_cnt = 0u64;
        for y in 12..(SENSOR_HEIGHT - 12) {
            for x in 12..(SENSOR_WIDTH - 12) {
                let v = u64::from(out[y * SENSOR_WIDTH + x]);
                if (x % 8) < 4 {
                    ridge_sum += v;
                    ridge_cnt += 1;
                } else {
                    valley_sum += v;
                    valley_cnt += 1;
                }
            }
        }
        let ridge_mean = ridge_sum / ridge_cnt;
        let valley_mean = valley_sum / valley_cnt;
        assert!(
            valley_mean > ridge_mean + 80,
            "expected dark ridges vs bright valleys (ridge_mean={ridge_mean}, valley_mean={valley_mean})"
        );

        // Saturated / flat full frames must not panic
        let saturated = vec![4095u16; SENSOR_PIXELS];
        assert_eq!(
            normalize_with_background(&saturated, &bg).len(),
            SENSOR_PIXELS
        );
    }

    #[test]
    fn writes_valid_pgm_u8_and_u12_files() {
        let dir = std::env::temp_dir();
        let p8 = dir.join("goodix_533c_test_u8.pgm");
        let p12 = dir.join("goodix_533c_test_u12.pgm");
        let _ = fs::remove_file(&p8);
        let _ = fs::remove_file(&p12);

        write_pgm_u8(&p8, 2, 2, &[0, 85, 170, 255]).unwrap();
        let bytes = fs::read(&p8).unwrap();
        assert!(bytes.starts_with(b"P5\n2 2\n255\n"));
        assert_eq!(&bytes[bytes.len() - 4..], &[0, 85, 170, 255]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p8).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Without --force, existing file must be refused.
        assert!(write_pgm_u8(&p8, 2, 2, &[1, 2, 3, 4]).is_err());
        // With --force, existing regular file can be overwritten.
        write_pgm_u8_with_force(&p8, 2, 2, &[1, 2, 3, 4], true).unwrap();
        let _ = fs::remove_file(&p8);

        write_pgm_u12(&p12, 2, 1, &[12, 4095]).unwrap();
        let text = fs::read_to_string(&p12).unwrap();
        assert!(text.starts_with("P2\n2 1\n4095\n"));
        assert!(text.contains("4095"));
        let _ = fs::remove_file(&p12);

        // Pre-existing symlink target must be refused even with force=true.
        #[cfg(unix)]
        {
            let target = dir.join("goodix_533c_symlink_target.pgm");
            let link = dir.join("goodix_533c_symlink.pgm");
            let _ = fs::remove_file(&link);
            let _ = fs::remove_file(&target);
            fs::write(&target, b"keep").unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(write_pgm_u8(&link, 1, 1, &[0]).is_err());
            assert!(write_pgm_u8_with_force(&link, 1, 1, &[0], true).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"keep");
            let _ = fs::remove_file(&link);
            let _ = fs::remove_file(&target);
        }

        // Invalid dimensions, overflow, mismatched length, and out-of-range 12-bit samples must fail cleanly.
        let invalid_path = dir.join("goodix_533c_invalid_dim.pgm");
        let _ = fs::remove_file(&invalid_path);
        assert!(write_pgm_u8(&invalid_path, 0, 1, &[]).is_err());
        assert!(write_pgm_u12(&invalid_path, 0, 1, &[]).is_err());
        assert!(write_pgm_u8(&invalid_path, usize::MAX, 2, &[]).is_err());
        assert!(write_pgm_u8(&invalid_path, 2, 2, &[1, 2, 3]).is_err());
        assert!(write_pgm_u12(&invalid_path, 1, 1, &[4096]).is_err());
        assert!(!invalid_path.exists());
    }

    #[test]
    fn boundary_and_constant_frames_do_not_panic_or_overflow() {
        let zeros = vec![0u16; SENSOR_PIXELS];
        let maxes = vec![4095u16; SENSOR_PIXELS];
        let constant = vec![2048u16; SENSOR_PIXELS];

        assert_eq!(
            normalize_with_background(&zeros, &zeros).len(),
            SENSOR_PIXELS
        );
        assert_eq!(
            normalize_with_background(&maxes, &zeros).len(),
            SENSOR_PIXELS
        );
        assert_eq!(
            normalize_with_background(&zeros, &maxes).len(),
            SENSOR_PIXELS
        );
        assert_eq!(
            normalize_with_background(&constant, &constant).len(),
            SENSOR_PIXELS
        );

        // Short / malformed 12-bit packed inputs must not panic
        assert!(decode_12bit_image(&[]).is_empty());
        assert!(decode_12bit_image(&[0xaa, 0xbb]).is_empty());
        assert_eq!(
            decode_12bit_image(&vec![0xffu8; PACKED_IMAGE_BYTES]).len(),
            SENSOR_PIXELS
        );
    }
}
