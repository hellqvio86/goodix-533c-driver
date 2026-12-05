//! C-ABI bridge (`libgoodix_533c.so`) for `libfprint` / C consumers.

use std::ptr;
use std::slice;
use std::time::Duration;

use crate::capture::{
    CalibrationParams, SENSOR_HEIGHT, SENSOR_PIXELS, SENSOR_WIDTH, calibrate,
    normalize_with_background, wait_and_capture_finger,
};
use crate::tls::{DEFAULT_PSK, GoodixTlsSession};
use crate::usb::GoodixUsb;

/// Opaque handle to an initialized Goodix `27c6:533c` sensor session.
pub struct Goodix533cHandle {
    usb: GoodixUsb,
    tls: GoodixTlsSession,
    calib: CalibrationParams,
    background: Vec<u16>,
}

/// Return sensor image width in pixels (108).
#[unsafe(no_mangle)]
pub extern "C" fn goodix_533c_width() -> u32 {
    SENSOR_WIDTH as u32
}

/// Return sensor image height in pixels (88).
#[unsafe(no_mangle)]
pub extern "C" fn goodix_533c_height() -> u32 {
    SENSOR_HEIGHT as u32
}

/// Open, calibrate, and establish a TLS-PSK session with the first Goodix 53xc sensor.
/// Returns `NULL` on failure.
#[unsafe(no_mangle)]
pub extern "C" fn goodix_533c_open() -> *mut Goodix533cHandle {
    let result = (|| -> Result<Goodix533cHandle, ()> {
        let usb = GoodixUsb::open_first().map_err(|_| ())?;
        let _ = usb.nop();
        usb.reset_sensor(20).map_err(|_| ())?;
        let otp = usb.read_otp().map_err(|_| ())?;
        let mut calib = CalibrationParams::from_otp(&otp).map_err(|_| ())?;
        let mut tls = GoodixTlsSession::connect(&usb, DEFAULT_PSK).map_err(|_| ())?;
        let background = calibrate(&usb, &mut tls, &mut calib).map_err(|_| ())?;
        Ok(Goodix533cHandle {
            usb,
            tls,
            calib,
            background,
        })
    })();

    match result {
        Ok(handle) => Box::into_raw(Box::new(handle)),
        Err(()) => ptr::null_mut(),
    }
}

/// Wait for a finger touch (up to `timeout_ms`) and write a normalized `108 * 88` 8-bit
/// grayscale image into `out_buf` (which must be at least `out_len >= 9504` bytes).
/// Returns `0` on success, negative error code on failure.
///
/// # Safety
/// `handle` must be a valid pointer returned by `goodix_533c_open`, and `out_buf` must point
/// to a writable buffer of at least `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn goodix_533c_capture(
    handle: *mut Goodix533cHandle,
    timeout_ms: u32,
    out_buf: *mut u8,
    out_len: usize,
) -> i32 {
    if handle.is_null() || out_buf.is_null() || out_len < SENSOR_PIXELS {
        return -1;
    }
    let handle = unsafe { &mut *handle };
    let out = unsafe { slice::from_raw_parts_mut(out_buf, SENSOR_PIXELS) };

    let timeout = Duration::from_millis(timeout_ms as u64);
    let finger = match wait_and_capture_finger(&handle.usb, &mut handle.tls, &handle.calib, timeout)
    {
        Ok(frame) => frame,
        Err(_) => return -2,
    };
    let normalized = normalize_with_background(&finger, &handle.background);
    if normalized.len() != SENSOR_PIXELS {
        return -3;
    }
    out.copy_from_slice(&normalized);
    0
}

/// Put the sensor into sleep mode and free `handle`.
///
/// # Safety
/// `handle` must be `NULL` or a pointer returned by `goodix_533c_open` that has not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn goodix_533c_close(handle: *mut Goodix533cHandle) {
    if handle.is_null() {
        return;
    }
    let handle = unsafe { Box::from_raw(handle) };
    let _ = handle.usb.sleep_mode();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_gf5288_dimensions() {
        assert_eq!(goodix_533c_width(), 108);
        assert_eq!(goodix_533c_height(), 88);
    }

    #[test]
    fn capture_rejects_null_and_undersized_buffers() {
        let mut small = [0u8; 16];
        unsafe {
            assert_eq!(
                goodix_533c_capture(ptr::null_mut(), 100, small.as_mut_ptr(), SENSOR_PIXELS),
                -1
            );
            assert_eq!(
                goodix_533c_capture(ptr::null_mut(), 100, ptr::null_mut(), 0),
                -1
            );
            // Closing NULL must be a safe no-op
            goodix_533c_close(ptr::null_mut());
        }
    }
}
