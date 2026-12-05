//! Hardened C-ABI bridge (`libgoodix_533c.so`) for `libfprint` / C consumers.

use std::cell::RefCell;
use std::ffi::{c_char, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::time::Duration;

use crate::capture::{
    calibrate, normalize_with_background, wait_and_capture_finger, CalibrationParams, CaptureError,
    SENSOR_HEIGHT, SENSOR_PIXELS, SENSOR_WIDTH,
};
use crate::tls::{verify_default_psk, GoodixTlsSession, TlsError, DEFAULT_PSK};
use crate::usb::{GoodixUsb, UsbError};

pub const GOODIX_533C_OK: i32 = 0;
pub const GOODIX_533C_ERR_INVALID_ARG: i32 = -1;
pub const GOODIX_533C_ERR_NOT_FOUND: i32 = -2;
pub const GOODIX_533C_ERR_USB: i32 = -3;
pub const GOODIX_533C_ERR_PSK_MISMATCH: i32 = -4;
pub const GOODIX_533C_ERR_TLS: i32 = -5;
pub const GOODIX_533C_ERR_CAPTURE: i32 = -6;
pub const GOODIX_533C_ERR_TIMEOUT: i32 = -7;
pub const GOODIX_533C_ERR_PANIC: i32 = -99;

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_last_error(msg: impl AsRef<str>) {
    let sanitized = msg.as_ref().replace('\0', " ");
    let cstr = CString::new(sanitized).unwrap_or_default();
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = cstr;
    });
}

fn clear_last_error() {
    set_last_error("");
}

/// Opaque handle to an initialized Goodix `27c6:533c` sensor session.
pub struct Goodix533cHandle {
    usb: GoodixUsb,
    tls: GoodixTlsSession,
    calib: CalibrationParams,
    background: Vec<u16>,
    firmware: String,
}

fn open_with_usb(usb_res: Result<GoodixUsb, UsbError>) -> Result<Goodix533cHandle, (i32, String)> {
    let usb = usb_res.map_err(|e| match e {
        UsbError::NotFound => (GOODIX_533C_ERR_NOT_FOUND, e.to_string()),
        UsbError::Timeout => (GOODIX_533C_ERR_TIMEOUT, e.to_string()),
        other => (GOODIX_533C_ERR_USB, other.to_string()),
    })?;

    let _ = usb.nop();
    let firmware = usb
        .firmware_version()
        .map_err(|e| (GOODIX_533C_ERR_USB, e.to_string()))?;
    verify_default_psk(&usb).map_err(|e| match e {
        TlsError::PskMismatch { .. } => (GOODIX_533C_ERR_PSK_MISMATCH, e.to_string()),
        other => (GOODIX_533C_ERR_TLS, other.to_string()),
    })?;
    usb.reset_sensor(20)
        .map_err(|e| (GOODIX_533C_ERR_USB, e.to_string()))?;
    let otp = usb
        .read_otp()
        .map_err(|e| (GOODIX_533C_ERR_USB, e.to_string()))?;
    let mut calib =
        CalibrationParams::from_otp(&otp).map_err(|e| (GOODIX_533C_ERR_CAPTURE, e.to_string()))?;
    let mut tls = GoodixTlsSession::connect(&usb, DEFAULT_PSK)
        .map_err(|e| (GOODIX_533C_ERR_TLS, e.to_string()))?;
    let background = calibrate(&usb, &mut tls, &mut calib)
        .map_err(|e| (GOODIX_533C_ERR_CAPTURE, e.to_string()))?;

    Ok(Goodix533cHandle {
        usb,
        tls,
        calib,
        background,
        firmware,
    })
}

/// Return a pointer to the thread-local NUL-terminated last error string (`""` if none).
/// The pointer remains valid until the next `goodix_533c_*` call on the same thread.
#[no_mangle]
pub extern "C" fn goodix_533c_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// Return sensor image width in pixels (108).
#[no_mangle]
pub extern "C" fn goodix_533c_width() -> u32 {
    SENSOR_WIDTH as u32
}

/// Return sensor image height in pixels (88).
#[no_mangle]
pub extern "C" fn goodix_533c_height() -> u32 {
    SENSOR_HEIGHT as u32
}

/// Open, verify PSK, calibrate, and establish a TLS-PSK session with the first Goodix 53xc sensor.
/// Returns `NULL` on failure; call `goodix_533c_last_error()` for details.
#[no_mangle]
pub extern "C" fn goodix_533c_open() -> *mut Goodix533cHandle {
    clear_last_error();
    match catch_unwind(|| open_with_usb(GoodixUsb::open_first())) {
        Ok(Ok(handle)) => Box::into_raw(Box::new(handle)),
        Ok(Err((_code, msg))) => {
            set_last_error(msg);
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("internal panic in goodix_533c_open");
            ptr::null_mut()
        }
    }
}

/// Open a specific Goodix 53xc sensor by USB bus number and device address.
/// Returns `NULL` on failure; call `goodix_533c_last_error()` for details.
#[no_mangle]
pub extern "C" fn goodix_533c_open_bus_addr(bus: u8, addr: u8) -> *mut Goodix533cHandle {
    clear_last_error();
    match catch_unwind(|| open_with_usb(GoodixUsb::open_bus_addr(bus, addr))) {
        Ok(Ok(handle)) => Box::into_raw(Box::new(handle)),
        Ok(Err((_code, msg))) => {
            set_last_error(msg);
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("internal panic in goodix_533c_open_bus_addr");
            ptr::null_mut()
        }
    }
}

/// Copy the NUL-terminated firmware version string into `out_buf` (up to `out_len` bytes).
/// Returns `GOODIX_533C_OK` (0) on success, or a negative `GOODIX_533C_ERR_*` code.
///
/// # Safety
/// `handle` must be a valid pointer returned by `goodix_533c_open*`, and `out_buf` must point
/// to a writable buffer of at least `out_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn goodix_533c_firmware_version(
    handle: *const Goodix533cHandle,
    out_buf: *mut c_char,
    out_len: usize,
) -> i32 {
    clear_last_error();
    if handle.is_null() || out_buf.is_null() || out_len == 0 {
        set_last_error("invalid argument: null pointer or zero buffer length");
        return GOODIX_533C_ERR_INVALID_ARG;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &*handle };
        let bytes = handle.firmware.as_bytes();
        let copy_len = bytes.len().min(out_len - 1);
        let dst = unsafe { slice::from_raw_parts_mut(out_buf.cast::<u8>(), out_len) };
        dst[..copy_len].copy_from_slice(&bytes[..copy_len]);
        dst[copy_len] = 0;
        GOODIX_533C_OK
    }));
    match res {
        Ok(code) => code,
        Err(_) => {
            set_last_error("internal panic in goodix_533c_firmware_version");
            GOODIX_533C_ERR_PANIC
        }
    }
}

/// Wait for a finger touch (up to `timeout_ms`) and write a normalized `108 * 88` 8-bit
/// grayscale image into `out_buf` (which must be at least `out_len >= 9504` bytes).
/// Returns `GOODIX_533C_OK` (0) on success, or a negative `GOODIX_533C_ERR_*` code.
///
/// # Safety
/// `handle` must be a valid pointer returned by `goodix_533c_open*`, and `out_buf` must point
/// to a writable buffer of at least `out_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn goodix_533c_capture(
    handle: *mut Goodix533cHandle,
    timeout_ms: u32,
    out_buf: *mut u8,
    out_len: usize,
) -> i32 {
    clear_last_error();
    if handle.is_null() || out_buf.is_null() || out_len < SENSOR_PIXELS {
        set_last_error("invalid argument: null pointer or buffer smaller than 9504 bytes");
        return GOODIX_533C_ERR_INVALID_ARG;
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &mut *handle };
        let out = unsafe { slice::from_raw_parts_mut(out_buf, SENSOR_PIXELS) };

        let timeout = Duration::from_millis(u64::from(timeout_ms));
        let finger =
            match wait_and_capture_finger(&handle.usb, &mut handle.tls, &handle.calib, timeout) {
                Ok(frame) => frame,
                Err(CaptureError::Usb(UsbError::Timeout)) => {
                    set_last_error("finger capture timed out");
                    return GOODIX_533C_ERR_TIMEOUT;
                }
                Err(err) => {
                    set_last_error(err.to_string());
                    return GOODIX_533C_ERR_CAPTURE;
                }
            };
        let normalized = normalize_with_background(&finger, &handle.background);
        if normalized.len() != SENSOR_PIXELS {
            set_last_error("unexpected normalized frame length");
            return GOODIX_533C_ERR_CAPTURE;
        }
        out.copy_from_slice(&normalized);
        GOODIX_533C_OK
    }));

    match res {
        Ok(code) => code,
        Err(_) => {
            set_last_error("internal panic in goodix_533c_capture");
            GOODIX_533C_ERR_PANIC
        }
    }
}

/// Put the sensor into sleep mode and free `handle`.
///
/// # Safety
/// `handle` must be `NULL` or a pointer returned by `goodix_533c_open*` that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn goodix_533c_close(handle: *mut Goodix533cHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { Box::from_raw(handle) };
        let _ = handle.usb.sleep_mode();
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn reports_gf5288_dimensions() {
        assert_eq!(goodix_533c_width(), 108);
        assert_eq!(goodix_533c_height(), 88);
    }

    #[test]
    fn capture_and_firmware_reject_null_and_set_last_error() {
        let mut small = [0u8; 16];
        let mut fw_buf = [0 as c_char; 32];
        unsafe {
            assert_eq!(
                goodix_533c_capture(ptr::null_mut(), 100, small.as_mut_ptr(), SENSOR_PIXELS),
                GOODIX_533C_ERR_INVALID_ARG
            );
            let msg = CStr::from_ptr(goodix_533c_last_error()).to_str().unwrap();
            assert!(msg.contains("invalid argument"));

            assert_eq!(
                goodix_533c_firmware_version(ptr::null(), fw_buf.as_mut_ptr(), fw_buf.len()),
                GOODIX_533C_ERR_INVALID_ARG
            );

            // Closing NULL must be a safe no-op
            goodix_533c_close(ptr::null_mut());
        }
    }
}
