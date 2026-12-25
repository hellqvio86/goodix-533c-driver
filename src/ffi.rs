//! Hardened C-ABI bridge (`libgoodix_533c.so`) for `libfprint` / C consumers.

use std::cell::RefCell;
use std::ffi::{c_char, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::capture::{
    calibrate, capture_raw_frame, generate_fdt_base, normalize_with_background, CalibrationParams,
    CaptureError, FDT_BASE_LEN, FDT_REPLY_LEN, FINGER_SETTLE_DELAY, SENSOR_HEIGHT, SENSOR_PIXELS,
    SENSOR_WIDTH,
};
use crate::protocol::{CMD_MCU_SWITCH_TO_FDT_DOWN, CMD_MCU_SWITCH_TO_FDT_UP};
use crate::tls::{verify_default_psk, GoodixTlsSession, TlsError, DEFAULT_PSK};
use crate::usb::{GoodixTransport, GoodixUsb, UsbError};

pub const GOODIX_533C_ABI_VERSION: u32 = 1;

pub const GOODIX_533C_OK: i32 = 0;
pub const GOODIX_533C_ERR_INVALID_ARG: i32 = -1;
pub const GOODIX_533C_ERR_NOT_FOUND: i32 = -2;
pub const GOODIX_533C_ERR_USB: i32 = -3;
pub const GOODIX_533C_ERR_PSK_MISMATCH: i32 = -4;
pub const GOODIX_533C_ERR_TLS: i32 = -5;
pub const GOODIX_533C_ERR_CAPTURE: i32 = -6;
pub const GOODIX_533C_ERR_TIMEOUT: i32 = -7;
pub const GOODIX_533C_ERR_SESSION: i32 = -8;
pub const GOODIX_533C_ERR_ACCESS: i32 = -9;
pub const GOODIX_533C_ERR_PANIC: i32 = -99;

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
    static LAST_ERROR_CODE: RefCell<i32> = const { RefCell::new(GOODIX_533C_OK) };
}

fn set_last_error_with_code(code: i32, msg: impl AsRef<str>) {
    let sanitized = msg.as_ref().replace('\0', " ");
    let cstr = CString::new(sanitized).unwrap_or_default();
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = cstr;
    });
    LAST_ERROR_CODE.with(|slot| {
        *slot.borrow_mut() = code;
    });
}

fn fail(code: i32, msg: impl AsRef<str>) -> i32 {
    set_last_error_with_code(code, msg);
    code
}

fn clear_last_error() {
    set_last_error_with_code(GOODIX_533C_OK, "");
}

fn ffi_call(fn_name: &str, f: impl FnOnce() -> i32) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => fail(
            GOODIX_533C_ERR_PANIC,
            format!("internal panic in {fn_name}"),
        ),
    }
}

/// Opaque handle to an initialized Goodix `27c6:533c` sensor session.
pub struct Goodix533cHandle {
    usb: Box<dyn GoodixTransport>,
    tls: GoodixTlsSession,
    calib: CalibrationParams,
    background: Vec<u16>,
    firmware: String,
    fdt_down_armed: bool,
    fdt_up_armed: bool,
    last_fdt_up_base: [u8; FDT_BASE_LEN],
}

fn format_testapp_hint(firmware: &str, err: impl std::fmt::Display) -> String {
    if firmware.contains("TESTAPP") {
        format!(
            "{err} (firmware {firmware} is an unprovisioned factory image; provision once to GF5288_GM168SEC_APP_13016 — see README Troubleshooting)"
        )
    } else {
        err.to_string()
    }
}

impl Goodix533cHandle {
    /// Open and initialize a `Goodix533cHandle` over any `GoodixTransport` implementation.
    pub fn open_with_transport(usb: Box<dyn GoodixTransport>) -> Result<Self, (i32, String)> {
        // Best-effort wake/flush before querying firmware; device may already be awake.
        let _ = usb.nop();
        let firmware = usb
            .firmware_version()
            .map_err(|e| (GOODIX_533C_ERR_USB, e.to_string()))?;
        verify_default_psk(&*usb).map_err(|e| match e {
            TlsError::PskMismatch { .. } => (GOODIX_533C_ERR_PSK_MISMATCH, e.to_string()),
            other => (GOODIX_533C_ERR_TLS, other.to_string()),
        })?;
        usb.reset_sensor(20)
            .map_err(|e| (GOODIX_533C_ERR_USB, e.to_string()))?;
        let otp = usb
            .read_otp()
            .map_err(|e| (GOODIX_533C_ERR_USB, e.to_string()))?;
        let mut calib = CalibrationParams::from_otp(&otp)
            .map_err(|e| (GOODIX_533C_ERR_CAPTURE, format_testapp_hint(&firmware, e)))?;
        let mut tls = match GoodixTlsSession::connect(&*usb, DEFAULT_PSK) {
            Ok(tls) => tls,
            Err(e) => {
                // Sensor was reset/woken above; attempt best-effort sleep while preserving primary error.
                let _ = usb.sleep_mode();
                return Err((GOODIX_533C_ERR_TLS, format_testapp_hint(&firmware, e)));
            }
        };
        let background = match calibrate(&*usb, &mut tls, &mut calib) {
            Ok(bg) => bg,
            Err(e) => {
                let _ = usb.sleep_mode();
                return Err((GOODIX_533C_ERR_CAPTURE, e.to_string()));
            }
        };

        let last_fdt_up_base = calib.fdt_base_down;
        Ok(Self {
            usb,
            tls,
            calib,
            background,
            firmware,
            fdt_down_armed: false,
            fdt_up_armed: false,
            last_fdt_up_base,
        })
    }

    fn recover_session(&mut self) -> Result<(), (i32, String)> {
        self.fdt_down_armed = false;
        self.fdt_up_armed = false;
        self.usb.empty_buffer();
        self.usb.reset_sensor(20).map_err(|e| {
            (
                GOODIX_533C_ERR_SESSION,
                format!("session recovery reset failed: {e}"),
            )
        })?;
        let mut new_tls = GoodixTlsSession::connect(&*self.usb, DEFAULT_PSK).map_err(|e| {
            (
                GOODIX_533C_ERR_SESSION,
                format!("session recovery TLS failed: {e}"),
            )
        })?;
        let bg = calibrate(&*self.usb, &mut new_tls, &mut self.calib).map_err(|e| {
            (
                GOODIX_533C_ERR_SESSION,
                format!("session recovery calibrate failed: {e}"),
            )
        })?;
        self.tls = new_tls;
        self.background = bg;
        self.last_fdt_up_base = self.calib.fdt_base_down;
        Ok(())
    }
}

fn open_with_usb(usb_res: Result<GoodixUsb, UsbError>) -> Result<Goodix533cHandle, (i32, String)> {
    let usb = usb_res.map_err(|e| {
        if e.is_permission_denied() {
            (GOODIX_533C_ERR_ACCESS, e.to_string())
        } else {
            match e {
                UsbError::NotFound => (GOODIX_533C_ERR_NOT_FOUND, e.to_string()),
                UsbError::Timeout => (GOODIX_533C_ERR_TIMEOUT, e.to_string()),
                other => (GOODIX_533C_ERR_USB, other.to_string()),
            }
        }
    })?;
    Goodix533cHandle::open_with_transport(Box::new(usb))
}

/// Return the compiled C-ABI version (`GOODIX_533C_ABI_VERSION`).
#[no_mangle]
pub extern "C" fn goodix_533c_abi_version() -> u32 {
    GOODIX_533C_ABI_VERSION
}

/// Return a pointer to the thread-local NUL-terminated last error string (`""` if none).
/// The pointer remains valid until the next `goodix_533c_*` call on the same thread.
#[no_mangle]
pub extern "C" fn goodix_533c_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// Return the thread-local `Goodix533cStatus` code from the most recent `goodix_533c_*` call
/// on the calling thread (`GOODIX_533C_OK` if the last call succeeded).
#[no_mangle]
pub extern "C" fn goodix_533c_last_error_code() -> i32 {
    LAST_ERROR_CODE.with(|slot| *slot.borrow())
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

/// Open, verify PSK, calibrate, and establish a TLS-PSK session with the first Goodix `27c6:533c`
/// sensor, writing the opaque handle into `*out_handle` and returning a `Goodix533cStatus` code.
///
/// # Safety
/// `out_handle` must be a valid, non-null, properly aligned pointer to a `Goodix533cHandle *`.
#[no_mangle]
pub unsafe extern "C" fn goodix_533c_open_ex(out_handle: *mut *mut Goodix533cHandle) -> i32 {
    ffi_call("goodix_533c_open_ex", || {
        if out_handle.is_null() {
            return fail(
                GOODIX_533C_ERR_INVALID_ARG,
                "invalid argument: null out_handle pointer",
            );
        }
        unsafe { *out_handle = ptr::null_mut() };
        match open_with_usb(GoodixUsb::open_first()) {
            Ok(handle) => {
                unsafe { *out_handle = Box::into_raw(Box::new(handle)) };
                GOODIX_533C_OK
            }
            Err((code, msg)) => fail(code, msg),
        }
    })
}

/// Open a specific Goodix `27c6:533c` sensor by USB bus number and device address, writing the
/// opaque handle into `*out_handle` and returning a `Goodix533cStatus` code.
///
/// # Safety
/// `out_handle` must be a valid, non-null, properly aligned pointer to a `Goodix533cHandle *`.
#[no_mangle]
pub unsafe extern "C" fn goodix_533c_open_bus_addr_ex(
    bus: u8,
    addr: u8,
    out_handle: *mut *mut Goodix533cHandle,
) -> i32 {
    ffi_call("goodix_533c_open_bus_addr_ex", || {
        if out_handle.is_null() {
            return fail(
                GOODIX_533C_ERR_INVALID_ARG,
                "invalid argument: null out_handle pointer",
            );
        }
        unsafe { *out_handle = ptr::null_mut() };
        match open_with_usb(GoodixUsb::open_bus_addr(bus, addr)) {
            Ok(handle) => {
                unsafe { *out_handle = Box::into_raw(Box::new(handle)) };
                GOODIX_533C_OK
            }
            Err((code, msg)) => fail(code, msg),
        }
    })
}

/// Open, verify PSK, calibrate, and establish a TLS-PSK session with the first Goodix `27c6:533c`.
/// Returns `NULL` on failure; call `goodix_533c_last_error_code()` / `goodix_533c_last_error()`.
#[no_mangle]
pub extern "C" fn goodix_533c_open() -> *mut Goodix533cHandle {
    let mut handle = ptr::null_mut();
    let _ = unsafe { goodix_533c_open_ex(&mut handle) };
    handle
}

/// Open a specific Goodix `27c6:533c` sensor by USB bus number and device address.
/// Returns `NULL` on failure; call `goodix_533c_last_error_code()` / `goodix_533c_last_error()`.
#[no_mangle]
pub extern "C" fn goodix_533c_open_bus_addr(bus: u8, addr: u8) -> *mut Goodix533cHandle {
    let mut handle = ptr::null_mut();
    let _ = unsafe { goodix_533c_open_bus_addr_ex(bus, addr, &mut handle) };
    handle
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
    ffi_call("goodix_533c_firmware_version", || {
        if handle.is_null() || out_buf.is_null() || out_len == 0 || out_len > isize::MAX as usize {
            return fail(
                GOODIX_533C_ERR_INVALID_ARG,
                "invalid argument: null pointer, zero buffer length, or oversized length",
            );
        }
        let handle = unsafe { &*handle };
        let bytes = handle.firmware.as_bytes();
        let copy_len = bytes.len().min(out_len - 1);
        let dst = unsafe { slice::from_raw_parts_mut(out_buf.cast::<u8>(), out_len) };
        dst[..copy_len].copy_from_slice(&bytes[..copy_len]);
        dst[copy_len] = 0;
        GOODIX_533C_OK
    })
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
    ffi_call("goodix_533c_capture", || {
        if handle.is_null()
            || out_buf.is_null()
            || out_len < SENSOR_PIXELS
            || out_len > isize::MAX as usize
        {
            return fail(
                GOODIX_533C_ERR_INVALID_ARG,
                "invalid argument: null pointer, buffer smaller than 9504 bytes, or oversized length",
            );
        }

        let handle = unsafe { &mut *handle };
        let out = unsafe { slice::from_raw_parts_mut(out_buf, SENSOR_PIXELS) };

        if handle.tls.is_poisoned() {
            if let Err((code, msg)) = handle.recover_session() {
                return fail(code, msg);
            }
        }

        if handle.fdt_up_armed {
            handle.fdt_up_armed = false;
            let _ = handle.usb.nop();
            handle.usb.empty_buffer();
        }

        if !handle.fdt_down_armed {
            let mut fdt_req = [0u8; 2 + FDT_BASE_LEN];
            fdt_req[0] = 0x0c;
            fdt_req[1] = 0x01;
            fdt_req[2..].copy_from_slice(&handle.calib.fdt_base_down);
            if let Err(err) = handle.usb.arm_fdt_down(&fdt_req) {
                handle.usb.empty_buffer();
                return fail(
                    GOODIX_533C_ERR_CAPTURE,
                    format!("arm_fdt_down failed: {err}"),
                );
            }
            handle.fdt_down_armed = true;
        }

        let timeout = Duration::from_millis(u64::from(timeout_ms));
        let fdt_reply = match handle
            .usb
            .poll_fdt_event(CMD_MCU_SWITCH_TO_FDT_DOWN, timeout)
        {
            Ok(reply) => {
                handle.fdt_down_armed = false;
                reply
            }
            Err(UsbError::Timeout) => {
                return fail(GOODIX_533C_ERR_TIMEOUT, "finger capture timed out");
            }
            Err(err) => {
                handle.fdt_down_armed = false;
                handle.usb.empty_buffer();
                return fail(
                    GOODIX_533C_ERR_CAPTURE,
                    format!("poll_fdt_event failed: {err}"),
                );
            }
        };

        if fdt_reply.len() != FDT_REPLY_LEN {
            return fail(
                GOODIX_533C_ERR_CAPTURE,
                format!(
                    "invalid FDT-down reply length: expected {FDT_REPLY_LEN}, got {}",
                    fdt_reply.len()
                ),
            );
        }
        handle.last_fdt_up_base = match generate_fdt_base(&fdt_reply[4..FDT_REPLY_LEN]) {
            Ok(base) => base,
            Err(err) => return fail(GOODIX_533C_ERR_CAPTURE, err.to_string()),
        };

        std::thread::sleep(FINGER_SETTLE_DELAY);

        let finger = Zeroizing::new(
            match capture_raw_frame(
                &*handle.usb,
                &mut handle.tls,
                true,
                true,
                handle.calib.dac_h,
            ) {
                Ok(frame) => frame,
                Err(CaptureError::Tls(tls_err)) => {
                    // Attempt transparent TLS session recovery so the next capture call can succeed.
                    if let Err((code, msg)) = handle.recover_session() {
                        return fail(code, format!("{tls_err}; {msg}"));
                    }
                    return fail(GOODIX_533C_ERR_CAPTURE, tls_err.to_string());
                }
                Err(err) => {
                    handle.usb.empty_buffer();
                    return fail(GOODIX_533C_ERR_CAPTURE, err.to_string());
                }
            },
        );
        let normalized = Zeroizing::new(normalize_with_background(&finger, &handle.background));
        if normalized.len() != SENSOR_PIXELS {
            return fail(
                GOODIX_533C_ERR_CAPTURE,
                "unexpected normalized frame length",
            );
        }
        out.copy_from_slice(&normalized);
        GOODIX_533C_OK
    })
}

/// Wait for the finger to be lifted from the sensor (up to `timeout_ms`).
/// Keeps FDT-up armed across `GOODIX_533C_ERR_TIMEOUT` polls without resending USB commands.
///
/// # Safety
/// `handle` must be a valid pointer returned by `goodix_533c_open*`.
#[no_mangle]
pub unsafe extern "C" fn goodix_533c_wait_finger_up(
    handle: *mut Goodix533cHandle,
    timeout_ms: u32,
) -> i32 {
    ffi_call("goodix_533c_wait_finger_up", || {
        if handle.is_null() {
            return fail(GOODIX_533C_ERR_INVALID_ARG, "invalid argument: null handle");
        }

        let handle = unsafe { &mut *handle };

        if handle.fdt_down_armed {
            handle.fdt_down_armed = false;
            let _ = handle.usb.nop();
            handle.usb.empty_buffer();
        }

        if !handle.fdt_up_armed {
            let mut fdt_req = [0u8; 2 + FDT_BASE_LEN];
            fdt_req[0] = 0x0e;
            fdt_req[1] = 0x01;
            fdt_req[2..].copy_from_slice(&handle.last_fdt_up_base);
            if let Err(err) = handle.usb.arm_fdt_up(&fdt_req) {
                handle.usb.empty_buffer();
                return fail(GOODIX_533C_ERR_CAPTURE, format!("arm_fdt_up failed: {err}"));
            }
            handle.fdt_up_armed = true;
        }

        let timeout = Duration::from_millis(u64::from(timeout_ms));
        match handle.usb.poll_fdt_event(CMD_MCU_SWITCH_TO_FDT_UP, timeout) {
            Ok(_) => {
                handle.fdt_up_armed = false;
                GOODIX_533C_OK
            }
            Err(UsbError::Timeout) => fail(GOODIX_533C_ERR_TIMEOUT, "finger-up wait timed out"),
            Err(err) => {
                handle.fdt_up_armed = false;
                handle.usb.empty_buffer();
                fail(
                    GOODIX_533C_ERR_CAPTURE,
                    format!("poll_fdt_event (up) failed: {err}"),
                )
            }
        }
    })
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
        if handle.fdt_down_armed || handle.fdt_up_armed {
            let _ = handle.usb.nop();
            handle.usb.empty_buffer();
        }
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
                goodix_533c_open_ex(ptr::null_mut()),
                GOODIX_533C_ERR_INVALID_ARG
            );
            assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_INVALID_ARG);

            assert_eq!(
                goodix_533c_open_bus_addr_ex(1, 3, ptr::null_mut()),
                GOODIX_533C_ERR_INVALID_ARG
            );
            assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_INVALID_ARG);

            assert_eq!(
                goodix_533c_capture(ptr::null_mut(), 100, small.as_mut_ptr(), SENSOR_PIXELS),
                GOODIX_533C_ERR_INVALID_ARG
            );
            assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_INVALID_ARG);
            let msg = CStr::from_ptr(goodix_533c_last_error()).to_str().unwrap();
            assert!(msg.contains("invalid argument"));

            assert_eq!(goodix_533c_abi_version(), GOODIX_533C_ABI_VERSION);

            assert_eq!(
                goodix_533c_wait_finger_up(ptr::null_mut(), 100),
                GOODIX_533C_ERR_INVALID_ARG
            );
            assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_INVALID_ARG);

            assert_eq!(
                goodix_533c_firmware_version(ptr::null(), fw_buf.as_mut_ptr(), fw_buf.len()),
                GOODIX_533C_ERR_INVALID_ARG
            );
            assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_INVALID_ARG);

            assert_eq!(
                goodix_533c_firmware_version(
                    ptr::NonNull::dangling().as_ptr(),
                    fw_buf.as_mut_ptr(),
                    (isize::MAX as usize) + 1
                ),
                GOODIX_533C_ERR_INVALID_ARG
            );
            assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_INVALID_ARG);

            // Panic path must set GOODIX_533C_ERR_PANIC in last_error_code().
            let panic_rc = ffi_call("test_panic", || panic!("boom"));
            assert_eq!(panic_rc, GOODIX_533C_ERR_PANIC);
            assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_PANIC);

            // Closing NULL must be a safe no-op
            goodix_533c_close(ptr::null_mut());
        }
    }
}
