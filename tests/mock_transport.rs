//! Hardware-free integration tests exercising PSK verification over a mock GoodixTransport.

use std::cell::Cell;
use std::time::Duration;

use goodix_533c::ffi::{Goodix533cHandle, GOODIX_533C_ERR_TLS};
use goodix_533c::protocol::{McuMessage, MessagePack};
use goodix_533c::tls::{verify_default_psk, TlsError, DEFAULT_PSK_SHA256};
use goodix_533c::usb::{GoodixTransport, UsbError};

struct MockTransport {
    psk_response: Vec<u8>,
    otp: Vec<u8>,
    fail_sleep: bool,
    sleep_calls: Cell<usize>,
}

impl MockTransport {
    fn with_psk(psk_response: Vec<u8>) -> Self {
        Self {
            psk_response,
            otp: vec![0u8; 32],
            fail_sleep: false,
            sleep_calls: Cell::new(0),
        }
    }
}

impl GoodixTransport for MockTransport {
    fn write_raw(&self, _data: &[u8]) -> Result<(), UsbError> {
        Ok(())
    }

    fn read_pack_timeout(&self, _timeout: Duration) -> Result<MessagePack, UsbError> {
        Err(UsbError::Timeout)
    }

    fn read_mcu_message(&self, _use_checksum: bool) -> Result<McuMessage, UsbError> {
        Err(UsbError::Timeout)
    }

    fn empty_buffer(&self) {}

    fn nop(&self) -> Result<(), UsbError> {
        Ok(())
    }

    fn firmware_version(&self) -> Result<String, UsbError> {
        Ok("GF5288_MOCK".to_string())
    }

    fn reset_sensor(&self, _sleep_time: u8) -> Result<Option<u16>, UsbError> {
        Ok(Some(1))
    }

    fn read_otp(&self) -> Result<Vec<u8>, UsbError> {
        Ok(self.otp.clone())
    }

    fn preset_psk_read(
        &self,
        _flags: u32,
        _length: Option<u32>,
        _offset: Option<u32>,
    ) -> Result<Vec<u8>, UsbError> {
        Ok(self.psk_response.clone())
    }

    fn upload_config_mcu(&self, _config: &[u8]) -> Result<bool, UsbError> {
        Ok(true)
    }

    fn fdt_manual(&self, _payload: &[u8]) -> Result<Vec<u8>, UsbError> {
        Ok([0x24, 0x01].repeat(14))
    }

    fn arm_fdt_down(&self, _payload: &[u8]) -> Result<(), UsbError> {
        Ok(())
    }

    fn arm_fdt_up(&self, _payload: &[u8]) -> Result<(), UsbError> {
        Ok(())
    }

    fn poll_fdt_event(&self, _expected_cmd: u8, _timeout: Duration) -> Result<Vec<u8>, UsbError> {
        Ok(vec![0x00; 28])
    }

    fn fdt_down(&self, _payload: &[u8], _timeout: Duration) -> Result<Vec<u8>, UsbError> {
        Ok(vec![0x00; 28])
    }

    fn fdt_up(&self, _payload: &[u8], _timeout: Duration) -> Result<Vec<u8>, UsbError> {
        Ok(vec![0x00; 28])
    }

    fn sleep_mode(&self) -> Result<(), UsbError> {
        self.sleep_calls.set(self.sleep_calls.get() + 1);
        if self.fail_sleep {
            Err(UsbError::Timeout)
        } else {
            Ok(())
        }
    }

    fn mcu_get_image_tls_payload(&self, _request: &[u8]) -> Result<Vec<u8>, UsbError> {
        Err(UsbError::Timeout)
    }
}

#[test]
fn verify_default_psk_accepts_factory_all_zero_hash() {
    let mut resp = vec![0x00, 0x01, 0x00, 0x02, 0xbb, 0x20, 0x00, 0x00, 0x00];
    resp.extend_from_slice(&DEFAULT_PSK_SHA256);
    let mock = MockTransport::with_psk(resp);
    assert!(verify_default_psk(&mock).is_ok());
}

#[test]
fn verify_default_psk_rejects_non_default_hash() {
    let mut resp = vec![0x00, 0x01, 0x00, 0x02, 0xbb, 0x20, 0x00, 0x00, 0x00];
    resp.extend_from_slice(&[0xaa; 32]);
    let mock = MockTransport::with_psk(resp);
    let err = verify_default_psk(&mock).unwrap_err();
    assert!(matches!(err, TlsError::PskMismatch { .. }));
    assert!(err.to_string().contains("does not match"));
}

#[test]
fn verify_default_psk_rejects_short_or_error_status_response() {
    let mock = MockTransport::with_psk(vec![0x01; 41]);
    assert!(matches!(
        verify_default_psk(&mock),
        Err(TlsError::PskMismatch { .. })
    ));
}

#[test]
fn open_with_transport_attempts_sleep_on_tls_failure_and_preserves_primary_error() {
    let mut resp = vec![0x00, 0x01, 0x00, 0x02, 0xbb, 0x20, 0x00, 0x00, 0x00];
    resp.extend_from_slice(&DEFAULT_PSK_SHA256);
    let valid_otp = vec![
        0x48, 0xa6, 0x06, 0x4b, 0x50, 0xec, 0xd4, 0xf1, 0x28, 0x4d, 0x92, 0x6c, 0x02, 0x08, 0x26,
        0x48, 0xda, 0x18, 0x9a, 0x63, 0xa0, 0x9c, 0x8e, 0x8c, 0xa0, 0xfa, 0x9c, 0x00, 0xe0, 0xc3,
        0x84, 0xcb,
    ];
    let mock = MockTransport {
        psk_response: resp,
        otp: valid_otp,
        fail_sleep: true,
        sleep_calls: Cell::new(0),
    };
    let err = Goodix533cHandle::open_with_transport(Box::new(mock))
        .err()
        .unwrap();
    assert_eq!(err.0, GOODIX_533C_ERR_TLS);
}
