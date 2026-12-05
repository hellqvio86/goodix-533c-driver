//! Hardware-free integration tests exercising PSK verification over a mock GoodixTransport.

use std::time::Duration;

use goodix_533c::protocol::{McuMessage, MessagePack};
use goodix_533c::tls::{verify_default_psk, TlsError, DEFAULT_PSK_SHA256};
use goodix_533c::usb::{GoodixTransport, UsbError};

struct MockTransport {
    psk_response: Vec<u8>,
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
        Ok(vec![0u8; 32])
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
        Ok(())
    }

    fn mcu_get_image_tls_payload(&self, _request: &[u8]) -> Result<Vec<u8>, UsbError> {
        Err(UsbError::Timeout)
    }
}

#[test]
fn verify_default_psk_accepts_factory_all_zero_hash() {
    let mut resp = vec![0x00, 0x01, 0x00, 0x02, 0xbb, 0x20, 0x00, 0x00, 0x00];
    resp.extend_from_slice(&DEFAULT_PSK_SHA256);
    let mock = MockTransport { psk_response: resp };
    assert!(verify_default_psk(&mock).is_ok());
}

#[test]
fn verify_default_psk_rejects_non_default_hash() {
    let mut resp = vec![0x00, 0x01, 0x00, 0x02, 0xbb, 0x20, 0x00, 0x00, 0x00];
    resp.extend_from_slice(&[0xaa; 32]);
    let mock = MockTransport { psk_response: resp };
    let err = verify_default_psk(&mock).unwrap_err();
    assert!(matches!(err, TlsError::PskMismatch { .. }));
    assert!(err.to_string().contains("does not match"));
}

#[test]
fn verify_default_psk_rejects_short_or_error_status_response() {
    let mock = MockTransport {
        psk_response: vec![0x01; 41],
    };
    assert!(matches!(
        verify_default_psk(&mock),
        Err(TlsError::PskMismatch { .. })
    ));
}
