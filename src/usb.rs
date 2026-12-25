//! Pure-Rust USB bulk transport for Goodix 53xc sensors over `nusb` 0.2.

use std::cell::RefCell;
use std::error::Error;
use std::fmt;
use std::time::{Duration, Instant};

use nusb::transfer::{Buffer, Bulk, In, Out, TransferError};
use nusb::{Device, Endpoint, Interface, MaybeFuture};

use crate::protocol::{
    self, Ack, McuMessage, PackStream, ProtocolError, CMD_FIRMWARE_VERSION, CMD_MCU_GET_IMAGE,
    CMD_MCU_SWITCH_TO_FDT_DOWN, CMD_MCU_SWITCH_TO_FDT_MODE, CMD_MCU_SWITCH_TO_FDT_UP,
    CMD_MCU_SWITCH_TO_SLEEP_MODE, CMD_NOP, CMD_PRESET_PSK_READ_R, CMD_QUERY_MCU_STATE,
    CMD_READ_OTP, CMD_READ_SENSOR_REGISTER, CMD_RESET, CMD_UPLOAD_CONFIG_MCU,
    FLAGS_MESSAGE_PROTOCOL, FLAGS_TLS_DATA, USB_CHUNK_SIZE,
};
use crate::{GOODIX_VID, SUPPORTED_PIDS};

pub const INTERFACE_NUMBER: u8 = 0;
pub const EP_OUT: u8 = 0x01;
pub const EP_IN: u8 = 0x83;
const READ_BUFFER_SIZE: usize = 0x4000;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub enum UsbError {
    NotFound,
    Timeout,
    Cancelled,
    Stall,
    Disconnected,
    ShortWrite { expected: usize, actual: usize },
    Open(nusb::Error),
    Transfer(TransferError),
    Protocol(ProtocolError),
}

impl UsbError {
    /// Returns `true` when opening the USB device failed due to insufficient permissions.
    pub fn is_permission_denied(&self) -> bool {
        matches!(self, Self::Open(err) if err.kind() == nusb::ErrorKind::PermissionDenied)
    }
}

impl fmt::Display for UsbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "no supported Goodix 533c USB device found"),
            Self::Timeout => write!(f, "USB transfer timed out"),
            Self::Cancelled => write!(f, "USB transfer was cancelled"),
            Self::Stall => write!(f, "USB endpoint stalled"),
            Self::Disconnected => write!(f, "USB device was disconnected"),
            Self::ShortWrite { expected, actual } => {
                write!(
                    f,
                    "USB short write: expected {expected} bytes, wrote {actual}"
                )
            }
            Self::Open(err) => write!(f, "USB open/claim error: {err}"),
            Self::Transfer(err) => write!(f, "USB bulk transfer error: {err}"),
            Self::Protocol(err) => write!(f, "Goodix protocol error: {err}"),
        }
    }
}

impl Error for UsbError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Open(err) => Some(err),
            Self::Transfer(err) => Some(err),
            Self::Protocol(err) => Some(err),
            _ => None,
        }
    }
}

impl From<nusb::Error> for UsbError {
    fn from(value: nusb::Error) -> Self {
        Self::Open(value)
    }
}

impl From<TransferError> for UsbError {
    fn from(value: TransferError) -> Self {
        match value {
            TransferError::Stall => Self::Stall,
            TransferError::Disconnected => Self::Disconnected,
            TransferError::Cancelled => Self::Cancelled,
            other => Self::Transfer(other),
        }
    }
}

impl From<ProtocolError> for UsbError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

/// Transport abstraction over Goodix USB bulk I/O (enables hardware-free mock testing in CI).
pub trait GoodixTransport {
    fn write_raw(&self, data: &[u8]) -> Result<(), UsbError>;
    fn read_pack_timeout(&self, timeout: Duration) -> Result<protocol::MessagePack, UsbError>;
    fn read_mcu_message(&self, use_checksum: bool) -> Result<McuMessage, UsbError>;
    fn empty_buffer(&self);
    fn nop(&self) -> Result<(), UsbError>;
    fn firmware_version(&self) -> Result<String, UsbError>;
    fn reset_sensor(&self, sleep_time: u8) -> Result<Option<u16>, UsbError>;
    fn read_otp(&self) -> Result<Vec<u8>, UsbError>;
    fn preset_psk_read(
        &self,
        flags: u32,
        length: Option<u32>,
        offset: Option<u32>,
    ) -> Result<Vec<u8>, UsbError>;
    fn upload_config_mcu(&self, config: &[u8]) -> Result<bool, UsbError>;
    fn fdt_manual(&self, payload: &[u8]) -> Result<Vec<u8>, UsbError>;
    fn arm_fdt_down(&self, payload: &[u8]) -> Result<(), UsbError>;
    fn arm_fdt_up(&self, payload: &[u8]) -> Result<(), UsbError>;
    fn poll_fdt_event(&self, expected_cmd: u8, timeout: Duration) -> Result<Vec<u8>, UsbError>;
    fn fdt_down(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, UsbError>;
    fn fdt_up(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, UsbError>;
    fn sleep_mode(&self) -> Result<(), UsbError>;
    fn mcu_get_image_tls_payload(&self, request: &[u8]) -> Result<Vec<u8>, UsbError>;
}

pub struct GoodixUsb {
    _device: Device,
    _interface: Interface,
    ep_out: RefCell<Endpoint<Bulk, Out>>,
    ep_in: RefCell<Endpoint<Bulk, In>>,
    rx_stream: RefCell<PackStream>,
}

impl GoodixUsb {
    /// Open the first connected Goodix 53xc sensor and claim interface 0.
    pub fn open_first() -> Result<Self, UsbError> {
        let info = nusb::list_devices()
            .wait()?
            .find(|d| d.vendor_id() == GOODIX_VID && SUPPORTED_PIDS.contains(&d.product_id()))
            .ok_or(UsbError::NotFound)?;
        Self::open_device_info(info)
    }

    /// Open a specific Goodix 53xc sensor by USB bus number and device address.
    pub fn open_bus_addr(bus: u8, addr: u8) -> Result<Self, UsbError> {
        let info = nusb::list_devices()
            .wait()?
            .find(|d| {
                d.vendor_id() == GOODIX_VID
                    && SUPPORTED_PIDS.contains(&d.product_id())
                    && d.busnum() == bus
                    && d.device_address() == addr
            })
            .ok_or(UsbError::NotFound)?;
        Self::open_device_info(info)
    }

    fn open_device_info(info: nusb::DeviceInfo) -> Result<Self, UsbError> {
        if info.vendor_id() != GOODIX_VID || !SUPPORTED_PIDS.contains(&info.product_id()) {
            return Err(UsbError::NotFound);
        }
        let device = info.open().wait()?;
        let interface = device.claim_interface(INTERFACE_NUMBER).wait()?;
        let ep_out = interface.endpoint::<Bulk, Out>(EP_OUT)?;
        let ep_in = interface.endpoint::<Bulk, In>(EP_IN)?;
        let usb = Self {
            _device: device,
            _interface: interface,
            ep_out: RefCell::new(ep_out),
            ep_in: RefCell::new(ep_in),
            rx_stream: RefCell::new(PackStream::new()),
        };
        usb.empty_buffer();
        Ok(usb)
    }

    /// Destructively clear buffered receive bytes and drain stale EP 3 IN transfers (bounded).
    pub fn empty_buffer(&self) {
        self.rx_stream.borrow_mut().clear();
        for _ in 0..32 {
            if self.read_raw_timeout(Duration::from_millis(100)).is_err() {
                break;
            }
        }
    }

    /// Write raw bytes in 64-byte bulk OUT transfers and verify full write length.
    pub fn write_raw(&self, data: &[u8]) -> Result<(), UsbError> {
        let mut ep = self.ep_out.borrow_mut();
        for chunk in data.chunks(USB_CHUNK_SIZE) {
            let mut buf = Vec::with_capacity(USB_CHUNK_SIZE);
            buf.extend_from_slice(chunk);
            if buf.len() < USB_CHUNK_SIZE {
                buf.resize(USB_CHUNK_SIZE, 0);
            }
            let expected = buf.len();
            let completion = ep.transfer_blocking(Buffer::from(buf), DEFAULT_TIMEOUT);
            let actual = completion.actual_len;
            match completion.status {
                Ok(()) => {
                    if actual != expected {
                        return Err(UsbError::ShortWrite { expected, actual });
                    }
                }
                Err(TransferError::Cancelled) => return Err(UsbError::Timeout),
                Err(other) => return Err(UsbError::from(other)),
            }
        }
        Ok(())
    }

    /// Read one bulk IN transfer from EP 3 IN with timeout.
    pub fn read_raw_timeout(&self, timeout: Duration) -> Result<Vec<u8>, UsbError> {
        let mut ep = self.ep_in.borrow_mut();
        let buf = ep.allocate(READ_BUFFER_SIZE);
        let started = Instant::now();
        let completion = ep.transfer_blocking(buf, timeout);
        match completion.into_result() {
            Ok(completed) => Ok(completed.into_vec()),
            Err(TransferError::Cancelled) => {
                // nusb reports transfer_blocking timeouts as TransferError::Cancelled.
                if started.elapsed() >= timeout.saturating_sub(Duration::from_millis(10)) {
                    Err(UsbError::Timeout)
                } else {
                    Err(UsbError::Cancelled)
                }
            }
            Err(other) => Err(UsbError::from(other)),
        }
    }

    /// Read one bulk IN transfer with default timeout.
    pub fn read_raw(&self) -> Result<Vec<u8>, UsbError> {
        self.read_raw_timeout(DEFAULT_TIMEOUT)
    }

    /// Read and decode one raw outer MessagePack (for MCU or TLS frames) using the
    /// persistent receive stream buffer and a single absolute deadline.
    pub fn read_pack_timeout(&self, timeout: Duration) -> Result<protocol::MessagePack, UsbError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(pack) = self.rx_stream.borrow_mut().try_take_pack()? {
                return Ok(pack);
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(UsbError::Timeout);
            };
            if remaining.is_zero() {
                return Err(UsbError::Timeout);
            }
            let chunk = self.read_raw_timeout(remaining)?;
            if !chunk.is_empty() {
                self.rx_stream.borrow_mut().push(&chunk);
            }
        }
    }

    /// Read and decode one MCU message pack.
    pub fn read_mcu_message(&self, use_checksum: bool) -> Result<McuMessage, UsbError> {
        let pack = self.read_pack_timeout(DEFAULT_TIMEOUT)?;
        if pack.flags != FLAGS_MESSAGE_PROTOCOL {
            return Err(ProtocolError::UnexpectedFlags {
                expected: FLAGS_MESSAGE_PROTOCOL,
                actual: pack.flags,
            }
            .into());
        }
        Ok(protocol::decode_mcu_message(&pack.payload, use_checksum)?)
    }

    /// Send an MCU command, verify ACK, and return the response message if present.
    pub fn send_command(
        &self,
        command: u8,
        payload: &[u8],
        expect_data: bool,
    ) -> Result<(Ack, Option<McuMessage>), UsbError> {
        let packet = protocol::encode_mcu_usb_packet(command, payload, true)?;
        self.send_encoded_command(command, &packet, expect_data)
    }

    /// Send a provisioning-only MCU command (`0xa4`, `0xf0`, `0xf4`), verify ACK, and return reply.
    pub fn send_provision_command(
        &self,
        command: u8,
        payload: &[u8],
        expect_data: bool,
    ) -> Result<(Ack, Option<McuMessage>), UsbError> {
        let packet = protocol::encode_provision_usb_packet(command, payload)?;
        self.send_encoded_command(command, &packet, expect_data)
    }

    fn send_encoded_command(
        &self,
        command: u8,
        packet: &[u8],
        expect_data: bool,
    ) -> Result<(Ack, Option<McuMessage>), UsbError> {
        self.write_raw(packet)?;

        let ack_msg = self.read_mcu_message(true)?;
        let ack = protocol::verify_ack_message(&ack_msg, command)?;

        if expect_data || ack.has_data {
            let reply = self.read_mcu_message(true)?;
            if reply.command != command {
                return Err(ProtocolError::UnexpectedCommand {
                    expected: command,
                    actual: reply.command,
                }
                .into());
            }
            Ok((ack, Some(reply)))
        } else {
            Ok((ack, None))
        }
    }

    /// Read-only NOP ping (optional ACK within 100ms).
    pub fn nop(&self) -> Result<(), UsbError> {
        let packet = protocol::encode_mcu_usb_packet(CMD_NOP, &[0x00, 0x00, 0x00, 0x00], false)?;
        self.write_raw(&packet)?;
        let _ = self.read_pack_timeout(Duration::from_millis(100));
        Ok(())
    }

    /// Read-only firmware version query (`0xa8`).
    pub fn firmware_version(&self) -> Result<String, UsbError> {
        let (_, reply) = self.send_command(CMD_FIRMWARE_VERSION, &[0x00, 0x00], true)?;
        let msg = reply.ok_or(ProtocolError::MissingReply {
            command: CMD_FIRMWARE_VERSION,
        })?;
        let trimmed = msg
            .payload
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .collect::<Vec<_>>();
        Ok(String::from_utf8_lossy(&trimmed).into_owned())
    }

    /// Reset sensor only (does not reset MCU).
    pub fn reset_sensor(&self, sleep_time: u8) -> Result<Option<u16>, UsbError> {
        let flags = 0x01 | (0x01 << 2);
        let (_, reply) = self.send_command(CMD_RESET, &[flags, sleep_time], true)?;
        let payload = reply
            .ok_or(ProtocolError::MissingReply { command: CMD_RESET })?
            .payload;
        if payload.is_empty() || payload[0] != 0x01 {
            return Err(ProtocolError::ResetFailed.into());
        }
        let number = if payload.len() >= 3 {
            Some(u16::from_le_bytes([payload[1], payload[2]]))
        } else {
            None
        };
        Ok(number)
    }

    /// Read sensor register (`0x82`).
    pub fn read_sensor_register(&self, address: u16, length: u8) -> Result<Vec<u8>, UsbError> {
        let [lo, hi] = address.to_le_bytes();
        let (_, reply) =
            self.send_command(CMD_READ_SENSOR_REGISTER, &[0x00, lo, hi, length], true)?;
        Ok(reply
            .ok_or(ProtocolError::MissingReply {
                command: CMD_READ_SENSOR_REGISTER,
            })?
            .payload)
    }

    /// Read sensor OTP calibration data (`0xa6`).
    pub fn read_otp(&self) -> Result<Vec<u8>, UsbError> {
        let (_, reply) = self.send_command(CMD_READ_OTP, &[0x00, 0x00], true)?;
        Ok(reply
            .ok_or(ProtocolError::MissingReply {
                command: CMD_READ_OTP,
            })?
            .payload)
    }

    /// Read-only MCU state query (`0xae`).
    pub fn query_mcu_state(&self) -> Result<(), UsbError> {
        let _ = self.send_command(CMD_QUERY_MCU_STATE, &[0x01, 0x01, 0x01], false)?;
        Ok(())
    }

    /// Read-only PSK hash / metadata query (`0xe4`).
    pub fn preset_psk_read(
        &self,
        flags: u32,
        length: Option<u32>,
        offset: Option<u32>,
    ) -> Result<Vec<u8>, UsbError> {
        let mut payload = Vec::with_capacity(16);
        if let (Some(len), Some(off)) = (length, offset) {
            payload.extend_from_slice(&len.to_le_bytes());
            payload.extend_from_slice(&off.to_le_bytes());
        }
        payload.extend_from_slice(&flags.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        let (_, reply) = self.send_command(CMD_PRESET_PSK_READ_R, &payload, true)?;
        Ok(reply
            .ok_or(ProtocolError::MissingReply {
                command: CMD_PRESET_PSK_READ_R,
            })?
            .payload)
    }

    /// Upload 256-byte GF5288 sensor configuration to MCU (`0x90`).
    pub fn upload_config_mcu(&self, config: &[u8]) -> Result<bool, UsbError> {
        let (_, reply) = self.send_command(CMD_UPLOAD_CONFIG_MCU, config, true)?;
        let payload = reply
            .ok_or(ProtocolError::MissingReply {
                command: CMD_UPLOAD_CONFIG_MCU,
            })?
            .payload;
        Ok(payload.first().copied() == Some(0x01))
    }

    /// Execute manual FDT operation (`0x36`).
    pub fn fdt_manual(&self, payload: &[u8]) -> Result<Vec<u8>, UsbError> {
        let (_, reply) = self.send_command(CMD_MCU_SWITCH_TO_FDT_MODE, payload, true)?;
        let data = reply
            .ok_or(ProtocolError::MissingReply {
                command: CMD_MCU_SWITCH_TO_FDT_MODE,
            })?
            .payload;
        if data.len() != 28 {
            return Err(ProtocolError::InvalidFdtReply {
                expected_len: 28,
                actual_len: data.len(),
            }
            .into());
        }
        Ok(data)
    }

    /// Arm finger-down detection (`0x32`) and verify ACK without blocking on the event.
    pub fn arm_fdt_down(&self, payload: &[u8]) -> Result<(), UsbError> {
        let packet = protocol::encode_mcu_usb_packet(CMD_MCU_SWITCH_TO_FDT_DOWN, payload, true)?;
        self.write_raw(&packet)?;
        let ack_msg = self.read_mcu_message(true)?;
        protocol::verify_ack_message(&ack_msg, CMD_MCU_SWITCH_TO_FDT_DOWN)?;
        Ok(())
    }

    /// Arm finger-up detection (`0x34`) and verify ACK without blocking on the event.
    pub fn arm_fdt_up(&self, payload: &[u8]) -> Result<(), UsbError> {
        let packet = protocol::encode_mcu_usb_packet(CMD_MCU_SWITCH_TO_FDT_UP, payload, true)?;
        self.write_raw(&packet)?;
        let ack_msg = self.read_mcu_message(true)?;
        protocol::verify_ack_message(&ack_msg, CMD_MCU_SWITCH_TO_FDT_UP)?;
        Ok(())
    }

    /// Poll for an armed FDT event packet (`expected_cmd`: `0x32` or `0x34`) up to `timeout`.
    pub fn poll_fdt_event(&self, expected_cmd: u8, timeout: Duration) -> Result<Vec<u8>, UsbError> {
        let pack = self.read_pack_timeout(timeout)?;
        if pack.flags != FLAGS_MESSAGE_PROTOCOL {
            return Err(ProtocolError::UnexpectedFlags {
                expected: FLAGS_MESSAGE_PROTOCOL,
                actual: pack.flags,
            }
            .into());
        }
        let msg = protocol::decode_mcu_message(&pack.payload, true)?;
        if msg.command != expected_cmd {
            return Err(ProtocolError::UnexpectedEvent {
                expected_cmd,
                actual_cmd: msg.command,
            }
            .into());
        }
        if msg.payload.len() != 28 {
            return Err(ProtocolError::InvalidFdtReply {
                expected_len: 28,
                actual_len: msg.payload.len(),
            }
            .into());
        }
        Ok(msg.payload)
    }

    /// Wait for finger down via FDT (`0x32`).
    pub fn fdt_down(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, UsbError> {
        self.arm_fdt_down(payload)?;
        self.poll_fdt_event(CMD_MCU_SWITCH_TO_FDT_DOWN, timeout)
    }

    /// Wait for finger up via FDT (`0x34`).
    pub fn fdt_up(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, UsbError> {
        self.arm_fdt_up(payload)?;
        self.poll_fdt_event(CMD_MCU_SWITCH_TO_FDT_UP, timeout)
    }

    /// Put sensor/MCU into sleep mode (`0x60`).
    pub fn sleep_mode(&self) -> Result<(), UsbError> {
        let packet =
            protocol::encode_mcu_usb_packet(CMD_MCU_SWITCH_TO_SLEEP_MODE, &[0x01, 0x00], true)?;
        self.write_raw(&packet)?;
        let ack_msg = self.read_mcu_message(true)?;
        protocol::verify_ack_message(&ack_msg, CMD_MCU_SWITCH_TO_SLEEP_MODE)?;
        Ok(())
    }

    /// Request an encrypted image frame (`0x20`) and return the raw `FLAGS_TLS_DATA (0xb2)` payload.
    pub fn mcu_get_image_tls_payload(&self, request: &[u8]) -> Result<Vec<u8>, UsbError> {
        let packet = protocol::encode_mcu_usb_packet(CMD_MCU_GET_IMAGE, request, true)?;
        self.write_raw(&packet)?;
        let ack_msg = self.read_mcu_message(true)?;
        protocol::verify_ack_message(&ack_msg, CMD_MCU_GET_IMAGE)?;
        let pack = self.read_pack_timeout(Duration::from_secs(3))?;
        if pack.flags != FLAGS_TLS_DATA {
            return Err(ProtocolError::UnexpectedFlags {
                expected: FLAGS_TLS_DATA,
                actual: pack.flags,
            }
            .into());
        }
        Ok(pack.payload)
    }
}

impl GoodixTransport for GoodixUsb {
    fn write_raw(&self, data: &[u8]) -> Result<(), UsbError> {
        GoodixUsb::write_raw(self, data)
    }

    fn read_pack_timeout(&self, timeout: Duration) -> Result<protocol::MessagePack, UsbError> {
        GoodixUsb::read_pack_timeout(self, timeout)
    }

    fn read_mcu_message(&self, use_checksum: bool) -> Result<McuMessage, UsbError> {
        GoodixUsb::read_mcu_message(self, use_checksum)
    }

    fn empty_buffer(&self) {
        GoodixUsb::empty_buffer(self);
    }

    fn nop(&self) -> Result<(), UsbError> {
        GoodixUsb::nop(self)
    }

    fn firmware_version(&self) -> Result<String, UsbError> {
        GoodixUsb::firmware_version(self)
    }

    fn reset_sensor(&self, sleep_time: u8) -> Result<Option<u16>, UsbError> {
        GoodixUsb::reset_sensor(self, sleep_time)
    }

    fn read_otp(&self) -> Result<Vec<u8>, UsbError> {
        GoodixUsb::read_otp(self)
    }

    fn preset_psk_read(
        &self,
        flags: u32,
        length: Option<u32>,
        offset: Option<u32>,
    ) -> Result<Vec<u8>, UsbError> {
        GoodixUsb::preset_psk_read(self, flags, length, offset)
    }

    fn upload_config_mcu(&self, config: &[u8]) -> Result<bool, UsbError> {
        GoodixUsb::upload_config_mcu(self, config)
    }

    fn fdt_manual(&self, payload: &[u8]) -> Result<Vec<u8>, UsbError> {
        GoodixUsb::fdt_manual(self, payload)
    }

    fn arm_fdt_down(&self, payload: &[u8]) -> Result<(), UsbError> {
        GoodixUsb::arm_fdt_down(self, payload)
    }

    fn arm_fdt_up(&self, payload: &[u8]) -> Result<(), UsbError> {
        GoodixUsb::arm_fdt_up(self, payload)
    }

    fn poll_fdt_event(&self, expected_cmd: u8, timeout: Duration) -> Result<Vec<u8>, UsbError> {
        GoodixUsb::poll_fdt_event(self, expected_cmd, timeout)
    }

    fn fdt_down(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, UsbError> {
        GoodixUsb::fdt_down(self, payload, timeout)
    }

    fn fdt_up(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, UsbError> {
        GoodixUsb::fdt_up(self, payload, timeout)
    }

    fn sleep_mode(&self) -> Result<(), UsbError> {
        GoodixUsb::sleep_mode(self)
    }

    fn mcu_get_image_tls_payload(&self, request: &[u8]) -> Result<Vec<u8>, UsbError> {
        GoodixUsb::mcu_get_image_tls_payload(self, request)
    }
}
