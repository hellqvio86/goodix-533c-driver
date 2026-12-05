//! Pure-Rust USB bulk transport for Goodix 53xc sensors over `nusb`.

use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use nusb::transfer::{RequestBuffer, TransferError};
use nusb::{Device, Interface};

use crate::protocol::{
    self, Ack, CMD_ACK, CMD_FIRMWARE_VERSION, CMD_NOP, CMD_QUERY_MCU_STATE, FLAGS_MESSAGE_PROTOCOL,
    McuMessage, ProtocolError, USB_CHUNK_SIZE,
};
use crate::{GOODIX_VID, SUPPORTED_PIDS};

pub const INTERFACE_NUMBER: u8 = 0;
pub const EP_OUT: u8 = 0x01;
pub const EP_IN: u8 = 0x83;
const READ_BUFFER_SIZE: usize = 0x4000;

#[derive(Debug)]
pub enum UsbError {
    NotFound,
    Open(nusb::Error),
    Transfer(TransferError),
    Protocol(ProtocolError),
}

impl fmt::Display for UsbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "no supported Goodix 53xc USB device found"),
            Self::Open(err) => write!(f, "USB open/claim error: {err}"),
            Self::Transfer(err) => write!(f, "USB bulk transfer error: {err}"),
            Self::Protocol(err) => write!(f, "Goodix protocol error: {err}"),
        }
    }
}

impl std::error::Error for UsbError {}

impl From<nusb::Error> for UsbError {
    fn from(value: nusb::Error) -> Self {
        Self::Open(value)
    }
}

impl From<TransferError> for UsbError {
    fn from(value: TransferError) -> Self {
        Self::Transfer(value)
    }
}

impl From<ProtocolError> for UsbError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => thread::park(),
        }
    }
}

pub struct GoodixUsb {
    _device: Device,
    interface: Interface,
}

impl GoodixUsb {
    /// Open the first connected Goodix 53xc sensor and claim interface 0.
    pub fn open_first() -> Result<Self, UsbError> {
        let info = nusb::list_devices()?
            .find(|d| d.vendor_id() == GOODIX_VID && SUPPORTED_PIDS.contains(&d.product_id()))
            .ok_or(UsbError::NotFound)?;

        let device = info.open()?;
        let interface = device.claim_interface(INTERFACE_NUMBER)?;
        Ok(Self {
            _device: device,
            interface,
        })
    }

    /// Write raw bytes in 64-byte bulk OUT transfers.
    pub fn write_raw(&self, data: &[u8]) -> Result<(), UsbError> {
        for chunk in data.chunks(USB_CHUNK_SIZE) {
            let mut buf = Vec::with_capacity(USB_CHUNK_SIZE);
            buf.extend_from_slice(chunk);
            if buf.len() < USB_CHUNK_SIZE {
                buf.resize(USB_CHUNK_SIZE, 0);
            }
            block_on(self.interface.bulk_out(EP_OUT, buf)).into_result()?;
        }
        Ok(())
    }

    /// Read one bulk IN transfer from EP 3 IN.
    pub fn read_raw(&self) -> Result<Vec<u8>, UsbError> {
        let data = block_on(
            self.interface
                .bulk_in(EP_IN, RequestBuffer::new(READ_BUFFER_SIZE)),
        )
        .into_result()?;
        Ok(data)
    }

    /// Read and decode one MCU message pack (reading additional USB transfers if fragmented).
    pub fn read_mcu_message(&self, use_checksum: bool) -> Result<McuMessage, UsbError> {
        let mut buf = self.read_raw()?;
        if buf.len() < 4 {
            return Err(ProtocolError::Truncated {
                expected: 4,
                actual: buf.len(),
            }
            .into());
        }
        let expected_total = 4 + u16::from_le_bytes([buf[1], buf[2]]) as usize;
        while buf.len() < expected_total {
            buf.extend_from_slice(&self.read_raw()?);
        }

        let pack = protocol::decode_message_pack(&buf)?;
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
        self.write_raw(&packet)?;

        let ack_msg = self.read_mcu_message(true)?;
        if ack_msg.command != CMD_ACK {
            return Err(ProtocolError::UnexpectedCommand {
                expected: CMD_ACK,
                actual: ack_msg.command,
            }
            .into());
        }
        let ack = protocol::decode_ack(&ack_msg.payload)?;
        if ack.command != command {
            return Err(ProtocolError::UnexpectedCommand {
                expected: command,
                actual: ack.command,
            }
            .into());
        }

        if expect_data || ack.has_data {
            let reply = self.read_mcu_message(true)?;
            Ok((ack, Some(reply)))
        } else {
            Ok((ack, None))
        }
    }

    /// Read-only NOP ping.
    pub fn nop(&self) -> Result<(), UsbError> {
        let packet = protocol::encode_mcu_usb_packet(CMD_NOP, &[0x00, 0x00, 0x00, 0x00], false)?;
        self.write_raw(&packet)?;
        Ok(())
    }

    /// Read-only firmware version query (`0xa8`).
    pub fn firmware_version(&self) -> Result<String, UsbError> {
        let (_, reply) = self.send_command(CMD_FIRMWARE_VERSION, &[], true)?;
        let msg = reply.ok_or(ProtocolError::Truncated {
            expected: 1,
            actual: 0,
        })?;
        let trimmed = msg
            .payload
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .collect::<Vec<_>>();
        Ok(String::from_utf8_lossy(&trimmed).into_owned())
    }

    /// Read-only MCU state query (`0xae`).
    pub fn query_mcu_state(&self) -> Result<Vec<u8>, UsbError> {
        let (_, reply) = self.send_command(CMD_QUERY_MCU_STATE, &[0x55], true)?;
        Ok(reply.map(|m| m.payload).unwrap_or_default())
    }
}
