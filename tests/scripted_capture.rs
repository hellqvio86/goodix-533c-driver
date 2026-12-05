//! Scripted end-to-end tests driving Goodix533cHandle + PackStream + MCU-side TLS 1.2 PSK client.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::time::Duration;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncryptMut, KeyIvInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use goodix_533c::capture::{PACKED_IMAGE_BYTES, SENSOR_PIXELS};
use goodix_533c::ffi::{
    goodix_533c_capture, goodix_533c_close, goodix_533c_last_error_code, goodix_533c_open,
    goodix_533c_wait_finger_up, Goodix533cHandle, GOODIX_533C_ERR_CAPTURE, GOODIX_533C_ERR_TIMEOUT,
    GOODIX_533C_OK,
};
use goodix_533c::protocol::{
    decode_mcu_message, encode_mcu_message, encode_message_pack, McuMessage, MessagePack,
    PackStream, ProtocolError, CMD_ACK, CMD_FIRMWARE_VERSION, CMD_MCU_GET_IMAGE,
    CMD_MCU_SWITCH_TO_FDT_DOWN, CMD_MCU_SWITCH_TO_FDT_MODE, CMD_MCU_SWITCH_TO_FDT_UP,
    CMD_MCU_SWITCH_TO_SLEEP_MODE, CMD_NOP, CMD_PRESET_PSK_READ_R, CMD_READ_OTP,
    CMD_REQUEST_TLS_CONNECTION, CMD_RESET, CMD_UPLOAD_CONFIG_MCU, FLAGS_MESSAGE_PROTOCOL,
    FLAGS_TLS_DATA, FLAGS_TLS_HANDSHAKE, USB_CHUNK_SIZE,
};
use goodix_533c::tls::{DEFAULT_PSK, DEFAULT_PSK_SHA256};
use goodix_533c::usb::{GoodixTransport, UsbError};

type HmacSha256 = Hmac<Sha256>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;

const VALID_OTP: [u8; 32] = [
    0x48, 0xa6, 0x06, 0x4b, 0x50, 0xec, 0xd4, 0xf1, 0x28, 0x4d, 0x92, 0x6c, 0x02, 0x08, 0x26, 0x48,
    0xda, 0x18, 0x9a, 0x63, 0xa0, 0x9c, 0x8e, 0x8c, 0xa0, 0xfa, 0x9c, 0x00, 0xe0, 0xc3, 0x84, 0xcb,
];

fn pad64(mut v: Vec<u8>) -> Vec<u8> {
    let rem = v.len() % USB_CHUNK_SIZE;
    if rem != 0 {
        v.resize(v.len() + (USB_CHUNK_SIZE - rem), 0);
    }
    v
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn prf_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut ls = Vec::with_capacity(label.len() + seed.len());
    ls.extend_from_slice(label);
    ls.extend_from_slice(seed);
    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac_sha256(secret, &[&ls]);
    while out.len() < out_len {
        let block = hmac_sha256(secret, &[&a, &ls]);
        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        a = hmac_sha256(secret, &[&a]);
    }
    out
}

fn wrap_hs(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn wrap_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&[0x03, 0x03]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn encrypt_record(
    enc_key: &[u8; 16],
    mac_key: &[u8; 32],
    seq: u64,
    content_type: u8,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut hdr = [0u8; 13];
    hdr[..8].copy_from_slice(&seq.to_be_bytes());
    hdr[8] = content_type;
    hdr[9..11].copy_from_slice(&[0x03, 0x03]);
    hdr[11..13].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
    let mac = hmac_sha256(mac_key, &[&hdr, plaintext]);

    let iv = [0x11u8; 16];
    let unpadded = plaintext.len() + 32;
    let pad_len = 16 - (unpadded % 16);
    let pad_byte = (pad_len - 1) as u8;

    let mut buf = Vec::with_capacity(16 + unpadded + pad_len);
    buf.extend_from_slice(&iv);
    buf.extend_from_slice(plaintext);
    buf.extend_from_slice(&mac);
    buf.resize(16 + unpadded + pad_len, pad_byte);

    let mut enc = Aes128CbcEnc::new(enc_key.into(), (&iv).into());
    for chunk in buf[16..].as_chunks_mut::<16>().0 {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }
    buf
}

struct McuTlsState {
    transcript: Sha256,
    client_random: [u8; 32],
    master_secret: [u8; 48],
    client_mac_key: [u8; 32],
    client_enc_key: [u8; 16],
    client_seq: u64,
    flight1_done: bool,
}

impl McuTlsState {
    fn new() -> Self {
        Self {
            transcript: Sha256::new(),
            client_random: [0x42u8; 32],
            master_secret: [0u8; 48],
            client_mac_key: [0u8; 32],
            client_enc_key: [0u8; 16],
            client_seq: 0,
            flight1_done: false,
        }
    }

    fn build_client_hello(&mut self) -> Vec<u8> {
        self.transcript = Sha256::new();
        self.client_seq = 0;
        self.flight1_done = false;
        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&self.client_random);
        ch_body.push(0x00);
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x00, 0xae]);
        ch_body.push(1);
        ch_body.push(0);
        let ch = wrap_hs(1, &ch_body);
        self.transcript.update(&ch);
        wrap_record(22, &ch)
    }

    fn handle_server_flight_1(&mut self, data: &[u8]) -> Vec<u8> {
        // Expect ServerHello + ServerHelloDone records
        let sh_len = u16::from_be_bytes([data[3], data[4]]) as usize;
        let sh_msg = &data[5..5 + sh_len];
        let shd_start = 5 + sh_len;
        let shd_len = u16::from_be_bytes([data[shd_start + 3], data[shd_start + 4]]) as usize;
        let shd_msg = &data[shd_start + 5..shd_start + 5 + shd_len];
        self.transcript.update(sh_msg);
        self.transcript.update(shd_msg);

        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&sh_msg[6..38]);

        let mut cke_body = Vec::new();
        cke_body.extend_from_slice(&(6u16).to_be_bytes());
        cke_body.extend_from_slice(b"goodix");
        let cke = wrap_hs(16, &cke_body);
        self.transcript.update(&cke);

        let mut premaster = Vec::with_capacity(4 + 64);
        premaster.extend_from_slice(&32u16.to_be_bytes());
        premaster.resize(34, 0);
        premaster.extend_from_slice(&32u16.to_be_bytes());
        premaster.extend_from_slice(&DEFAULT_PSK);

        let mut ms_seed = [0u8; 64];
        ms_seed[..32].copy_from_slice(&self.client_random);
        ms_seed[32..].copy_from_slice(&server_random);
        let ms = prf_sha256(&premaster, b"master secret", &ms_seed, 48);
        self.master_secret.copy_from_slice(&ms);

        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&server_random);
        kb_seed[32..].copy_from_slice(&self.client_random);
        let kb = prf_sha256(&self.master_secret, b"key expansion", &kb_seed, 96);
        self.client_mac_key.copy_from_slice(&kb[0..32]);
        self.client_enc_key.copy_from_slice(&kb[64..80]);

        let chash = self.transcript.clone().finalize();
        let cfin_verify = prf_sha256(&self.master_secret, b"client finished", &chash, 12);
        let cfin = wrap_hs(20, &cfin_verify);
        let cfin_enc = encrypt_record(&self.client_enc_key, &self.client_mac_key, 0, 22, &cfin);
        self.client_seq = 1;

        let mut flight = Vec::new();
        flight.extend_from_slice(&wrap_record(22, &cke));
        flight.extend_from_slice(&wrap_record(20, &[0x01]));
        flight.extend_from_slice(&wrap_record(22, &cfin_enc));
        flight
    }

    fn encrypt_image_frame(&mut self) -> Vec<u8> {
        let plain: Vec<u8> = (0..PACKED_IMAGE_BYTES).map(|i| (i % 251) as u8).collect();
        let rec = wrap_record(
            23,
            &encrypt_record(
                &self.client_enc_key,
                &self.client_mac_key,
                self.client_seq,
                23,
                &plain,
            ),
        );
        self.client_seq += 1;
        let mut pack_payload = vec![0xaa; 9]; // 9-byte MCU frame prefix
        pack_payload.extend_from_slice(&rec);
        pack_payload
    }
}

#[derive(Clone, Copy)]
enum FaultMode {
    ResetFail,
    ShortFdtManual,
    StrayAckOnFdtPoll,
    TimeoutOnFdtPoll,
    DropFirstFingerTlsFrame,
}

struct ScriptedState {
    stream: PackStream,
    rx_chunks: VecDeque<Vec<u8>>,
    tls: McuTlsState,
    fault: FaultMode,
    dropped_once: bool,
    image_requests: usize,
}

fn mcu_encode_reply(command: u8, payload: &[u8]) -> Vec<u8> {
    let len_plus_1 = (payload.len() + 1) as u16;
    let [len_lo, len_hi] = len_plus_1.to_le_bytes();
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(command);
    out.push(len_lo);
    out.push(len_hi);
    out.extend_from_slice(payload);
    let sum = out.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    out.push(0xaa_u8.wrapping_sub(sum));
    out
}

impl ScriptedState {
    fn push_mcu_reply(&mut self, cmd: u8, payload: &[u8]) {
        let inner = mcu_encode_reply(cmd, payload);
        let pack = pad64(encode_message_pack(FLAGS_MESSAGE_PROTOCOL, &inner).unwrap());
        // Split every pack at an odd offset to exercise PackStream reassembly + late padding.
        let split = pack.len().min(11);
        self.rx_chunks.push_back(pack[..split].to_vec());
        if split < pack.len() {
            self.rx_chunks.push_back(pack[split..].to_vec());
        }
    }

    fn push_ack(&mut self, cmd: u8, has_data: bool) {
        let flags = if has_data { 0x03 } else { 0x01 };
        self.push_mcu_reply(CMD_ACK, &[cmd, flags]);
    }

    fn push_tls_hs(&mut self, bytes: &[u8]) {
        let pack = pad64(encode_message_pack(FLAGS_TLS_HANDSHAKE, bytes).unwrap());
        self.rx_chunks.push_back(pack);
    }

    fn push_tls_data(&mut self, bytes: &[u8]) {
        let pack = pad64(encode_message_pack(FLAGS_TLS_DATA, bytes).unwrap());
        self.rx_chunks.push_back(pack);
    }
}

struct ScriptedTransport {
    state: RefCell<ScriptedState>,
}

impl ScriptedTransport {
    fn new(fault: FaultMode) -> Self {
        Self {
            state: RefCell::new(ScriptedState {
                stream: PackStream::new(),
                rx_chunks: VecDeque::new(),
                tls: McuTlsState::new(),
                fault,
                dropped_once: false,
                image_requests: 0,
            }),
        }
    }
}

impl GoodixTransport for ScriptedTransport {
    fn write_raw(&self, data: &[u8]) -> Result<(), UsbError> {
        let mut st = self.state.borrow_mut();
        let mut s = PackStream::new();
        s.push(data);
        let pack = s.try_take_pack()?.unwrap();
        if pack.flags == FLAGS_TLS_HANDSHAKE {
            if !st.tls.flight1_done {
                st.tls.flight1_done = true;
                let flight = st.tls.handle_server_flight_1(&pack.payload);
                st.push_tls_hs(&flight);
            }
            return Ok(());
        }
        let msg = decode_mcu_message(&pack.payload, true)?;
        match msg.command {
            CMD_NOP => {}
            CMD_FIRMWARE_VERSION => {
                st.push_ack(CMD_FIRMWARE_VERSION, true);
                st.push_mcu_reply(CMD_FIRMWARE_VERSION, b"GF5288_GM168SEC_APP_13016\0");
            }
            CMD_PRESET_PSK_READ_R => {
                st.push_ack(CMD_PRESET_PSK_READ_R, true);
                let mut resp = vec![0x00, 0x01, 0x00, 0x02, 0xbb, 0x20, 0x00, 0x00, 0x00];
                resp.extend_from_slice(&DEFAULT_PSK_SHA256);
                st.push_mcu_reply(CMD_PRESET_PSK_READ_R, &resp);
            }
            CMD_RESET => {
                st.push_ack(CMD_RESET, true);
                if matches!(st.fault, FaultMode::ResetFail) {
                    st.push_mcu_reply(CMD_RESET, &[0x00]);
                } else {
                    st.push_mcu_reply(CMD_RESET, &[0x01, 0x02, 0x00]);
                }
            }
            CMD_READ_OTP => {
                st.push_ack(CMD_READ_OTP, true);
                st.push_mcu_reply(CMD_READ_OTP, &VALID_OTP);
            }
            CMD_REQUEST_TLS_CONNECTION => {
                st.push_ack(CMD_REQUEST_TLS_CONNECTION, false);
                let ch = st.tls.build_client_hello();
                st.push_tls_hs(&ch);
            }
            CMD_UPLOAD_CONFIG_MCU => {
                st.push_ack(CMD_UPLOAD_CONFIG_MCU, true);
                st.push_mcu_reply(CMD_UPLOAD_CONFIG_MCU, &[0x01]);
            }
            CMD_MCU_SWITCH_TO_FDT_MODE => {
                st.push_ack(CMD_MCU_SWITCH_TO_FDT_MODE, true);
                if matches!(st.fault, FaultMode::ShortFdtManual) {
                    st.push_mcu_reply(CMD_MCU_SWITCH_TO_FDT_MODE, &[0x01; 10]);
                } else {
                    st.push_mcu_reply(CMD_MCU_SWITCH_TO_FDT_MODE, &[0x24; 28]);
                }
            }
            CMD_MCU_SWITCH_TO_FDT_DOWN => {
                st.push_ack(CMD_MCU_SWITCH_TO_FDT_DOWN, false);
                match st.fault {
                    FaultMode::StrayAckOnFdtPoll => {
                        st.push_ack(CMD_NOP, false);
                    }
                    FaultMode::TimeoutOnFdtPoll => {}
                    _ => {
                        st.push_mcu_reply(CMD_MCU_SWITCH_TO_FDT_DOWN, &[0x12; 28]);
                    }
                }
            }
            CMD_MCU_SWITCH_TO_FDT_UP => {
                st.push_ack(CMD_MCU_SWITCH_TO_FDT_UP, false);
                st.push_mcu_reply(CMD_MCU_SWITCH_TO_FDT_UP, &[0x00; 28]);
            }
            CMD_MCU_SWITCH_TO_SLEEP_MODE => {
                st.push_ack(CMD_MCU_SWITCH_TO_SLEEP_MODE, false);
            }
            CMD_MCU_GET_IMAGE => {
                st.image_requests += 1;
                st.push_ack(CMD_MCU_GET_IMAGE, false);
                let mut frame = st.tls.encrypt_image_frame();
                if matches!(st.fault, FaultMode::DropFirstFingerTlsFrame)
                    && !st.dropped_once
                    && st.image_requests >= 2
                {
                    st.dropped_once = true;
                    frame.truncate(20); // truncated TLS record -> partial record
                }
                st.push_tls_data(&frame);
            }
            other => panic!("unexpected MCU command 0x{other:02x}"),
        }
        Ok(())
    }

    fn read_pack_timeout(&self, _timeout: Duration) -> Result<MessagePack, UsbError> {
        let mut st = self.state.borrow_mut();
        loop {
            if let Some(pack) = st.stream.try_take_pack()? {
                return Ok(pack);
            }
            let Some(chunk) = st.rx_chunks.pop_front() else {
                return Err(UsbError::Timeout);
            };
            st.stream.push(&chunk);
        }
    }

    fn read_mcu_message(&self, use_checksum: bool) -> Result<McuMessage, UsbError> {
        let pack = self.read_pack_timeout(Duration::from_secs(2))?;
        if pack.flags != FLAGS_MESSAGE_PROTOCOL {
            return Err(ProtocolError::UnexpectedFlags {
                expected: FLAGS_MESSAGE_PROTOCOL,
                actual: pack.flags,
            }
            .into());
        }
        Ok(decode_mcu_message(&pack.payload, use_checksum)?)
    }

    fn empty_buffer(&self) {
        let mut st = self.state.borrow_mut();
        st.stream.clear();
        st.rx_chunks.clear();
    }

    fn nop(&self) -> Result<(), UsbError> {
        Ok(())
    }

    fn firmware_version(&self) -> Result<String, UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_FIRMWARE_VERSION, &[0, 0], true)?,
        )?))?;
        let ack = self.read_mcu_message(true)?;
        assert_eq!(ack.command, CMD_ACK);
        let reply = self.read_mcu_message(true)?;
        Ok(String::from_utf8_lossy(&reply.payload)
            .trim_end_matches('\0')
            .to_string())
    }

    fn reset_sensor(&self, sleep_time: u8) -> Result<Option<u16>, UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_RESET, &[0x05, sleep_time], true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        let reply = self.read_mcu_message(true)?;
        if reply.payload.first().copied() != Some(0x01) {
            return Err(ProtocolError::ResetFailed.into());
        }
        Ok(Some(2))
    }

    fn read_otp(&self) -> Result<Vec<u8>, UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_READ_OTP, &[0, 0], true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        Ok(self.read_mcu_message(true)?.payload)
    }

    fn preset_psk_read(
        &self,
        flags: u32,
        _length: Option<u32>,
        _offset: Option<u32>,
    ) -> Result<Vec<u8>, UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_PRESET_PSK_READ_R, &flags.to_le_bytes(), true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        Ok(self.read_mcu_message(true)?.payload)
    }

    fn upload_config_mcu(&self, config: &[u8]) -> Result<bool, UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_UPLOAD_CONFIG_MCU, config, true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        Ok(self.read_mcu_message(true)?.payload.first().copied() == Some(0x01))
    }

    fn fdt_manual(&self, payload: &[u8]) -> Result<Vec<u8>, UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_MCU_SWITCH_TO_FDT_MODE, payload, true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        let data = self.read_mcu_message(true)?.payload;
        if data.len() != 28 {
            return Err(ProtocolError::InvalidFdtReply {
                expected_len: 28,
                actual_len: data.len(),
            }
            .into());
        }
        Ok(data)
    }

    fn arm_fdt_down(&self, payload: &[u8]) -> Result<(), UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_MCU_SWITCH_TO_FDT_DOWN, payload, true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        Ok(())
    }

    fn arm_fdt_up(&self, payload: &[u8]) -> Result<(), UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_MCU_SWITCH_TO_FDT_UP, payload, true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        Ok(())
    }

    fn poll_fdt_event(&self, expected_cmd: u8, timeout: Duration) -> Result<Vec<u8>, UsbError> {
        let pack = self.read_pack_timeout(timeout)?;
        let msg = decode_mcu_message(&pack.payload, true)?;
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

    fn fdt_down(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, UsbError> {
        self.arm_fdt_down(payload)?;
        self.poll_fdt_event(CMD_MCU_SWITCH_TO_FDT_DOWN, timeout)
    }

    fn fdt_up(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, UsbError> {
        self.arm_fdt_up(payload)?;
        self.poll_fdt_event(CMD_MCU_SWITCH_TO_FDT_UP, timeout)
    }

    fn sleep_mode(&self) -> Result<(), UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_MCU_SWITCH_TO_SLEEP_MODE, &[0x01, 0x00], true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        Ok(())
    }

    fn mcu_get_image_tls_payload(&self, request: &[u8]) -> Result<Vec<u8>, UsbError> {
        self.write_raw(&pad64(encode_message_pack(
            FLAGS_MESSAGE_PROTOCOL,
            &encode_mcu_message(CMD_MCU_GET_IMAGE, request, true)?,
        )?))?;
        let _ = self.read_mcu_message(true)?;
        let pack = self.read_pack_timeout(Duration::from_secs(3))?;
        assert_eq!(pack.flags, FLAGS_TLS_DATA);
        Ok(pack.payload)
    }
}

#[test]
fn scripted_capture_recovers_after_dropped_tls_frame() {
    let handle = Goodix533cHandle::open_with_transport(Box::new(ScriptedTransport::new(
        FaultMode::DropFirstFingerTlsFrame,
    )))
    .unwrap();
    let ptr = Box::into_raw(Box::new(handle));
    let mut out = vec![0u8; SENSOR_PIXELS];

    unsafe {
        // First capture hits truncated TLS frame -> fails and transparently re-establishes TLS.
        let rc1 = goodix_533c_capture(ptr, 100, out.as_mut_ptr(), out.len());
        assert_eq!(rc1, GOODIX_533C_ERR_CAPTURE);
        assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_CAPTURE);

        // Next capture succeeds using the recovered TLS session.
        let rc2 = goodix_533c_capture(ptr, 100, out.as_mut_ptr(), out.len());
        assert_eq!(rc2, GOODIX_533C_OK);
        assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_OK);

        assert_eq!(goodix_533c_wait_finger_up(ptr, 100), GOODIX_533C_OK);
        goodix_533c_close(ptr);
    }
}

#[test]
fn scripted_rejects_reset_failure_and_short_fdt_manual() {
    assert!(
        Goodix533cHandle::open_with_transport(Box::new(ScriptedTransport::new(
            FaultMode::ResetFail
        )))
        .is_err()
    );

    assert!(
        Goodix533cHandle::open_with_transport(Box::new(ScriptedTransport::new(
            FaultMode::ShortFdtManual
        )))
        .is_err()
    );
}

#[test]
fn scripted_rejects_stray_ack_and_timeout_on_fdt_poll_with_truthful_error_codes() {
    let stray = ScriptedTransport::new(FaultMode::StrayAckOnFdtPoll);
    let stray_ptr = Box::into_raw(Box::new(
        Goodix533cHandle::open_with_transport(Box::new(stray)).unwrap(),
    ));
    let mut out = vec![0u8; SENSOR_PIXELS];
    unsafe {
        let rc = goodix_533c_capture(stray_ptr, 100, out.as_mut_ptr(), out.len());
        assert_eq!(rc, GOODIX_533C_ERR_CAPTURE);
        assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_CAPTURE);
        goodix_533c_close(stray_ptr);
    }

    let timeout = ScriptedTransport::new(FaultMode::TimeoutOnFdtPoll);
    let timeout_ptr = Box::into_raw(Box::new(
        Goodix533cHandle::open_with_transport(Box::new(timeout)).unwrap(),
    ));
    unsafe {
        let rc = goodix_533c_capture(timeout_ptr, 10, out.as_mut_ptr(), out.len());
        assert_eq!(rc, GOODIX_533C_ERR_TIMEOUT);
        assert_eq!(goodix_533c_last_error_code(), GOODIX_533C_ERR_TIMEOUT);
        goodix_533c_close(timeout_ptr);
    }

    // Ensure open() without hardware also keeps return/last_error_code consistent.
    assert!(goodix_533c_open().is_null());
}
