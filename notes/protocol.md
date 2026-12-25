# Goodix 53xc USB Wire Protocol Specification

Self-contained open-source specification for the Goodix `27c6:533c` (`GF5288_GM168SEC_APP_13016`) USB protocol, verified live on a Dell XPS 15 9500 (Fedora 45).

## 1. USB Bulk Transport

- **Interface**: `0` (Vendor Specific `0xff`)
- **Bulk OUT**: `0x01` (`wMaxPacketSize = 64`)
- **Bulk IN**: `0x83` (`wMaxPacketSize = 64`)
- **Write chunking & padding**: Every outbound packet is zero-padded (`0x00`) to a multiple of `64` (`0x40`) bytes and written in 64-byte bulk OUT transfers with a default `2s` timeout.
- **Read reassembly (`PackStream`)**: Persistent stream buffer accumulates bulk IN transfers (`16384` B read buffer) until `4 + length` bytes are available, then tracks and strips trailing `0x00` padding up to the `64`-byte chunk boundary (`pad_owed`), even when padding arrives in a later transfer. Unknown `flags` (`!= 0xa0/0xb0/0xb2`), bad header checksums, and lengths `> 16 KiB` are sticky errors until `clear()`.
- **Drain on open**: `open_first()` / `open_bus_addr()` drains stale buffered replies from EP 3 IN using a `100ms` timeout (bounded to 32 reads).

## 2. Outer Envelope — Message Pack

| Offset | Size | Field | Notes |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `flags` | `0xa0` = MCU Message Protocol, `0xb0` = TLS Handshake, `0xb2` = TLS Application Data |
| `1` | 2 | `length` | Little-endian `u16`, byte length of `payload` |
| `3` | 1 | `hdr_checksum` | `(bytes[0] + bytes[1] + bytes[2]) & 0xff` |
| `4` | `length` | `payload` | Inner MCU message frame or TLS record |

## 3. Inner Envelope — MCU Message Protocol (`flags = 0xa0`)

| Offset | Size | Field | Notes |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `command` | Command opcode (`(cmd0 << 4) \| (cmd1 << 1)`) |
| `1` | 2 | `len_plus_1` | Little-endian `u16` equal to `payload.len() + 1` (includes trailing checksum byte) |
| `3` | `N` | `payload` | Command-specific arguments or response body |
| `3 + N` | 1 | `checksum` | `(0xaa - sum(bytes[0..3+N])) & 0xff` (or `0x88` when checksum disabled, e.g. `NOP`) |

## 4. ACK Packet (`command = 0xb0`)

Every MCU command (except `NOP`, where ACK is optional) returns a `0xb0` ACK message first:
- `payload[0]`: echoed command opcode
- `payload[1]`: bit 0 (`0x01`) = valid ACK; bit 1 (`0x02`) = response data packet follows

## 5. TLS 1.2 PSK Over USB (`flags = 0xb0`, `0xb2`)

- **Roles**: The **MCU is the TLS client**; the **host driver is the TLS server**.
- **Negotiated suite** (live on `GF5288_GM168SEC_APP_13016`): `TLS_PSK_WITH_AES_128_CBC_SHA256` (`0x00ae`, TLS 1.2).
- **PSK verification (`0xe4` `PRESET_PSK_READ_R`)**:
  - Request: `[len=32 (u32 LE), offset=0 (u32 LE), flags=0xbb020001 (u32 LE), 0 (u32 LE)]`
  - Response (41 bytes): `[status (1B), flags (4B), len (4B), sha256(psk) (32B)]`
  - Factory all-zero PSK (`[0u8; 32]`) has `SHA-256 = 66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925`.
- **Handshake flow**:
  1. Host sends `CMD_REQUEST_TLS_CONNECTION (0xd0)` with `[0x00, 0x00]`, verifies `0xa0` ACK.
  2. MCU sends TLS `ClientHello` wrapped in `FLAGS_TLS_HANDSHAKE (0xb0)`.
  3. Host drives the pure-Rust `ServerHandshake` state machine (`src/tls.rs`, RustCrypto `aes`/`cbc`/`hmac`/`sha2`), sending `ServerHello`/`ServerHelloDone` and final `ChangeCipherSpec`/`Finished` wrapped in `0xb0` (64-byte zero-padded), reading MCU `0xb0` records until handshake completes (10 s overall deadline).
  4. Host waits `10ms` before issuing encrypted commands.

## 6. GF5288 OTP, Config, FDT, and Image Capture

- **OTP (`0xa6` `READ_OTP`)**: Returns 32 bytes. Byte `25` is `~crc8(otp[0..25] || otp[26..32])` using `OTP_HASH_TABLE`.
  - `diff = (otp[17] >> 1) & 0x1f`
  - `tcode = otp[23] + 1` (if `otp[23] != 0`)
  - `dac_h = ((otp[17] << 8) ^ otp[22]) & 0x1ff`
  - `dac_l = (((otp[17] & 0x40) << 2) ^ otp[31]) & 0x1ff`
- **Config (`0x90` `UPLOAD_CONFIG_MCU`)**: 256-byte GF5288 register table patched with `tcode`, `dac_l`, `delta_down`, and trailing 16-bit checksum (`sum(u16 LE) + 0xa5a5 == 0 mod 0x10000`).
- **FDT (`0x36` manual / `0x32` down / `0x34` up)**:
  - Request (26 bytes): `[op_code, 0x01, fdt_base (24B)]` (`op_code`: `0x0d` manual, `0x0c` down, `0x0e` up).
  - Reply / Event (28 bytes): `[irq_status (2B), touch_flag (2B), fdt_data (24B)]`. Exact `irq_status`/`touch_flag` bitmasks for down vs up remain `[HW]`-pending.
- **Image capture (`0x20` `MCU_GET_IMAGE`)**:
  - Request (4 bytes): `[op_code, hv_value (0x06), dac_lo, dac_hi]` (`op_code`: `0x01` background TX-on, `0x41` finger TX-on, `0x81` TX-off).
  - Response: `0xa0` ACK followed by `FLAGS_TLS_DATA (0xb2)` pack.
  - Bytes `[0..9]` of the `0xb2` payload are a 9-byte MCU frame prefix (`[HW]`-pending field decode); bytes `[9..]` are a self-contained TLS Application Data record that decrypts to **14,256 bytes** (`108 × 88` 12-bit packed pixels: 6 bytes → 4 pixels, plus an optional 4-byte MCU trailer).

## 7. Opcode Table

### Read-Only / Safe Runtime Opcodes (Implemented)
| Opcode | Name | Notes |
| :--- | :--- | :--- |
| `0x00` | `NOP` | No-op / wake (checksum disabled `0x88`) |
| `0x20` | `MCU_GET_IMAGE` | Encrypted 12-bit image capture over TLS (`0xb2`) |
| `0x32` | `MCU_SWITCH_TO_FDT_DOWN` | Wait for finger down |
| `0x34` | `MCU_SWITCH_TO_FDT_UP` | Wait for finger up |
| `0x36` | `MCU_SWITCH_TO_FDT_MODE` | Manual FDT reading |
| `0x60` | `MCU_SWITCH_TO_SLEEP_MODE` | Put sensor/MCU into sleep mode |
| `0x82` | `READ_SENSOR_REGISTER` | Read sensor register (e.g. `0x0000` chip ID) |
| `0x90` | `UPLOAD_CONFIG_MCU` | Upload volatile RAM sensor config |
| `0xa2` | `RESET` | Sensor-only reset (`flags = 0x05`) |
| `0xa6` | `READ_OTP` | Read 32-byte GF5288 OTP |
| `0xa8` | `FIRMWARE_VERSION` | Read firmware string |
| `0xae` | `QUERY_MCU_STATE` | Query MCU state |
| `0xb0` | `ACK` | Command acknowledgement |
| `0xd0` | `REQUEST_TLS_CONNECTION` | Initiate TLS-PSK handshake |
| `0xe4` | `PRESET_PSK_READ_R` | Read stored PSK SHA-256 hash |

### Dangerous / Excluded Opcodes (Enforced by `ALLOWED_OPCODES` in `src/protocol.rs`)
`encode_mcu_message` rejects any opcode not in `ALLOWED_OPCODES` with `ProtocolError::ForbiddenCommand`.
| Opcode | Name | Classification / Risk |
| :--- | :--- | :--- |
| `0x80` | `WRITE_SENSOR_REGISTER` | Sensor register write (excluded from allowlist) |
| `0xa4` | `MCU_ERASE_APP` | Erases MCU application firmware |
| `0xe0` | `PRESET_PSK_WRITE_R` | Overwrites stored PSK in flash |
| `0xf0` | `WRITE_FIRMWARE` | Flashes MCU firmware in `0x100`-byte chunks (`[offset(u32), len(u32), type(u32)=2, data...]`) |
| `0xf4` | `COMMIT_FIRMWARE` | Verifies/commits flashed firmware with 32-byte digest |
| `0x70`, `0xc4`, `0xf6` | `SWITCH_TO_IDLE` / `SET_DRV_STATE` / `GET_IAP_VERSION` | Unused (excluded from allowlist) |
