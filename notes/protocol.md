# Goodix 53xc USB Wire Protocol Specification

Cross-referenced against `goodix-fp-linux-dev/goodix-fp-dump` and `libfprint-tod-goodix-53xc-0.0.6.so`.

## 1. USB Bulk Transport

- **Interface**: `0` (Vendor Specific `0xff`)
- **Bulk OUT**: `0x01` (`wMaxPacketSize = 64`)
- **Bulk IN**: `0x83` (`wMaxPacketSize = 64`)
- **Write padding**: Payloads are zero-padded (`0x00`) to a multiple of `64` (`0x40`) bytes and written in 64-byte bulk transfers.

## 2. Outer Envelope — Message Pack

| Offset | Size | Field | Notes |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `flags` | `0xa0` = MCU Message Protocol, `0xb0` = TLS Handshake, `0xb2` = TLS Application Data |
| `1` | 2 | `length` | Little-endian `u16`, byte length of `payload` |
| `3` | 1 | `hdr_checksum` | `(bytes[0] + bytes[1] + bytes[2]) & 0xff` |
| `4` | `length` | `payload` | Inner message protocol frame or TLS record |

## 3. Inner Envelope — MCU Message Protocol (`flags = 0xa0`)

| Offset | Size | Field | Notes |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `command` | Command opcode (`(cmd0 << 4) \| (cmd1 << 1)`) |
| `1` | 2 | `len_plus_1` | Little-endian `u16` equal to `payload.len() + 1` (includes trailing checksum byte) |
| `3` | `N` | `payload` | Command-specific arguments or response body |
| `3 + N` | 1 | `checksum` | `(0xaa - sum(bytes[0..3+N])) & 0xff` (or `0x88` if checksum disabled) |

## 4. Known Read-Only / Diagnostic Command Opcodes

| Opcode | Name | Purpose |
| :--- | :--- | :--- |
| `0x00` | `NOP` | No-op / wake check |
| `0xa8` | `FIRMWARE_VERSION` | Read MCU firmware version string |
| `0xae` | `QUERY_MCU_STATE` | Query MCU state (image/TLS/spi/reset flags) |
| `0xb0` | `ACK` | Command acknowledgement (`payload[0] = cmd`, `payload[1] & 0x01 == 1`, `payload[1] & 0x02` = has data) |
| `0xe4` | `PRESET_PSK_READ_R` | Read stored PSK metadata / hash (read-only) |
| `0xf6` | `GET_IAP_VERSION` | Read IAP bootloader version |

## 5. Control / Session Opcodes (For Later Phases)

| Opcode | Name | Notes |
| :--- | :--- | :--- |
| `0x20` | `MCU_GET_IMAGE` | Capture image frame (over TLS) |
| `0x32` | `MCU_SWITCH_TO_FDT_DOWN` | Wait for finger down |
| `0x34` | `MCU_SWITCH_TO_FDT_UP` | Wait for finger up |
| `0x60` | `MCU_SWITCH_TO_SLEEP_MODE` | Enter sleep mode |
| `0x82` | `READ_SENSOR_REGISTER` | Read sensor register |
| `0x90` | `UPLOAD_CONFIG_MCU` | Upload sensor config |
| `0xa2` | `RESET` | Reset sensor/MCU |
| `0xc4` | `SET_DRV_STATE` | Set driver state |
| `0xd0` | `REQUEST_TLS_CONNECTION` | Start TLS-PSK handshake |
| `0xd4` | `TLS_SUCCESSFULLY_ESTABLISHED` | Confirm TLS session |
| `0xe0` | `PRESET_PSK_WRITE_R` | **WRITE OP — DO NOT CALL UNLESS EXPLICITLY APPROVED** |
