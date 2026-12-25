# Binary Analysis: `libfprint-tod-goodix-53xc-0.0.6.so`

Source package: `libfprint-2-tod1-goodix_0.0.6-0ubuntu1~somerville1_amd64.deb` (Dell/Canonical `focal` archive).

## Binary Overview

- **Format**: ELF 64-bit LSB shared object, x86-64, stripped
- **BuildID**: `598f4a40b805dd4e225b20486cc553512c8c45a7`
- **Dynamic dependencies**:
  - `libfprint-2-tod.so.1`
  - `libpthread.so.0`
  - `libm.so.6`
  - `librt.so.1`
  - `libc.so.6`
  - *(libusb is statically linked into the `.so`)*
- **Exported symbol**: `fpi_tod_shared_driver_get_type`

## Supported USB PIDs (`60-libfprint-2-tod1-goodix.rules`)

- `27c6:538c`
- `27c6:533c` (Dell XPS 15 9500)
- `27c6:530c`
- `27c6:5840`

## Key Internal Subsystems Observed via Strings

1. **USB / MCU Transport**:
   - `libusb_bulk_transfer`, `libusb_claim_interface`, `libusb_hotplug_register_callback`
   - `IoHubMcuSendCmd2`, `IoHubWriteTls`, `McuRecvPackageStub`, `McuSwitchToSleepModeStub`, `McuUpdateFirmwareStub`, `McuUpdateAppStub`
2. **PSK & TLS-PSK Session (`../common/sgx/PskUnify.c`)**:
   - `GeneratePsk`, `PresetPskWriteKey`, `PresetPskReadR`, `PresetPskReadG`, `PresetPskIsValidR`, `PresetPskIsVaildG`
   - `McuProcessPskStub`, `McuStartTlsStub`, `McuStopTlsStub`, `McuGetTlsStatusStub`, `IoEvtTlsConnStub`
   - 4-step PSK flow logged: `1.seal psk by sgx` -> `2.read data from mcu` -> `3.write to mcu` -> `4.verify hmac/hash of local and mcu`
3. **Finger Detection & Image Capture (`../common/sgx/FdtModuleUnify.c`)**:
   - `FdtInitUnify`, `UpdateFdtUpBaseStub`, `IoEvtFdtStub`, `McuPovImageCheckStub`, `McuSetPovCfgStub`
4. **Host-side Matching / Enrollment**:
   - `AlgEnrollstartInterface`, `AlgUpdateEnrollstatusInterface`, `AlgEnrollFinishInterface`, `AlgDiscardEnrollInterface`
   - Uses `fpi_device_enroll_progress`, `fpi_device_verify_report`, `fpi_print_set_type`

## Firmware Provisioning Flow (`../mcu/Geneva/UpdateFirmware.c`)

Observed in `0x1e440`–`0x1e610`, `0x26110` (`write_app`), `0x25c50`, and `0xf2e0`:

1. **IAP Switch (`TESTAPP` / `FARFRRAPP` / `TESTIAP`)**:
   - When the reported firmware string is `TESTAPP` or `FARFRRAPP`, the driver switches the MCU into bootloader (`IAP`) mode, sleeps `1000 ms`, and verifies the bootloader version (e.g. `MILAN_GM168SEC_IAP_10007`).
   - If the bootloader matches (`IAP is equal, write APP`), it proceeds to flash `GF5288_GM168SEC_APP_13016` (embedded in `.rodata` prefixed by a 1-byte length `0x19` + version string).
2. **Firmware Framing & `0xf0` Chunking (`0x26110` + `0x25c50`)**:
   - Strips the 26-byte version prefix (`[0x19, "GF5288_GM168SEC_APP_13016"]`) and 4-byte trailer, leaving `payload_len` bytes.
   - Prepends a 12-byte image header: `[hdr_crc32: u32 LE, payload_len: u32 LE, payload_crc32: u32 LE]`, where `hdr_crc32` covers bytes `[4..12]` and both CRCs use CRC-32/MPEG-2 (`0xf2e0`: poly `0x04c11db7`, init `0xffffffff`, no reflection, no final XOR).
   - Streams the framed image in 256-byte (`0x100`) chunks via opcode `0xf0`, each prefixed with `[offset: u32 LE, chunk_len: u32 LE, target_type: u32 LE (= 2)]`.
3. **Commit (`0xf4`) & PSK (`0xe0`)**:
   - Computes a 32-byte digest (`0xcc700`) of the framed image and sends it via opcode `0xf4` to verify/commit the flashed application.
   - Runs `PresetPskWriteKey` (`0xe0`) and resets the MCU so it re-enumerates running `GF5288_GM168SEC_APP_13016`.
