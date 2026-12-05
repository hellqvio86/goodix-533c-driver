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
