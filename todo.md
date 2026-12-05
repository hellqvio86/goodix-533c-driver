# TODO — Goodix `27c6:533c` Open-Source Rust Driver

Agent-consumable engineering plan for building a clean-room, open-source **Rust** driver for the Goodix `27c6:533c` (53xc family) fingerprint sensor on Linux (tested on Dell XPS 15 9500, Fedora 45).

## Agent Guardrails & Conventions

- **Never commit vendor blobs**: `blob/`, `*.deb`, `*.so` are gitignored. Only commit clean-room Rust code, protocol specifications, notes, tests, and udev/packaging files.
- **Hardware safety first**: Do **not** send firmware-update (`McuUpdateFirmwareStub`, `McuUpdateAppStub`) or PSK-overwrite (`PresetPskWriteKey`) commands to live hardware until the read-only protocol is fully verified and the user explicitly approves any write operation.
- **Keep `todo.md` updated**: Mark `[x]` as tasks complete, record key findings in `notes/`, and commit atomically with Conventional Commits (`docs(...)`, `feat(...)`, `fix(...)`, `test(...)`).
- **Verification**: Every Rust change must pass `cargo fmt --check`, `cargo clippy --all-targets`, and `cargo test`.

---

## Hardware Reference (`27c6:533c`)

- **USB VID:PID**: `27c6:533c` (sibling 53xc PIDs: `538c`, `530c`, `5840`)
- **Speed**: USB 2.0 Full Speed (12 Mbps)
- **Interface 0**: Vendor Specific (`0xff`), 2 Bulk endpoints:
  - `0x01` — EP 1 OUT (Bulk, `wMaxPacketSize = 64`)
  - `0x83` — EP 3 IN (Bulk, `wMaxPacketSize = 64`)
- **Reference binary (local only, gitignored)**: `blob/rootfs/usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-tod-goodix-53xc-0.0.6.so`

---

## Phase 0 — Environment & Repo Setup

- [x] Initialize git repo (`~/git/goodix-533c-driver`) and `.gitignore`
- [x] Scaffold Rust crate (`Cargo.toml`, `nusb`, `rlib` + `cdylib`) and verify `cargo run` detects `27c6:533c`
- [x] Add development udev rule (`udev/60-goodix-533c.rules`) and document install instructions in `README.md`
- [x] Record full `lsusb -v` descriptor details in `notes/usb-descriptors.md`

---

## Phase 1 — Protocol Reverse Engineering & Specification

Goal: Produce a complete, self-contained protocol spec in `notes/protocol.md` before writing hardware I/O code.

- [x] **1.1 Prior art audit**: Inspect `goodix-fp-linux-dev` (`goodix-fp-dump` / `libfprint` Goodix `53xx` drivers) to document what is shared across `53xx`/`53xc` vs specific to `533c`
- [x] **1.2 Packet framing & transport**: Disassemble `IoHubMcuSendCmd2`, `McuRecvPackageStub`, and `IoHubWriteTls` in the local `.so` to document:
  - Outer USB chunking (64-byte bulk packets, continuation headers, padding)
  - Inner MCU command envelope (command byte, payload length, checksum/CRC, ACK format)
- [x] **1.3 Read-only MCU commands**: Extract command IDs and request/response layouts for:
  - NOP / ping / reset
  - Firmware version / chip ID / sensor type (`sensor type = %d`)
  - TLS status (`McuGetTlsStatusStub`)
  - PSK read/status (`PresetPskReadR`, `PresetPskReadG`, `PresetPskIsValidR`, `PresetPskIsVaildG`)
  - Sleep / power state (`McuSwitchToSleepModeStub`, `McuSetDrvStateStub`)
- [x] **1.4 TLS-PSK session**: Disassemble `PskUnify.c` (`GeneratePsk`, `McuProcessPskStub`, `McuStartTlsStub`, `McuStopTlsStub`) to document:
  - Whether the MCU acts as TLS client or TLS server
  - TLS version & cipher suite(s)
  - PSK derivation / default key / sealing behavior (especially how non-SGX Linux handles `PskUnify.c`)
- [x] **1.5 FDT & image capture**: Disassemble `FdtModuleUnify.c` (`FdtInitUnify`, `UpdateFdtUpBaseStub`, `IoEvtFdtStub`, `McuPovImageCheckStub`) to document:
  - Sensor config blob / register init
  - FDT wait-for-finger-down / finger-up event format
  - Raw image dimensions, bit depth (e.g., 12-bit packed), and frame decoding/calibration

---

## Phase 2 — Rust USB Transport & MCU Framing

Goal: Talk to `27c6:533c` safely using read-only commands in pure Rust.

- [x] **2.1 Framing module (`src/protocol.rs`)**:
  - Implement Goodix outer USB packet chunking/reassembly and inner MCU command/ACK codec
  - Add thorough unit tests for framing, multi-chunk reassembly, checksums, and error handling
- [x] **2.2 USB transport (`src/usb.rs`)**:
  - Implement `GoodixUsb` wrapper around `nusb` (claim interface 0, bulk OUT `0x01`, bulk IN `0x83`, configurable timeouts, clean release)
  - Support sending MCU commands and reading ACK + response packets
- [x] **2.3 Read-only CLI (`goodix-533c-driver info`)**:
  - Query firmware version, sensor/chip info, and PSK/TLS status from live `27c6:533c`
  - Verify repeatable execution without hanging the USB device

---

## Phase 3 — TLS-PSK Session (`src/tls.rs`)

Goal: Establish an authenticated TLS-PSK channel with the `27c6:533c` MCU.

- [x] **3.1 TLS-PSK engine**:
  - Evaluate Rust TLS-PSK options (e.g., `mbedtls`, `openssl`, or a minimal focused TLS 1.2 PSK implementation matching the MCU's exact cipher suite)
  - Wire TLS record I/O over the Goodix `IoHubWriteTls` / `McuRecvPackageStub` transport
- [x] **3.2 Live handshake test**:
  - Add `goodix-533c-driver tls-test` CLI command
  - Verify full TLS-PSK handshake succeeds against `27c6:533c`

---

## Phase 4 — Finger Detection & Raw Image Capture (`src/fdt.rs`, `src/capture.rs`)

Goal: Capture clean, repeatable grayscale fingerprint images from `27c6:533c`.

- [x] **4.1 Sensor init & FDT**:
  - Implement sensor initialization and FDT base calibration
  - Implement finger-down / finger-up detection loop
- [x] **4.2 Image capture & decoding**:
  - Request encrypted image frame over TLS-PSK
  - Unpack raw sensor data into 8-bit grayscale image (`width x height`), apply background subtraction/normalization
- [ ] **4.3 CLI verification (`goodix-533c-driver capture --out frame.pgm`)**:
  - Capture a live fingerprint to PGM/PNG and verify ridge clarity *(calibration frame `108x88` verified; live finger capture ready for physical touch test)*

---

## Phase 5 — `libfprint` / `fprintd` Integration

Goal: Use the Rust driver natively with `fprintd` / PAM / KDE lockscreen on Fedora 45 without Dell's proprietary blob.

- [ ] **5.1 C-ABI bridge (`src/ffi.rs` + `include/goodix_533c.h`)**:
  - Export minimal C ABI (`open`, `close`, `capture_frame`, `free_frame`) from the `cdylib`
- [ ] **5.2 `libfprint` `FpImageDevice` driver**:
  - Write a thin `libfprint` `FpImageDevice` wrapper calling `libgoodix_533c.so` (reusing `libfprint`'s built-in NBIS/SIGFM matcher)
  - Document build & install steps (RPM/Meson) for Fedora 45
- [ ] **5.3 End-to-end verification**:
  - `fprintd-list $USER` detects `27c6:533c`
  - `fprintd-enroll` and `fprintd-verify` succeed reliably
