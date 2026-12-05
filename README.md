# goodix-533c-driver

[![CI](https://github.com/hellqvio86/goodix-533c-driver/actions/workflows/ci.yml/badge.svg)](https://github.com/hellqvio86/goodix-533c-driver/actions/workflows/ci.yml)
[![Security Scan](https://github.com/hellqvio86/goodix-533c-driver/actions/workflows/security.yml/badge.svg)](https://github.com/hellqvio86/goodix-533c-driver/actions/workflows/security.yml)
[![GitHub Release](https://img.shields.io/github/v/release/hellqvio86/goodix-533c-driver)](https://github.com/hellqvio86/goodix-533c-driver/releases/latest)
[![GitHub Downloads](https://img.shields.io/github/downloads/hellqvio86/goodix-533c-driver/total)](https://github.com/hellqvio86/goodix-533c-driver/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88%2B%20(2021%20edition)-orange.svg)](https://www.rust-lang.org/)

Open-source **Rust** Linux driver for the Goodix `27c6:533c` (`GF5288_GM168SEC_APP_13016`, 53xc family) USB fingerprint sensor found in the Dell XPS 15 9500 and related Dell laptops.

## Target Architecture

- **Pure-Rust USB & protocol core (`goodix_533c`)**: USB bulk transport (`nusb`), Goodix MCU framing, in-process TLS 1.2 PSK (`openssl`), GF5288 OTP calibration, FDT finger detection, and 12-bit image capture.
- **C-ABI shared library (`libgoodix_533c.so`)**: Exported via `src/ffi.rs` + `include/goodix_533c.h` for `libfprint` / C integration.

## Hardware

- **USB ID**: `27c6:533c` (`Shenzhen Goodix Technology Co.,Ltd. FingerPrint`)
- **Related IDs in the 53xc family**: `27c6:538c`, `27c6:530c`, `27c6:5840`
- **Sensor**: GF5288 (`108×88`, 12-bit packed grayscale)

---

## Fedora How-To

### 1. Install Prerequisites

```bash
sudo dnf install -y gcc openssl-devel pkgconf-pkg-config
```

Ensure Rust (`rustup`, `cargo`, `rustfmt`, `clippy`) is installed:

```bash
rustup component add rustfmt clippy
```

### 2. Grant Non-Root USB Access (udev rule)

```bash
sudo cp udev/60-goodix-533c.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger -s usb -a idVendor=27c6
```

### 3. Build & Run

```bash
# Detect the USB sensor
cargo run -- probe

# Read firmware version, PSK hash, chip ID, and OTP (read-only)
cargo run -- info

# Verify in-process TLS 1.2 PSK handshake
cargo run -- tls-test

# Capture a background calibration frame (no finger)
cargo run -- capture-cal /tmp/clear.pgm

# Wait for finger touch (15s timeout) and capture a normalized 8-bit fingerprint PGM
cargo run -- capture /tmp/finger.pgm
```

### 4. Build Release Shared Library (`libgoodix_533c.so`)

```bash
make release
# Outputs:
#   target/release/goodix-533c-driver
#   target/release/libgoodix_533c.so
```

### 5. Build RPM & DEB Packages (in Containers)

Packages are built cleanly inside Fedora 45 (`packaging/Dockerfile.rpm`) and Debian Bookworm (`packaging/Dockerfile.deb`) containers and exported into `dist/`:

```bash
# Build Fedora 45 RPM -> dist/goodix-533c-driver-0.1.0-1.fc45.x86_64.rpm
make rpm

# Build Debian/Ubuntu DEB -> dist/goodix-533c-driver_0.1.0_amd64.deb
make deb

# Build both (override with CONTAINER_TOOL=podman or FEDORA_VERSION=45)
make packages
```

Install the built RPM on Fedora:

```bash
sudo dnf install ./dist/goodix-533c-driver-*.fc45.x86_64.rpm
```

---

## Linting & Testing

Run formatting check, strict Clippy linting, and all unit tests in one command:

```bash
make check
```

Or run each step individually:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

To auto-format code:

```bash
make fmt
```

---

## Project Layout

- `src/protocol.rs` — Goodix outer message pack (`0xa0`/`0xb0`/`0xb2`) and inner MCU framing + unit tests
- `src/usb.rs` — Pure-Rust `nusb` bulk OUT (`0x01`) / IN (`0x83`) transport with timeouts
- `src/tls.rs` — In-process TLS 1.2 PSK server (`PSK-AES128-CBC-SHA256`) + loopback unit tests
- `src/capture.rs` — GF5288 OTP calibration, 256-byte config patching, FDT, 12-bit decoding, PGM export + unit tests
- `src/ffi.rs` & `include/goodix_533c.h` — C-ABI `cdylib` exports (`goodix_533c_*`) + unit tests
- `src/main.rs` — CLI (`probe`, `info`, `tls-test`, `capture-cal`, `capture`)
- `udev/60-goodix-533c.rules` — Fedora `uaccess` udev rule for non-root USB access
- `notes/` — USB descriptor, binary analysis, and wire protocol documentation
- `todo.md` — Phased roadmap for remaining `libfprint` / `fprintd` integration
- `blob/` — *(gitignored)* Local scratch directory for vendor `.deb` / `.so` inspection

---

## License

Licensed under the [MIT License](LICENSE).

<p align="right">
  <a href="https://www.buymeacoffee.com/olofhellqvc">
    <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" height="48">
  </a>
</p>
