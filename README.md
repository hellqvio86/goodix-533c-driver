# 👆 goodix-533c-driver

[![CI](https://github.com/hellqvio86/goodix-533c-driver/actions/workflows/ci.yml/badge.svg)](https://github.com/hellqvio86/goodix-533c-driver/actions/workflows/ci.yml)
[![Security Scan](https://github.com/hellqvio86/goodix-533c-driver/actions/workflows/security.yml/badge.svg)](https://github.com/hellqvio86/goodix-533c-driver/actions/workflows/security.yml)
[![GitHub Release](https://img.shields.io/github/v/release/hellqvio86/goodix-533c-driver)](https://github.com/hellqvio86/goodix-533c-driver/releases/latest)
[![GitHub Downloads](https://img.shields.io/github/downloads/hellqvio86/goodix-533c-driver/total)](https://github.com/hellqvio86/goodix-533c-driver/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.89%2B%20(2021%20edition)-orange.svg)](https://www.rust-lang.org/)

🦀 Open-source **Rust** Linux driver and `libfprint` plugin for the Goodix `27c6:533c` (`GF5288_GM168SEC_APP_13016`, 53xc family) USB fingerprint sensor, verified on the Dell XPS 15 9500 — no proprietary vendor blobs shipped!

✅ **Working end-to-end on Fedora 45 (KDE Plasma 6)**: `fprintd-enroll`, `fprintd-verify`, KDE Settings enrollment, lock screen unlock, and `sudo` PAM authentication.

> **Disclaimer:** This is an independent community project provided **"as is"**, with **no warranty** and **no official support**. Use at your own risk.

---

## ✨ Features & Architecture

- 🦀 **Pure-Rust USB & protocol core (`goodix_533c`)**: USB bulk transport (`nusb 0.2`) with persistent receive framing, Goodix outer/inner MCU framing, pure-Rust TLS 1.2 PSK (`TLS_PSK_WITH_AES_128_CBC_SHA256` via RustCrypto with `zeroize` — zero OpenSSL dependency!), GF5288 OTP calibration, stateful FDT down/up detection, 4×4 sub-grid equalization + 17×17 local high-pass filter, and 12-bit image capture.
- 🔌 **Hardened C-ABI shared library (`libgoodix_533c.so`)**: Exported via `src/ffi.rs` + `include/goodix_533c.h` with structured status codes, `goodix_533c_last_error()`, and `catch_unwind` FFI safety.
- 🧩 **`libfprint` `FpImageDevice` driver (`libfprint/goodix533c.c`)**: Integrates cleanly with `fprintd`, KDE Plasma, GNOME, and PAM, with 2× bilinear upscaling (`216×176`) for NBIS `mindtct` minutiae matching.
- 📦 **Automated Releases & Signed Mirror**: Every `v*` tag publishes Fedora RPM, Debian/Ubuntu DEB, `libfprint` tarballs, CycloneDX SBOM, SLSA provenance attestations, and `SHA256SUMS.txt` on [GitHub Releases](https://github.com/hellqvio86/goodix-533c-driver/releases), plus a GPG-signed DNF & APT repository on [GitHub Pages](https://hellqvio86.github.io/goodix-533c-driver/).
- 🛡️ **Hardware-safe by design**: Read-only against sensor flash — never sends firmware-update or PSK-overwrite commands. Assumes the factory all-zero default PSK and verifies its SHA-256 hash on open.

---

## 💻 Supported Hardware & Validation Matrix

Only **`27c6:533c`** (`GF5288_GM168SEC_APP_13016`) is enabled by default in enumeration, udev, and `libfprint`. Other Goodix 53xc PIDs (`538c`, `530c`, `5840`) are intentionally not enabled until independently validated on live hardware.

| Target | Hardware / Revision | Status | Notes |
| --- | --- | --- | --- |
| **Fedora 45 (x86_64, KDE Plasma 6)** | Dell XPS 15 9500, `27c6:533c` (`GF5288_GM168SEC_APP_13016`), `libfprint v1.94.100` | ✅ **Verified** | Live `probe`, `info`, `tls-test`, `capture`, `fprintd-enroll`, `fprintd-verify`, KDE lock screen, and `sudo` PAM |
| **Fedora 45 (x86_64)** | Dell XPS 13 9300, `27c6:533c` (`GF5288_GM168SEC_APP_13016`), `libfprint v1.94.100` | ✅ **Verified** | Reported working in [#15](https://github.com/hellqvio86/goodix-533c-driver/issues/15) (units shipping with `GF5288_GM168_TESTAPP_10016` must be provisioned once first; see Troubleshooting) |
| **Debian Bookworm (amd64)** | `libfprint v1.94.100` container build | 🔧 **Build-tested** | `.deb` and `libfprint` tarball built in CI; not yet validated on live Debian/Ubuntu hardware |
| **Other Goodix 53xc PIDs** | `27c6:538c`, `530c`, `5840` | ⚠️ **Untested / Disabled** | Not enabled by default; requires hardware protocol/calibration verification |

---

## 🚀 Quick Install on Fedora 45 (with `fprintd` / KDE Plasma)

### Option A: GPG-Signed DNF / APT Mirror (Recommended / Fastest)

No `git clone`, Rust toolchain, or Docker/Podman required — packages and repository metadata are GPG-signed in CI (`A82F6E2084013AD6CD77B0EFCD8B47830B689C49`):

```bash
# Fedora (DNF)
sudo curl -fsSL https://hellqvio86.github.io/goodix-533c-driver/goodix-533c.repo -o /etc/yum.repos.d/goodix-533c.repo
sudo dnf install -y goodix-533c-driver

# Debian / Ubuntu (APT)
sudo curl -fsSL https://hellqvio86.github.io/goodix-533c-driver/goodix-533c-archive-keyring.gpg -o /usr/share/keyrings/goodix-533c-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/goodix-533c-archive-keyring.gpg] https://hellqvio86.github.io/goodix-533c-driver/deb bookworm main" | sudo tee /etc/apt/sources.list.d/goodix-533c.list
sudo apt update && sudo apt install -y goodix-533c-driver
```

Or download `goodix-533c-driver-*.fc45.x86_64.rpm` directly from [GitHub Releases](https://github.com/hellqvio86/goodix-533c-driver/releases/latest) (verify with `SHA256SUMS.txt` or `gh attestation verify`):

```bash
sudo dnf install --nogpgcheck ./goodix-533c-driver-*.fc45.x86_64.rpm
```

The RPM installs everything needed out of the box:
- `goodix-533c-driver` CLI and `libgoodix_533c.so`
- Patched `libfprint-2.so.2.0.0` in `/usr/lib64/goodix-533c/` + `fprintd.service` systemd drop-in (`/usr/lib/systemd/system/fprintd.service.d/goodix-533c.conf`) so only `fprintd` loads it — system-wide `libfprint` resolution is unchanged and survives `dnf upgrade`
- `udev` rule + `goodix533c_fprintd` SELinux policy module, and restarts `fprintd`

To enroll and verify right away:

```bash
fprintd-enroll
fprintd-verify
```

To uninstall and revert cleanly to stock Fedora `libfprint`:

```bash
sudo dnf remove goodix-533c-driver
```

> **Debian / Ubuntu (`.deb`):** Install `./goodix-533c-driver_*_amd64.deb` with `sudo apt install` for the CLI, `libgoodix_533c.so`, and udev rule, and pair with `goodix-533c-libfprint-*-debian-bookworm.amd64.tar.gz` if using `fprintd` (build-tested in CI; untested on live Debian/Ubuntu hardware).

### Option B: Build & Install Locally via Container (`make`)

Requires Docker (or `CONTAINER_TOOL=podman`):

```bash
git clone https://github.com/hellqvio86/goodix-533c-driver.git
cd goodix-533c-driver
make install-libfprint-fedora
```

This builds `libgoodix_533c.so.0` and patched `libfprint-2.so.2.0.0` inside a clean Fedora 45 container, backs up the stock Fedora library under `/var/lib/goodix-533c/` (keyed by `libfprint` NVR), installs the udev rule, restores SELinux contexts, and restarts `fprintd`. To restore stock `libfprint` (or `dnf reinstall libfprint` if distro `libfprint` was upgraded), run `make uninstall-libfprint-fedora`.

### Verify Release Provenance

Every GitHub Release includes `SHA256SUMS.txt`, a CycloneDX 1.5 SBOM, `BUILD_METADATA.json`, and GitHub SLSA build provenance attestations:

```bash
sha256sum -c SHA256SUMS.txt
gh attestation verify goodix-533c-driver-*.fc45.x86_64.rpm --owner hellqvio86
```

---

## 🛠️ Developer / CLI Usage

### 1. Prerequisites

Zero C crypto or libusb development headers required — just Rust (1.88+) and `gcc` for linking:

```bash
sudo dnf install -y gcc
rustup component add rustfmt clippy
```

### 2. Grant Non-Root USB Access for Developer CLI (Opt-In)

The default `udev/60-goodix-533c.rules` only enables USB autosuspend (`fprintd` runs as root and does not need `uaccess`). For local non-root CLI testing on a single-user dev machine, install the opt-in rule:

```bash
sudo cp udev/60-goodix-533c-cli.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger -s usb -a idVendor=27c6
```

### 3. CLI Subcommands

```bash
# 🔍 Detect connected Goodix 53xc USB sensors
cargo run -- probe

# 📋 Read firmware version, PSK hash, chip ID, and OTP (read-only)
cargo run -- info

# 🔐 Verify in-process TLS 1.2 PSK handshake
cargo run -- tls-test

# 🖼️ Capture a background calibration frame (no finger; mode 0600)
cargo run -- capture-cal ./clear.pgm

# 👆 Wait for finger touch and capture a normalized 8-bit fingerprint PGM (mode 0600)
cargo run -- capture ./finger.pgm --timeout 15
```

### 4. Build Packages in Containers

```bash
make rpm               # 📦 Fedora 45 RPM (includes SELinux policy module) -> dist/*.rpm
make deb               # 📦 Debian Bookworm DEB -> dist/*.deb
make libfprint-fedora  # 🧩 Fedora 45 libfprint + libgoodix_533c.so -> dist/libfprint/
make libfprint-debian  # 🧩 Debian/Ubuntu libfprint + libgoodix_533c.so (CI-built, untested on live Debian HW) -> dist/libfprint-debian/
make packages          # 📦 Build both RPM & DEB (supports CONTAINER_TOOL=podman)
```

---

## 🧪 Linting & Testing

Run formatting check, strict Clippy linting, and all unit + mock-transport tests in one command:

```bash
make check
```

To auto-format code:

```bash
make fmt
```

---

## 🛡️ Threat Model & Security Notes

- **All-zero factory PSK & USB trust boundary**: Goodix `27c6:533c` sensors ship with an all-zero 32-byte PSK. `verify_default_psk` confirms the sensor reports the expected factory SHA-256, but **does not** authenticate the USB peer against a physical or local attacker who spoofs `27c6:533c` with a USB gadget and replays captured/synthetic images to `fprintd` → PAM. Captured fingerprints must not be treated as trustworthy identity evidence when the USB bus or device can be malicious.
- **Root-only default access**: The default udev rule (`udev/60-goodix-533c.rules`) does **not** grant `uaccess` to unprivileged session processes, so arbitrary user processes cannot read raw biometric frames or send raw USB opcodes.
- **Opcode allowlist**: `encode_mcu_message` enforces `ALLOWED_OPCODES` in code and rejects flash-erase (`0xa4`), PSK-write (`0xe0`), firmware-write (`0xf0`), and sensor-register-write (`0x80`) opcodes.
- **Biometric files**: CLI `capture` / `capture-cal` write PGMs with mode `0600`, refuse symlinks, and refuse overwriting existing files without `--force`.

---

## 🩺 Troubleshooting

- **Permission denied opening USB device**: Reload udev rules (`sudo udevadm control --reload-rules && sudo udevadm trigger -s usb -a idVendor=27c6`) or re-plug / reboot.
- **`PSK mismatch` error**: This driver currently only supports sensors with the factory all-zero PSK (the standard Dell XPS 15 9500 factory state) and intentionally refuses to overwrite device flash.
- **`OTP checksum mismatch` / `TESTAPP` firmware (e.g. `GF5288_GM168_TESTAPP_10016`)**: Some units (such as certain Dell XPS 13 9300 laptops) ship in an unprovisioned factory/test state with `TESTAPP` firmware, an empty OTP calibration block, and an uninitialized TLS key even if `0xe4` reports the all-zero PSK hash. Because this driver is strictly read-only against sensor flash by default, run Goodix's TOD driver (`libfprint-tod-goodix` 53xc) or Windows Hello **once** to provision the sensor to `GF5288_GM168SEC_APP_13016`, after which `goodix-533c-driver` works out of the box (see [#15](https://github.com/hellqvio86/goodix-533c-driver/issues/15)). Alternatively, an experimental opt-in CLI provisioner (`goodix-533c-driver provision --from-tod-so <path> --yes-flash`) is available, **untested on live `TESTAPP` hardware — use at your own risk** (writing MCU flash can brick the sensor if interrupted or mismatched).
- **Distro `libfprint` stays untouched**: `goodix-533c-driver` scopes its patched `libfprint-2.so.2.0.0` to `fprintd.service` via `LD_LIBRARY_PATH` in `/usr/lib/systemd/system/fprintd.service.d/goodix-533c.conf`, so `dnf upgrade` of Fedora's `libfprint` will not overwrite it.
- **Poor match rate**: Press firmly and flat on the sensor during enrollment, lifting cleanly between scans (`fprintd-delete "$USER" && fprintd-enroll`).

### Quick Guide: Downloading & Provisioning a `TESTAPP` Sensor

If `sudo goodix-533c-driver doctor` reports `TESTAPP` firmware (e.g. `GF5288_GM168_TESTAPP_10016`) or `OTP checksum mismatch`, your sensor shipped in an unprovisioned factory state (seen in [#15](https://github.com/hellqvio86/goodix-533c-driver/issues/15)) and needs a **one-time** update to `GF5288_GM168SEC_APP_13016`.

Use the helper script [`bin/provision-testapp.sh`](bin/provision-testapp.sh), which downloads the official Dell/Canonical `libfprint-2-tod1-goodix` `0.0.6` `.deb` over HTTP, **verifies its SHA-256** (`b921e155fd35b06341a453b9c6f6c4c7101f199aee314403826c517156a4b038`), and extracts `libfprint-tod-goodix-53xc-0.0.6.so`:

```bash
# 1. Dry-run: download, verify SHA-256, extract, and validate the firmware (no USB writes)
./bin/provision-testapp.sh

# 2. Extract the .so if you want to run Goodix's TOD driver once (confirmed working in #15)
./bin/provision-testapp.sh --extract-only /tmp/goodix-tod
```

- **Confirmed working path (Method 1):** Run `libfprint-tod-goodix-53xc-0.0.6.so` once against `fprintd` via `LD_LIBRARY_PATH` + `FP_TOD_DRIVERS_DIR` (nothing installed system-wide), trigger `fprintd-list "$USER"`, then restart `fprintd` and verify with `sudo goodix-533c-driver doctor`.
- **Dual-boot path (Method 2):** Boot Windows once and open Sign-in options → Fingerprint recognition, then reboot into Linux.
- **Experimental CLI path (Method 3, use at your own risk):** `sudo ./bin/provision-testapp.sh --yes-flash` (currently sends `0xa4` → `0xf0` → `0xf4` without the `0xe0` PSK write seen in `#15`).

---

## 🗂️ Project Layout

- `src/protocol.rs` — Goodix outer message pack (`0xa0`/`0xb0`/`0xb2`) and inner MCU framing + unit tests
- `src/usb.rs` — Pure-Rust `nusb 0.2` bulk OUT (`0x01`) / IN (`0x83`) transport with stateful FDT arm/poll
- `src/tls.rs` — In-process TLS 1.2 PSK server (`PSK-AES128-CBC-SHA256`) + loopback tests
- `src/capture.rs` — GF5288 OTP calibration, 256-byte config patching, 4×4 grid equalization, 12-bit decoding, PGM export
- `src/ffi.rs` & `include/goodix_533c.h` — Hardened C-ABI `cdylib` exports (`goodix_533c_*`)
- `libfprint/goodix533c.c` — Upstream-style `libfprint` `FpImageDevice` driver with 2× bilinear upscaling & `AWAIT_FINGER_OFF`
- `src/main.rs` — CLI (`probe`, `info`, `tls-test`, `capture-cal`, `capture`)
- `packaging/` — Containerized Fedora RPM, Debian DEB, and Fedora `libfprint` build specs
- `udev/60-goodix-533c.rules` — Root-only default udev rule (see `udev/60-goodix-533c-cli.rules` for opt-in `uaccess`)
- `notes/` — Clean-room USB descriptor, binary analysis, wire protocol, and hardware verification docs (`notes/verification.md`)
- `todo.md` — Phased roadmap & remaining polish items

---

## 📄 License

Licensed under the [MIT License](LICENSE). Provided **"as is"**, without warranty of any kind or official support — use at your own risk.

<p align="right">
  <a href="https://www.buymeacoffee.com/olofhellqvc">
    <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" height="48">
  </a>
</p>
