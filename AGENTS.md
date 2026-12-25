# AGENTS.md — `goodix-533c-driver`

Guidance for AI coding agents and contributors working on this repository.

## 1. Project Overview

Open-source **Rust** Linux driver, CLI, C-ABI shared library (`libgoodix_533c.so`), and `libfprint` `FpImageDevice` driver (`libfprint/goodix533c.c`) for the Goodix `27c6:533c` (`GF5288_GM168SEC_APP_13016`, 53xc family) USB fingerprint sensor.

## 2. Non-Negotiable Safety Guardrails

- **Hardware flash safety**: NEVER send flash-erase (`0xa4` `MCU_ERASE_APP`), PSK-write (`0xe0` `PRESET_PSK_WRITE_R`), firmware-update (`0xf0` `WRITE_FIRMWARE`), or sensor-register-write (`0x80`) commands to live hardware without explicit user approval. `encode_mcu_message` enforces `ALLOWED_OPCODES` in code (`src/protocol.rs`); see [notes/protocol.md](notes/protocol.md) for the authoritative opcode table. This driver is read-only against sensor flash and verifies the factory all-zero PSK hash (`0xe4`) before starting TLS.
- **No proprietary blobs**: NEVER commit vendor `.deb`, `.so`, firmware dumps, or reverse-engineered binaries. Keep local scratch inspection files inside gitignored `blob/`.
- **Clean-room documentation**: Keep protocol specifications self-contained in `notes/protocol.md` so future work does not depend on proprietary binaries.
- **No direct pushes to `main` (PRs only)**: Only humans push directly to `main`. All agent and contributor changes must be committed on a feature branch and submitted via a Pull Request.

## 3. Rust Best Practices

- **Edition & MSRV**: Target **Rust 2021 edition** with **MSRV 1.89** (`Cargo.toml` `rust-version = "1.89"`). Avoid nightly or post-1.89 syntax.
- **Zero production panics**: Never use `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or unchecked indexing (`slice[i]`) on untrusted/device data in non-test code. Propagate typed errors (`Result<T, E>`).
- **Structured errors**: Use domain-specific error enums (`ProtocolError`, `UsbError`, `TlsError`, `CaptureError`) implementing `std::fmt::Display`, `std::error::Error`, and `From` conversions. Never swallow errors silently with `let _ = ...` unless explicitly documented (e.g., best-effort cleanup on close).
- **Minimal dependencies**: Keep `Cargo.toml` lean (`nusb` + RustCrypto `aes`/`cbc`/`hmac`/`sha2`/`getrandom`/`subtle` — zero OpenSSL / C crypto dependencies). Avoid adding heavy crates when stdlib suffices. Always keep `Cargo.lock` synchronized (`cargo build --release --locked` is enforced in container builds).
- **Testable I/O via traits**: Route USB/protocol operations through the `GoodixTransport` trait (`src/usb.rs`) so protocol, TLS, and capture logic can be tested without live hardware (`tests/mock_transport.rs`).
- **Timeouts on every I/O path**: Every USB bulk transfer and TLS exchange must use explicit finite timeouts. Never block indefinitely on device reads.
- **Borrowing & ownership**: Prefer borrowing slices (`&[u8]`) over cloning `Vec<u8>`, use `as_chunks::<N>()` for fixed-width framing/decoding, and avoid `unsafe` outside `src/ffi.rs`.

## 4. C-ABI / FFI (`src/ffi.rs` & `include/goodix_533c.h`)

- **Never unwind across FFI**: Wrap every `extern "C"` function body in `std::panic::catch_unwind` and return `GOODIX_533C_ERR_PANIC` (`-99`) on panic.
- **Validate all inputs**: Null-check every pointer and verify output buffer lengths (`out_len >= SENSOR_PIXELS`) before constructing slices. Document `# Safety` contracts on every `unsafe extern "C"` function.
- **Consistent error reporting**: Return `Goodix533cStatus` (`GOODIX_533C_OK = 0` or negative `GOODIX_533C_ERR_*`) and populate thread-local `goodix_533c_last_error()` (sanitizing interior NUL bytes).
- **Header parity**: Any ABI change in `src/ffi.rs` MUST be mirrored in `include/goodix_533c.h` and `libfprint/goodix533c.c`.

## 5. Hardware & `libfprint` Invariants

- **FDT framing**: FDT requests are 26 bytes `[op_code, 0x01, fdt_base(24B)]` (`0x0d` manual, `0x0c` down, `0x0e` up). Replies are 28 bytes `[irq_status(2B), touch_flag(2B), fdt_data(24B)]` — always read `fdt_data` from `&reply[4..28]`.
- **Stateful FDT polling**: Arm `0x32` (`arm_fdt_down`) or `0x34` (`arm_fdt_up`) **once** and poll `poll_fdt_event()` across timeouts. Never resend `0x32`/`0x34` on every poll timeout or it will race with incoming touch events and desync the MCU.
- **Image pipeline**: Capture background at `dac_h` (matching finger captures), allow a short settle delay (~150ms) after FDT-down, equalize the GF5288 4×4 fixed-pattern readout grid on 12-bit diffs, stretch interior 2nd–98th percentiles, and invert to dark ridges on a light background for NBIS `mindtct`.
- **`libfprint` driver (`libfprint/goodix533c.c`)**:
  - Implement `dev_change_state` for `AWAIT_FINGER_ON`, `AWAIT_FINGER_OFF` (via `goodix_533c_wait_finger_up`), and `INACTIVE`.
  - Upscale native `108×88` frames 2× bilinear (`216×176`, `ppmm = 19.685`) so NBIS `mindtct` extracts sufficient minutiae.

## 6. Verification & Release Workflow

Run `make doctor` in a fresh environment or when diagnosing build/CI/test issues (checks Rust toolchain, `Cargo.lock` `--locked` sync, container tool, `cc`, and whether a live `27c6:533c` sensor is attached — note `tests/scripted_capture.rs` has a no-hardware `goodix_533c_open().is_null()` assertion that fails when live `27c6:533c` hardware is attached). For live sensor/host diagnostics, run `cargo run -- doctor` (strictly read-only).

Run before every commit:

```bash
make doctor
make check
# Runs:
#   cargo fmt --all -- --check
#   cargo clippy --all-targets --all-features -- -D warnings
#   cargo test --all-targets
```

Containerized builds (Docker or `CONTAINER_TOOL=podman`):

```bash
make rpm                    # Fedora 45 RPM
make deb                    # Debian Bookworm DEB
make libfprint-fedora       # Fedora 45 libfprint + libgoodix_533c.so
make install-libfprint-fedora   # Build & install locally on Fedora (backs up stock libfprint)
```

When cutting a release:
1. Bump `version` in `Cargo.toml`.
2. Add a `## [<version>] - YYYY-MM-DD` entry in `CHANGELOG.md` (this drives both the RPM `%changelog` and GitHub Release notes).
3. Run `make check` (this also updates `Cargo.lock` for `--locked` container builds).
4. Merge/push to `main` (humans only; agents must open a PR) — `.github/workflows/ci.yml` automatically builds RPM, DEB, and the Fedora `libfprint` tarball and publishes a GitHub Release with `SHA256SUMS.txt`.
