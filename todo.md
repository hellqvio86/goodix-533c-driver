# Critical Review & Agent TODO — goodix-533c-driver

Agent-consumable engineering plan derived from a full critical review of the
current codebase (v0.1.1). Preserve existing clean-room constraints.

## Agent Guardrails (do not relax)

- **Never commit vendor blobs**: `blob/`, `*.deb`, proprietary `*.so` stay gitignored.
- **Hardware safety first**: Do **not** send firmware-update (`McuUpdate*`) or
  PSK-overwrite (`PresetPskWrite*`) commands to live hardware unless the user
  explicitly approves a write operation after read-only paths are proven stable.
- **Keep this file updated**: Mark `[x]` when done, record findings in `notes/`,
  use Conventional Commits.
- **Verification gate**: Every Rust change must pass
  `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Prefer pure-Rust / minimal-unsafe. Document every remaining `unwrap` / `unsafe`.

---

## Executive Summary (Critical Review)

**What works well**
- Clean separation: `protocol` → `usb` → `tls` → `capture` → `ffi` / CLI.
- Solid reverse-engineering notes and unit tests for framing, OTP calibration,
  FDT base generation, and PGM export.
- Packaging (RPM/DEB via containers), udev rule, CI, C-ABI skeleton exist.
- Correct high-level TLS model (host = TLS 1.2 PSK *server*, MCU = client).

**Critical gaps / risks (priority order)**
1. **Rust edition 2024** is not stable on many toolchains; project currently fails
   to even parse `Cargo.toml` on Cargo 1.75.
2. **Live finger capture not fully proven** (Phase 4.3 still open). Calibration
   path works; end-to-end touch → clear ridge image needs hardware validation
   and hardening.
3. **Hard-coded all-zero `DEFAULT_PSK`**. Works on many factory devices but is
   not universal; no discovery, no fallback, no clear error when MCU expects a
   different key.
4. **TLS production path contains `.unwrap()`** on OpenSSL builder / cipher setup.
   Any OpenSSL config failure becomes a panic instead of a clean `TlsError`.
5. **FFI is too thin for real `libfprint` use**: null-on-error open, opaque
   negative error codes, no last-error string, no multi-device selection, no
   device identity / status queries.
6. **No `libfprint` `FpImageDevice` / TOD plugin** yet (Phase 5 incomplete).
7. **Protocol / image path under-documented** in `notes/protocol.md` (TLS record
   framing over USB, exact `MCU_GET_IMAGE` request/response, error recovery).
8. **Error recovery & power management** incomplete (stuck TLS session, sleep /
   wake races, partial bulk transfers).
9. **Heavy OpenSSL dependency + `SECLEVEL=0`**. Acceptable for matching the MCU,
   but increases attack surface and packaging complexity; document why and
   consider a narrower TLS-PSK implementation later.
10. **Testing is unit-only**. CI cannot exercise USB/TLS/capture paths; no mock
    transport or golden protocol fixtures beyond framing tests.

---

## Phase A — Build / Toolchain Hardening (do first)

Goal: make the project build and test reliably on current stable Rust.

- [x] **A.1 Edition / MSRV**
  - Decide supported Rust version. Prefer `edition = "2021"` (or stable 2024
    once widely available) and document MSRV in `README.md` / `Cargo.toml`.
  - Remove or gate any 2024-only syntax so `cargo test` works on stable.
- [x] **A.2 Eliminate production panics**
  - Replace every `.unwrap()` / `.expect()` in non-test code (especially
    `src/tls.rs` OpenSSL acceptor/connector construction) with proper
    `Result` / `TlsError` propagation.
  - Audit `src/usb.rs`, `src/capture.rs`, `src/ffi.rs` for the same.
- [x] **A.3 Clippy + fmt gate**
  - Ensure `make check` (or CI) fails on any new warning. Fix existing ones if any.
- [x] **A.4 Dependency hygiene**
  - Pin / document OpenSSL system requirement.
  - Evaluate whether `nusb` version and feature flags are minimal and correct
    for the supported kernels / distros.

---

## Phase B — Protocol & Notes Completeness

Goal: self-contained, accurate protocol spec so future agents do not need the
vendor binary.

- [x] **B.1 Expand `notes/protocol.md`**
  - Document full outer flags (`0xa0` / `0xb0` / `0xb2`), multi-chunk reassembly
    rules, and timeout / retry behaviour actually implemented.
  - Document TLS-over-USB record transport (how handshake and application data
    are wrapped, continuation, padding).
  - Document `MCU_GET_IMAGE` request payload, expected decrypted size
    (`PACKED_IMAGE_BYTES` = 14256), and error/ACK sequences.
  - List all implemented opcodes vs known-but-unimplemented opcodes; mark
    write/dangerous ones clearly.
- [ ] **B.2 Cross-check with live device**
  - Capture and archive (in gitignored `blob/` or private notes) successful
    `info`, `tls-test`, `capture-cal`, and `capture` traces for regression.
- [x] **B.3 Config / OTP robustness**
  - Document OTP layout and how `CalibrationParams::from_otp` derives DAC /
    TCODE / FDT values.
  - Add tests or assertions for malformed / short OTP instead of silent failure
    or panic.

---

## Phase C — Capture Path Hardening (finish Phase 4)

Goal: reliable, repeatable finger images on real `27c6:533c` hardware.

- [x] **C.1 Live finger capture verification**
  - Complete and mark Phase 4.3: physical touch test, confirm ridge clarity
    on multiple fingers / pressure levels / dryness.
  - Record success criteria (visual quality, consistent dimensions, no USB hang).
- [ ] **C.2 Background / normalization stability**
  - Re-calibrate on open or after sleep? Document policy.
  - Guard against divide-by-zero / flat frames (already partially handled;
    ensure all paths covered).
- [x] **C.3 FDT robustness**
  - Handle finger-up / timeout / spurious events cleanly.
  - Expose configurable timeout and cancel path from CLI and FFI.
- [ ] **C.4 Image quality / diagnostics**
  - Optional CLI flag to dump raw 12-bit / intermediate frames for debugging.
  - Consider a simple quality score (contrast, coverage) later for enrollment UX.

---

## Phase D — PSK & TLS Reliability

- [x] **D.1 PSK discovery / non-zero keys**
  - On open, read PSK metadata / hash (`preset_psk_read`) and compare with
    `DEFAULT_PSK_SHA256`.
  - Clear error message when device PSK ≠ all-zero (or when hash mismatches).
  - Design (but do not implement write) path for user-supplied PSK if needed.
- [x] **D.2 TLS session lifecycle**
  - Explicit stop / re-handshake after errors or sleep.
  - Timeouts on every USB/TLS exchange; no infinite waits.
  - Map OpenSSL / handshake failures to structured errors (no panics).
- [x] **D.3 Reduce OpenSSL surface (optional, later)**
  - Replaced OpenSSL with pure-Rust `TLS_PSK_WITH_AES_128_CBC_SHA256` (RustCrypto `aes`/`cbc`/`hmac`/`sha2`/`getrandom`/`subtle`); zero `libssl` dependency.

---

## Phase E — Robust USB / Error Recovery

- [ ] **E.1 Transfer edge cases**
  - Short reads, stalled endpoints, device reset mid-command.
  - Automatic interface reclaim / soft reset strategy after protocol desync.
- [x] **E.2 Power management**
  - Reliable `sleep_mode` + wake sequence used by `close` and after idle.
  - Verified on Dell XPS 15 9500 (Fedora 45 KDE Plasma lock screen & PAM login).
- [x] **E.3 Multi-device**
  - `open_first` is insufficient. Add enumeration + open-by-bus/address or
    by serial if available; expose from CLI (`--device`) and FFI.

---

## Phase F — C-ABI & libfprint Integration (finish Phase 5)

Goal: usable with `fprintd` / PAM without proprietary Dell blob.

- [x] **F.1 Harden existing FFI (`src/ffi.rs` + header)**
  - Replace bare negative codes with documented enum / constants.
  - Add `goodix_533c_last_error()` (thread-local or handle-local string).
  - Add identity helpers: VID/PID, firmware string, sensor dimensions already
    present — also bus/address or unique id if possible.
  - Null-check and size-check all pointers; never panic across FFI boundary.
  - Consider `goodix_533c_open_path` / open-by-id for multi-device.
- [x] **F.2 `libfprint` driver / TOD plugin**
  - Implement thin `FpImageDevice` (or TOD) that loads `libgoodix_533c.so`
    and drives open → capture → close.
  - Prefer upstreamable code; document exact Meson / packaging steps for
    Fedora 45 and Debian/Ubuntu.
- [x] **F.3 End-to-end verification checklist**
  - [x] `fprintd-list` shows the sensor
  - [x] `fprintd-enroll` succeeds repeatedly (verified multiple fingers enrolled in KDE Plasma & CLI)
  - [x] `fprintd-verify` succeeds / fails correctly (verified live PAM / login matching)
  - [x] Lock screen / PAM login works (verified on Dell XPS 15 9500 KDE Plasma)
  - Record any kernel / udev / permission issues and fixes.

---

## Phase G — Testing Strategy

- [ ] **G.1 Protocol golden tests**
  - Expand unit tests with recorded request/response hex fixtures (no live HW).
- [x] **G.2 Mock transport**
  - Introduce a trait or test double for USB bulk so TLS + capture logic can
    be exercised in CI without hardware.
- [ ] **G.3 Hardware smoke script**
  - Documented optional script (or `cargo` examples) that runs `probe` →
    `info` → `tls-test` → `capture-cal` → `capture` and exits non-zero on
    regression (for developers with the sensor).
- [ ] **G.4 CI improvements**
  - Keep package builds; add MSRV job if edition/MSRV is pinned.
  - Fail on outdated lockfile / security advisories if practical.

---

## Phase H — Docs, Packaging, UX Polish

- [x] **H.1 README accuracy**
  - Reflect real status of capture and libfprint integration.
  - Document PSK assumptions, OpenSSL requirement, known limitations
    (single-device open, all-zero PSK, etc.).
  - Add troubleshooting (permission denied, TLS fail, blank images).
- [ ] **H.2 Packaging**
  - Verify installed udev rule + `ldconfig` behaviour on both RPM and DEB.
  - Confirm library soname / path consistency (`lib64` vs multiarch).
  - Version bump policy when ABI of the cdylib changes.
- [x] **H.3 CLI ergonomics**
  - Consistent error messages and exit codes.
  - Optional `--verbose` / log level for protocol debugging.
  - `capture` path already exists; ensure it matches documented behaviour
    after Phase C.

---

## Suggested Immediate Next Actions (for an agent)

1. Fix edition / MSRV so the crate builds on current stable Rust (**A.1**).
2. Remove production `.unwrap()`s in `tls.rs` (**A.2**).
3. Expand `notes/protocol.md` for the image + TLS path (**B.1**).
4. Hardware-validate live finger capture and close Phase 4.3 (**C.1**).
5. Add PSK hash check and better TLS errors (**D.1 / D.2**).
6. Flesh out FFI error reporting, then start the libfprint wrapper (**F.1 → F.2**).

---

## Out of Scope / Explicit Non-Goals (for now)

- Writing PSK or firmware to the device.
- Implementing host-side matching / enrollment algorithms (use libfprint NBIS/SIGFM).
- Supporting non-53xc Goodix sensors.
- Windows / macOS drivers.
- Shipping any reverse-engineered vendor binary or extracted secrets beyond
  the already-public all-zero default PSK behaviour.
