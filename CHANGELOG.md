# Changelog

All notable changes to `goodix-533c-driver` are documented in this file.
This file drives both the RPM `%changelog` (via `packaging/sync-changelog.py`) and GitHub Release notes.

## [0.3.8] - 2026-12-25
- Document Dell XPS 13 9300 (`GF5288_GM168_TESTAPP_10016` -> `GF5288_GM168SEC_APP_13016`) provisioning workaround and add general no-warranty/no-support disclaimer in `README.md`.
- Add `TESTAPP` / `OTP checksum mismatch` diagnostic hints in CLI (`info`, `capture`) and FFI (`open_with_transport`).
- Document `0xa4`/`0xf0`/`0xf4` provisioning flow in `notes/binary-analysis.md` and `notes/protocol.md`.
- Add experimental opt-in `provision --from-tod-so <path> [--yes-flash]` CLI subcommand (dry-run by default; `--yes-flash` is untested on live `TESTAPP` hardware, use at own risk).

## [0.3.7] - 2026-12-12
- Publish GPG-signed DNF (Fedora) and APT (Debian/Ubuntu) package repositories via GitHub Pages (`packaging/build-mirror.sh` + `publish-mirror` CI job).
- Document DNF and APT mirror installation commands in `README.md`.

## [0.3.6] - 2026-12-12
- Upgrade RustCrypto dependencies (`aes` 0.9, `cbc` 0.2, `hmac` 0.13, `sha2` 0.11) and `getrandom` 0.4, migrating TLS 1.2 PSK record/RNG calls to `cipher` 0.5, `hmac::KeyInit`, and `getrandom::fill`.
- Bump minimum supported Rust version (MSRV) to `1.89` to match `aes` 0.9.4.
- Update GitHub Actions (`Swatinem/rust-cache`, `actions/upload-artifact`, `actions/download-artifact`, `actions/attest-build-provenance`, `docker/setup-buildx-action`).

## [0.3.5] - 2026-12-05
- Fix `PackStream` late-padding desync, reject unknown pack flags, and make header errors sticky until `clear()` (P0.1).
- Add self-contained `GoodixTlsSession::decrypt_frame` with `poisoned` state and transparent FFI session recovery (`GOODIX_533C_ERR_SESSION`) (P0.2).
- Validate FDT event commands (`0x32`/`0x34`), 28-byte FDT replies, `send_command` reply opcodes, and `reset_sensor` failures (P0.3).
- Route all C-ABI functions through `ffi_call` + `fail()` so `goodix_533c_last_error_code()` always matches the returned status, add `GOODIX_533C_ERR_ACCESS`, and guard `out_len > isize::MAX` (P0.4).
- Fix `libfprint/goodix533c.c` stale-result race with generation counter, implement `AWAIT_FINGER_OFF`, use 200ms poll slices, and wipe frame buffer with `explicit_bzero` (P1.1 / P1.6).
- Enforce `ALLOWED_OPCODES` in `encode_mcu_message` and fix `AGENTS.md` opcode labels (P1.4).
- Add `libgoodix_533c.so.0` ELF SONAME, `goodix_533c_abi_version()`, `[profile.release] panic = "unwind"`, and CI ABI/ASan/UBSan checks (P1.5 / P2.5).
- Write CLI biometric PGMs with `0600` permissions, `O_NOFOLLOW` symlink refusal, `--force` flag, and `Zeroizing` buffers (P1.6).
- Tighten default udev rule (remove default `uaccess`, add opt-in `udev/60-goodix-533c-cli.rules`), document threat model & `gh attestation verify` in `README.md`, unify `packaging/pins.env`, gate releases on `v*` tags, and add `bin/renovate/run.sh` + `renovate.json` (P1.2, P1.3, P1.7, P2.2).

## [0.3.4] - 2026-12-05
- Bundle patched `libfprint-2.so.2.0.0` in `/usr/lib64/goodix-533c/` with `/etc/ld.so.conf.d/` override so a single `dnf install` enables `fprintd` without conflicting with Fedora's `libfprint` RPM.

## [0.3.3] - 2026-12-05
- Pin container base image digests, publish CycloneDX 1.5 SBOM, `BUILD_METADATA.json`, and GitHub SLSA build provenance attestations.

## [0.3.2] - 2026-12-05
- Add persistent `PackStream` USB receive framing, bounded pack sizes, absolute deadlines, strict ACK validation, verified-only `27c6:533c` PID support, hardened TLS 1.2 PSK + constant-time CBC + `zeroize`, C ABI `open_ex`/`last_error_code`, pinned `libfprint` `v1.94.100`, Debian multiarch, MSRV 1.88 CI, and C header smoke test.

## [0.3.1] - 2026-12-05
- Add 17x17 local high-pass filter (summed-area table) on 4x4-equalized 12-bit finger frames to eliminate spatial vignette/pressure drift; fix `libfprint` deactivate-while-not-idle warning by waiting for finger-up at next `AWAIT_FINGER_ON`.

## [0.3.0] - 2026-12-05
- Replace OpenSSL with pure-Rust TLS 1.2 PSK (`TLS_PSK_WITH_AES_128_CBC_SHA256`) using RustCrypto; zero `libssl`/`openssl-devel` dependency.

## [0.2.6] - 2026-12-05
- Bundle compiled `goodix533c_fprintd.pp` SELinux policy module in RPM (`%post`/`%postun`) and add Debian/Ubuntu `libfprint` container build to CI Releases.

## [0.2.5] - 2026-12-05
- Fix 500ms FDT-down re-arm race by arming once and polling silently; add `goodix_533c_wait_finger_up` (`0x34`) and `AWAIT_FINGER_OFF` handling in `libfprint` driver.

## [0.2.4] - 2026-12-05
- Remove 4x4 readout fixed-pattern grid, invert to NBIS dark-ridge polarity, capture background at `dac_h` with 150ms settle delay, add 2x bilinear upscaling in `libfprint` driver, and add `make install/uninstall-libfprint-fedora` targets; verified live enrollment, verification, and PAM login.

## [0.2.3] - 2026-12-05
- Publish Fedora 45 `libfprint` `goodix533c` tarball in GitHub Releases alongside RPM and DEB.

## [0.2.2] - 2026-12-05
- Implement `libfprint` `dev_change_state` (`AWAIT_FINGER_ON`/`INACTIVE`), 500 DPI `ppmm`, and multi-stage enrollment; verified KDE Plasma fingerprint enrollment.

## [0.2.1] - 2026-12-05
- Fix FDT request framing (`0x01` byte) and 28-byte FDT reply offset; verified live finger capture on `27c6:533c`.

## [0.2.0] - 2026-12-05
- Switch to Rust 2021 edition (MSRV 1.88), harden FFI with status codes/`last_error`, add PSK verification, multi-device selection, and mock transport tests.

## [0.1.1] - 2026-12-05
- Migrate USB transport to `nusb` 0.2 and bump to `v0.1.1`.

## [0.1.0] - 2026-12-05
- Initial Fedora 45 RPM package for Goodix `27c6:533c` Rust driver.
