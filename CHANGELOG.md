# Changelog

All notable changes to `goodix-533c-driver` are documented in this file.
This file drives both the RPM `%changelog` (via `packaging/sync-changelog.py`) and GitHub Release notes.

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
