Name:           goodix-533c-driver
Version:        %{_pkg_version}
Release:        1%{?dist}
Summary:        Open-source Rust Linux driver for Goodix 27c6:533c (GF5288) fingerprint sensors

License:        MIT
URL:            https://github.com/hellqvio86/goodix-533c-driver

Requires:       systemd-udev
Requires:       libfprint

# Keep private libfprint override from advertising system-wide Provides
%global __provides_exclude_from ^%{_libdir}/goodix-533c/.*$

%description
Open-source Rust Linux driver, CLI tool, C-ABI shared library
(libgoodix_533c.so), and libfprint driver override for Goodix
27c6:533c (GF5288 / 53xc family) USB fingerprint sensors.

%install
install -D -m 0755 %{_src_dir}/target/release/goodix-533c-driver %{buildroot}%{_bindir}/goodix-533c-driver
install -D -m 0755 %{_src_dir}/target/release/libgoodix_533c.so %{buildroot}%{_libdir}/libgoodix_533c.so.0
ln -s libgoodix_533c.so.0 %{buildroot}%{_libdir}/libgoodix_533c.so
install -D -m 0644 %{_src_dir}/include/goodix_533c.h %{buildroot}%{_includedir}/goodix_533c.h
install -D -m 0755 %{_src_dir}/target/release/libfprint-2.so.2.0.0 %{buildroot}%{_libdir}/goodix-533c/libfprint-2.so.2.0.0
ln -s libfprint-2.so.2.0.0 %{buildroot}%{_libdir}/goodix-533c/libfprint-2.so.2
mkdir -p %{buildroot}/usr/lib/systemd/system/fprintd.service.d
printf '[Service]\nEnvironment="LD_LIBRARY_PATH=%{_libdir}/goodix-533c"\n' > %{buildroot}/usr/lib/systemd/system/fprintd.service.d/goodix-533c.conf
install -D -m 0644 %{_src_dir}/udev/60-goodix-533c.rules %{buildroot}/usr/lib/udev/rules.d/60-goodix-533c.rules
install -D -m 0644 %{_src_dir}/packaging/selinux/goodix533c_fprintd.pp %{buildroot}%{_datadir}/selinux/packages/goodix533c_fprintd.pp
install -D -m 0644 %{_src_dir}/README.md %{buildroot}%{_docdir}/%{name}/README.md
install -D -m 0644 %{_src_dir}/LICENSE %{buildroot}%{_licensedir}/%{name}/LICENSE

%post
/sbin/ldconfig || echo "Warning: ldconfig failed" >&2
if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules || echo "Warning: udevadm control --reload-rules failed" >&2
    udevadm trigger -s usb -a idVendor=27c6 || echo "Warning: udevadm trigger failed" >&2
fi
if command -v semodule >/dev/null 2>&1; then
    if ! semodule -i %{_datadir}/selinux/packages/goodix533c_fprintd.pp; then
        echo "Warning: failed to load SELinux module goodix533c_fprintd" >&2
    fi
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || echo "Warning: systemctl daemon-reload failed" >&2
    systemctl try-restart fprintd.service || echo "Warning: failed to restart fprintd.service" >&2
fi

%posttrans
echo "goodix-533c-driver: fprintd.service uses patched libfprint in %{_libdir}/goodix-533c/ via systemd drop-in; system-wide libfprint resolution is unchanged." >&2

%postun
/sbin/ldconfig || echo "Warning: ldconfig failed" >&2
if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules || echo "Warning: udevadm control --reload-rules failed" >&2
fi
if [ "$1" -eq 0 ] && command -v semodule >/dev/null 2>&1; then
    semodule -r goodix533c_fprintd || echo "Warning: failed to remove SELinux module goodix533c_fprintd" >&2
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || echo "Warning: systemctl daemon-reload failed" >&2
    systemctl try-restart fprintd.service || echo "Warning: failed to restart fprintd.service" >&2
fi

%files
%{_bindir}/goodix-533c-driver
%{_libdir}/libgoodix_533c.so.0
%{_libdir}/libgoodix_533c.so
%{_includedir}/goodix_533c.h
%dir %{_libdir}/goodix-533c
%{_libdir}/goodix-533c/libfprint-2.so.2.0.0
%{_libdir}/goodix-533c/libfprint-2.so.2
%dir /usr/lib/systemd/system/fprintd.service.d
/usr/lib/systemd/system/fprintd.service.d/goodix-533c.conf
/usr/lib/udev/rules.d/60-goodix-533c.rules
%{_datadir}/selinux/packages/goodix533c_fprintd.pp
%{_docdir}/%{name}/README.md
%{_licensedir}/%{name}/LICENSE

%changelog
* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.3.5-1
- Fix `PackStream` late-padding desync, reject unknown pack flags, and make header errors sticky until `clear()` (P0.1).
- Add self-contained `GoodixTlsSession::decrypt_frame` with `poisoned` state and transparent FFI session recovery (`GOODIX_533C_ERR_SESSION`) (P0.2).
- Validate FDT event commands (`0x32`/`0x34`), 28-byte FDT replies, `send_command` reply opcodes, and `reset_sensor` failures (P0.3).
- Route all C-ABI functions through `ffi_call` + `fail()` so `goodix_533c_last_error_code()` always matches the returned status, add `GOODIX_533C_ERR_ACCESS`, and guard `out_len > isize::MAX` (P0.4).
- Fix `libfprint/goodix533c.c` stale-result race with generation counter, implement `AWAIT_FINGER_OFF`, use 200ms poll slices, and wipe frame buffer with `explicit_bzero` (P1.1 / P1.6).
- Enforce `ALLOWED_OPCODES` in `encode_mcu_message` and fix `AGENTS.md` opcode labels (P1.4).
- Add `libgoodix_533c.so.0` ELF SONAME, `goodix_533c_abi_version()`, `[profile.release] panic = "unwind"`, and CI ABI/ASan/UBSan checks (P1.5 / P2.5).
- Write CLI biometric PGMs with `0600` permissions, `O_NOFOLLOW` symlink refusal, `--force` flag, and `Zeroizing` buffers (P1.6).
- Tighten default udev rule (remove default `uaccess`, add opt-in `udev/60-goodix-533c-cli.rules`), document threat model & `gh attestation verify` in `README.md`, unify `packaging/pins.env`, gate releases on `v*` tags, and add `bin/renovate/run.sh` + `renovate.json` (P1.2, P1.3, P1.7, P2.2).

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.3.4-1
- Bundle patched `libfprint-2.so.2.0.0` in `/usr/lib64/goodix-533c/` with `/etc/ld.so.conf.d/` override so a single `dnf install` enables `fprintd` without conflicting with Fedora's `libfprint` RPM.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.3.3-1
- Pin container base image digests, publish CycloneDX 1.5 SBOM, `BUILD_METADATA.json`, and GitHub SLSA build provenance attestations.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.3.2-1
- Add persistent `PackStream` USB receive framing, bounded pack sizes, absolute deadlines, strict ACK validation, verified-only `27c6:533c` PID support, hardened TLS 1.2 PSK + constant-time CBC + `zeroize`, C ABI `open_ex`/`last_error_code`, pinned `libfprint` `v1.94.100`, Debian multiarch, MSRV 1.88 CI, and C header smoke test.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.3.1-1
- Add 17x17 local high-pass filter (summed-area table) on 4x4-equalized 12-bit finger frames to eliminate spatial vignette/pressure drift; fix `libfprint` deactivate-while-not-idle warning by waiting for finger-up at next `AWAIT_FINGER_ON`.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.3.0-1
- Replace OpenSSL with pure-Rust TLS 1.2 PSK (`TLS_PSK_WITH_AES_128_CBC_SHA256`) using RustCrypto; zero `libssl`/`openssl-devel` dependency.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.2.6-1
- Bundle compiled `goodix533c_fprintd.pp` SELinux policy module in RPM (`%post`/`%postun`) and add Debian/Ubuntu `libfprint` container build to CI Releases.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.2.5-1
- Fix 500ms FDT-down re-arm race by arming once and polling silently; add `goodix_533c_wait_finger_up` (`0x34`) and `AWAIT_FINGER_OFF` handling in `libfprint` driver.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.2.4-1
- Remove 4x4 readout fixed-pattern grid, invert to NBIS dark-ridge polarity, capture background at `dac_h` with 150ms settle delay, add 2x bilinear upscaling in `libfprint` driver, and add `make install/uninstall-libfprint-fedora` targets; verified live enrollment, verification, and PAM login.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.2.3-1
- Publish Fedora 45 `libfprint` `goodix533c` tarball in GitHub Releases alongside RPM and DEB.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.2.2-1
- Implement `libfprint` `dev_change_state` (`AWAIT_FINGER_ON`/`INACTIVE`), 500 DPI `ppmm`, and multi-stage enrollment; verified KDE Plasma fingerprint enrollment.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.2.1-1
- Fix FDT request framing (`0x01` byte) and 28-byte FDT reply offset; verified live finger capture on `27c6:533c`.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.2.0-1
- Switch to Rust 2021 edition (MSRV 1.88), harden FFI with status codes/`last_error`, add PSK verification, multi-device selection, and mock transport tests.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.1.1-1
- Migrate USB transport to `nusb` 0.2 and bump to `v0.1.1`.

* Sat Dec 05 2026 Olof Hellqvist <olof.hellqvist@gmail.com> - 0.1.0-1
- Initial Fedora 45 RPM package for Goodix `27c6:533c` Rust driver.
