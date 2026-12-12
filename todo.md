# Critical Review TODO — goodix-533c-driver

Review basis: `goodix-533c-driver-main.zip`, crate version **0.3.4** (2026-12-05), Rust 2021, MSRV 1.88.
This file **replaces** the repository's existing `todo.md` (a 0.3.1-era review in which every box is
ticked, several of them wrongly — see "Status of the previous review").

## How this review was done

Static reading of every Rust, C, Python, Dockerfile, spec, udev, SELinux and workflow file, plus
real tool runs with a Rust **1.88.0** toolchain (the declared MSRV):

| Check | Result |
| --- | --- |
| `cargo check --locked --all-targets` (1.88.0) | pass |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --all-targets --all-features -- -D warnings` | pass |
| `cargo test --locked --all-targets` | pass (28 unit + 3 integration) |
| `cargo build --release --locked` | pass; 12 exported `goodix_533c_*` symbols match the header |
| Not run | container/RPM/DEB builds, libfprint meson build, C smoke test, SELinux, **any hardware** |

Evidence tags used below:
- **[CONFIRMED]** reproduced with a throwaway test in a scratch copy (repro snippets are in this file).
- **[STATIC]** established by reading the code; not executed.
- **[HW]** needs a physical `27c6:533c` to settle; do not guess.

A green build does not mean the driver is correct. The three [CONFIRMED] defects below pass every
existing test.

## Agent guardrails (carry forward)

- Never send firmware-write, flash-erase or PSK-write opcodes to hardware (`0xa4`, `0xe0`, `0xf0`;
  see P1.4, AGENTS.md currently mislabels them). All hardware work stays read-only unless the owner
  approves a specific write.
- Fingerprint images are biometric data. No new persistent dumps, telemetry or debug captures by default.
- Only `27c6:533c` is validated. Do not add PIDs.
- Do not commit vendor binaries/blobs. Keep scratch material in gitignored `blob/`.
- Each task has an acceptance criterion. Add a regression test for every fix, tick the box only when
  that test exists and passes, and record hardware-dependent results separately from CI results.
- Keep `make check` green and MSRV 1.88 compatible (no newer std APIs).

## Findings at a glance

| ID | Sev | Tag | Summary |
| --- | --- | --- | --- |
| P0.1 | High | CONFIRMED | `PackStream` leaves stale zero padding in the buffer; a later `00 00 00 00` parses as a valid empty pack and desyncs the reply stream |
| P0.2 | High | CONFIRMED | Partial TLS record returns `Ok(empty)` and poisons `rx_buf`; one lost frame wedges capture until reopen; no recovery path |
| P0.3 | High | STATIC | FDT events and replies are never validated (any MCU message counts as "finger down"; short calibration reply leaves zeroed thresholds) |
| P0.4 | Med | CONFIRMED | `goodix_533c_last_error_code()` disagrees with the returned status on timeout, null-handle and panic paths |
| P1.1 | High | STATIC/HW | libfprint driver: stale result delivered into a new state, finger-up logic can double-trigger, documented `AWAIT_FINGER_OFF` not implemented |
| P1.2 | High | STATIC | RPM shadows the distro `libfprint` with a pinned copy (silent loss of security updates); `make install-libfprint-fedora` can downgrade on uninstall |
| P1.3 | Med | STATIC | No device-trust/threat model; `uaccess` udev rule gives every session process raw sensor access; VID:PID spoofing feeds images to PAM |
| P1.4 | Med | STATIC | Opcode safety guard is documentation-only and AGENTS.md has the dangerous opcodes mislabelled |
| P1.5 | Med | CONFIRMED | `libgoodix_533c.so` has no SONAME/ABI version but is shipped as a system library |
| P1.6 | Med | STATIC | CLI writes biometric PGMs world-readable-by-umask, symlink-following; frames never zeroized |
| P1.7 | Med | STATIC | Every push to `main` auto-publishes a release; pins duplicated in four places; Docker pins not auto-updated |
| P2.x | Low | mixed | Test architecture, stale docs/provenance, dead background capture, panics/unchecked casts, CI gaps |

---

## P0 — Correctness and data integrity

### [x] P0.1 Fix `PackStream` padding/resync bug  — [CONFIRMED]

**Files:** `src/protocol.rs` (`PackStream::try_take_pack`), `src/usb.rs` (`read_pack_timeout`)

**Problem.** After extracting a pack, `try_take_pack` only discards the zero padding up to the 64-byte
boundary if the *whole* padded span is already buffered. If the padding arrives in a later bulk
transfer, it stays in the buffer. On the next call the 4 zero bytes `00 00 00 00` satisfy the header
checksum (0+0+0 == 0) with length 0, so the framer returns a bogus `MessagePack { flags: 0, payload: [] }`.
`read_mcu_message` then fails with `UnexpectedFlags`, and the real next reply is now one message behind.
Separately, a header error (bad checksum / oversize) is returned without consuming anything, so every
later call returns the same error until someone calls `empty_buffer()`.

**Repro (add as a regression test in `protocol.rs`; currently prints the bogus pack):**
```rust
#[test]
fn late_padding_must_not_produce_phantom_pack() {
    let p1 = encode_message_pack(FLAGS_MESSAGE_PROTOCOL, b"hello").unwrap();
    let mut s = PackStream::new();
    s.push(&p1);
    assert_eq!(s.try_take_pack().unwrap().unwrap().payload, b"hello");
    s.push(&vec![0u8; USB_CHUNK_SIZE - p1.len()]); // padding arrives in the next transfer
    assert_eq!(s.try_take_pack().unwrap(), None);  // today: Ok(Some(MessagePack{flags:0,payload:[]}))
}
```

**Do:**
- Track `pad_owed` (bytes remaining to the 64-byte boundary after a pack). Discard up to `pad_owed`
  leading zero bytes whenever data is pushed or taken; stop at the first non-zero byte.
- Reject unknown `flags` (allow only `0xa0`, `0xb0`, `0xb2`) in the framer so an all-zero header can never parse.
- Define and document header-error recovery (either drop-byte-and-rescan, or "error is sticky, caller
  must `clear()`"). Whichever is chosen, test it.

**Acceptance:** an exhaustive test takes a stream of 3 padded packets (mixed flags, one > 64 bytes) and
feeds it split at every possible 1-split and 2-split point; the framer yields exactly the 3 packets,
no extras, no leftover bytes. Bad-header recovery behaviour has its own test.

### [x] P0.2 Make the TLS data phase self-recovering  — [CONFIRMED + STATIC]

**Files:** `src/tls.rs` (`GoodixTlsSession::decrypt_record`), `src/capture.rs` (`capture_raw_frame`),
`src/ffi.rs` (`goodix_533c_capture`), `libfprint/goodix533c.c`

**Problem.**
1. `decrypt_record` appends to `self.rx_buf` and returns `Ok(vec![])` when the record is incomplete.
   `capture_raw_frame` turns that into `InvalidImagePayload(0)`, but the partial record stays buffered, so
   the next frame is appended behind it. **[CONFIRMED]** probe: partial record → `Ok(0)`; next complete
   record → `RecordAuthFailed`; retry → `unsupported TLS record content type 137`. Permanent.
2. **[STATIC/HW]** The host advances `client_seq` only after a record authenticates. If the MCU
   encrypted a frame the host failed to authenticate (short read, error), the counters are permanently
   out of step and every later frame fails. Confirm on hardware whether the MCU sequence is per record.
3. On any capture error the FFI calls `usb.empty_buffer()` but never resets TLS state. The libfprint
   worker then exits; the next `AWAIT_FINGER_ON` repeats the same failing capture. Only reopening the
   device (e.g. restarting `fprintd`) recovers.
4. `capture_raw_frame` slices `tls_pack[9..]` with an undocumented, unvalidated 9-byte prefix.

**Do:**
- Add `decrypt_frame(&mut self, payload: &[u8])` for the data phase: exactly one complete record, no
  leftover, buffer cleared on every error. Stop using a persistent `rx_buf` for data frames (each `0xb2`
  pack is one self-contained frame).
- Add a `poisoned` state on the session. After a capture/decrypt error, either transparently re-run
  `reset_sensor` + `GoodixTlsSession::connect` + `calibrate`, or return a distinct
  `GOODIX_533C_ERR_SESSION` code that makes the libfprint driver reopen the handle. Pick one, document it.
- Decode and validate the 9-byte prefix in `capture_raw_frame` (document its fields in `notes/protocol.md`;
  [HW] capture a few real prefixes to learn them).

**Acceptance:** tests — (a) partial record → `Err`, never `Ok(empty)`; (b) after an injected dropped
frame the next `capture` call either succeeds after re-handshake or returns the dedicated error
deterministically; (c) a scripted mock with an MCU-side TLS client (see P2.1) demonstrates recovery.

### [x] P0.3 Validate FDT events and replies  — [STATIC]

**Files:** `src/usb.rs` (`poll_fdt_event`, `send_command`, `fdt_down`), `src/capture.rs`
(`calibrate`, `wait_and_capture_finger`, `generate_fdt_base`), `src/ffi.rs` (`goodix_533c_capture`,
`goodix_533c_wait_finger_up`, `open_with_usb`)

**Problems:**
- `poll_fdt_event` returns the payload of *whatever* MCU message arrives first. It never checks that the
  command is the armed one (`0x32`/`0x34`) or that it is not a stray `0xb0` ACK.
- `goodix_533c_capture` only uses the 24-byte `fdt_data`; it never looks at `irq_status`/`touch_flag`
  (bytes 0..4 of the 28-byte reply that AGENTS.md documents). `wait_and_capture_finger` discards the
  reply entirely (`let _ = usb.fdt_down(..)`). Any message therefore counts as "finger down".
- `calibrate` ignores a short manual-FDT reply (`< 28` bytes) and continues with `fdt_base_down` /
  `fdt_base_manual` still all zeros, then arms FDT with zero thresholds. `generate_fdt_base` silently
  zero-fills short input. In the FFI capture a short event silently falls back to the calibrated base.
- `send_command` does not check that the data reply's command matches the request.
- `open_with_usb` ignores the `(bool, Option<u16>)` from `reset_sensor` (a `false` "reset failed" is dropped).

**Do:** add typed errors (`InvalidFdtReply { expected, actual }`, `UnexpectedEvent { expected_cmd, actual_cmd }`,
`ResetFailed`); require exact 28-byte reply lengths; check the event command; [HW] record what
`touch_flag`/`irq_status` look like for down vs up on a real device, document them in
`notes/protocol.md`, then assert on them; fail `calibrate` on a short reply; propagate `reset_sensor` failure.

**Acceptance:** mock-transport tests for each malformed case (wrong command, short reply, ACK instead of
event, `touch_flag` not set) return the typed error and never proceed to image capture.

### [x] P0.4 Make the C ABI error code truthful  — [CONFIRMED]

**Files:** `src/ffi.rs`, `include/goodix_533c.h`

**Problem.** `set_last_error()` hard-codes `GOODIX_533C_ERR_CAPTURE`. Paths that return a different
status leave a wrong `goodix_533c_last_error_code()`: capture timeout (returns `ERR_TIMEOUT`), finger-up
timeout, `goodix_533c_wait_finger_up(NULL, ..)` (returns `ERR_INVALID_ARG`), and every panic path
(returns `ERR_PANIC`). **[CONFIRMED]** probe: `wait_finger_up(NULL)` returns `-1` while
`last_error_code()` is `-6`. The header promises the code of the most recent call.

**Do:** delete `set_last_error`; route every return through one helper `fail(code, msg) -> i32`; wrap each
exported function in a common `ffi_call(name, || -> i32)` that clears the error, catches panics and sets
`ERR_PANIC`. Add `ERR_SESSION` if P0.2 needs it, and a separate `ERR_ACCESS` for permission-denied opens
(currently folded into `ERR_USB`). Guard `out_len > isize::MAX` before `slice::from_raw_parts_mut` in
`goodix_533c_firmware_version`.

**Acceptance:** a table-driven test asserts `return == last_error_code()` for every error path that can be
hit without hardware (null args, short buffers), and the C smoke test in CI asserts the same.

---

## P1 — Lifecycle, security, packaging

### [x] P1.1 Fix libfprint driver lifecycle (`libfprint/goodix533c.c`)  — [STATIC; HW checklist pending]

- **Stale delivery race.** `deliver_capture_idle` decides whether to drop a result by reading
  `stop_requested` *at delivery time*. `dev_change_state(AWAIT_FINGER_ON)` joins the worker (sets
  `stop_requested = 1`) and immediately resets it to 0, so an idle callback queued by the previous
  capture and not yet run will now deliver the old image/error into the new state. Fix with a generation
  counter stored in `CaptureResult` and compared at delivery (or remove the pending `GSource` on join).
- **Finger-up wait can fall through.** The worker waits at most 6×500 ms for finger-up, ignores
  non-timeout errors, then proceeds to capture even if the finger is still down; the same press can
  immediately trigger another capture (duplicate enroll stage). Keep waiting while `!stop_requested`,
  and handle error codes.
- **Docs vs code.** AGENTS.md, README and CHANGELOG say `AWAIT_FINGER_OFF` is implemented via
  `goodix_533c_wait_finger_up`. The driver handles only `AWAIT_FINGER_ON` and `INACTIVE`, and reports
  `finger_status(FALSE)` immediately after `image_captured`. Either implement `AWAIT_FINGER_OFF`
  properly (report finger-off only after `wait_finger_up` succeeds) or correct the docs.
- **Blocking join on the main context.** `join_capture_thread` can block the GLib main loop for the
  worker's remaining latency (500 ms poll + 150 ms settle sleep + up to 3 s image read). Add
  `goodix_533c_cancel(handle)` (cancel pending nusb transfers) or use short poll slices.
- **Verify, don't assume:** `img->flags = FPI_IMAGE_PARTIAL` on a full press-sensor frame (check what it does
  in the pinned libfprint); `bz3_threshold = 12` (libfprint's image-device default is 40 in versions I know —
  confirm in the pinned source) trades a lower false-reject rate for a higher false-accept rate on a
  108×88 sensor that gates `sudo`/lock screen; `ppmm = 19.685` assumes the 2× upscale yields "500 dpi",
  i.e. a native ~250 dpi — document where that number comes from.
- **Acceptance:** [HW] scripted checklist, run 50×: enroll (5 stages), verify, cancel mid-wait, rapid
  activate/deactivate, `fprintd` restart; no stale or duplicate captures, no stuck daemon, close < 1 s.
  Document measured FRR/FAR for the chosen threshold (even a small impostor sample is better than none).

### [x] P1.2 Stop shadowing the distro libfprint unsafely  — [STATIC; ldconfig order needs HW check]

**Files:** `packaging/goodix-533c-driver.spec`, `Makefile`, `README.md`, `packaging/Dockerfile.libfprint-*`

- The RPM installs a full upstream-commit `libfprint-2.so.2.0.0` (pinned `e7d5dff…`) under
  `/usr/lib64/goodix-533c/` and adds an `ld.so.conf.d` entry, with `Requires: libfprint` unversioned and
  the private copy hidden from `Provides`. Fedora's libfprint security/ABI updates are then silently
  shadowed by the pinned copy. Which `libfprint-2.so.2` `fprintd` loads depends on `ldconfig` ordering —
  verify with `ldconfig -p | grep libfprint-2` and `/proc/$(pidof fprintd)/maps` and add that check to the
  smoke checklist.
  **Do:** make `Requires: libfprint = <exact NVR>` (or `Conflicts` on newer), add a CI job that fails when
  the pinned commit/version differs from the distro's current libfprint, print a `%posttrans` notice, and
  document the trade-off. Evaluate the better long-term options: upstream the driver to libfprint, or a
  TOD-style out-of-tree module, so the whole library need not be replaced.
- The Debian tarball replaces `libfprint-2.so.2.0.0` with a library built from a v1.94.100-era commit on a
  Bookworm system whose `fprintd` was built against a different libfprint. Unvalidated ABI mix. Build against
  the distro's own libfprint source version or mark the artifact experimental.
- `make install-libfprint-fedora` backs up to `/var/tmp` (subject to tmpfiles cleanup), only if no backup
  exists. After a distro libfprint upgrade, `uninstall-libfprint-fedora` restores the **older** library
  (a silent downgrade). It also overwrites RPM-owned files. README's `excludepkgs=libfprint` workaround
  blocks libfprint security updates entirely.
  **Do:** refuse to run if the RPM is installed, back up under `/var/lib/goodix-533c/` keyed by package
  version, restore only if the backup matches the currently-installed distro version, otherwise
  `dnf reinstall libfprint`. Or delete these targets and point to the RPM.
- Spec scriptlets swallow every failure (`|| :`), including `semodule -i`. Keep optional tooling optional
  but log a visible warning and verify `semodule -l | grep goodix533c_fprintd`.

**Acceptance:** container test that installs stock libfprint, then the RPM, then upgrades stock libfprint,
and asserts the packaging either blocks the upgrade or rebuilds/flags the override.

### [x] P1.3 Write the device-trust model and tighten access  — [STATIC; `removable` attr needs HW]

**Files:** `udev/60-goodix-533c.rules`, `src/lib.rs`, `src/usb.rs`, README/notes

- Facts: the PSK is public (all zeros); `verify_default_psk` only checks a hash the *device itself*
  reports; matching happens on the host in libfprint. A USB gadget that claims `27c6:533c` and answers
  the handshake would be bound by the driver and can feed chosen images into `fprintd-verify` → PAM.
- `TAG+="uaccess"` lets any process in the active local session open the sensor directly (raw biometric
  images, and any opcode a malicious process cares to send), bypassing `fprintd`/polkit. `fprintd` runs as
  root and does not need it; only the CLI does.
- **Do:** add a "Threat model" section (what an attacker with physical USB access, or a local user process,
  can do; what the all-zero PSK does and does not protect). Split the udev rule: the main package keeps
  only `ATTR{power/control}="auto"`; the CLI/dev package ships an opt-in `uaccess` rule. [HW] check
  whether sysfs `removable` is `fixed` for the built-in XPS 9500 sensor; if reliable, require it (udev
  `ATTR{removable}` match and/or a driver-side check) and document that ACPI quality varies by laptop.
- **Acceptance:** documented model; unprivileged session process can no longer open the device on a default
  RPM install (test with a plain user shell); `fprintd` enroll/verify still works.

### [x] P1.4 Enforce the opcode safety rule in code and fix AGENTS.md  — [STATIC]

- `AGENTS.md` calls `0xe0`/`0xf0` "firmware update" and `0xa4` "PSK overwrite". `notes/protocol.md` says
  `0xa4` = `MCU_ERASE_APP`, `0xe0` = `PRESET_PSK_WRITE_R`, `0xf0` = `WRITE_FIRMWARE`. The implemented
  read opcode `0xe4` differs from the PSK-write `0xe0` by one bit. Fix AGENTS.md to match the protocol
  note and list all three as forbidden.
- Add an allowlist (`ALLOWED_OPCODES`) checked inside `encode_mcu_message` / `encode_mcu_usb_packet`;
  anything else returns `ProtocolError::ForbiddenCommand(op)`. Classify the unused public constants
  (`0x80 WRITE_SENSOR_REGISTER`, `0xc4`, `0xf6`, `0x70`) in `notes/protocol.md` as safe/unsafe/unknown and
  remove or `pub(crate)` those not needed. Consider making `GoodixUsb::write_raw` `pub(crate)`.
- **Acceptance:** a unit test iterates all 256 opcodes and asserts only the allowlist encodes.

### [x] P1.5 Give `libgoodix_533c.so` a SONAME and ABI version  — [CONFIRMED]

`readelf -d` shows no SONAME. The RPM/DEB ship an unversioned `libgoodix_533c.so` in the runtime
package, and the patched libfprint links against it. **Do:** set `-Wl,-soname,libgoodix_533c.so.0`
(`build.rs` with `cargo:rustc-cdylib-link-arg`), install `libgoodix_533c.so.0` plus a `-devel`/dev
symlink, add `goodix_533c_abi_version()` and a `GOODIX_533C_ABI_VERSION` macro, make the `-Wl,-rpath`
smoke test use the versioned name, and add a CI script that diffs `nm -D --defined-only` against the
declarations in the header (the 12 exports match today; automate it). Also pin `panic = "unwind"`
explicitly in `[profile.release]` with a comment, since `catch_unwind` depends on it, and assert it in CI.

### [x] P1.6 Handle biometric data at rest and in memory  — [STATIC]

- `write_pgm_u8/u12` use `fs::write`: default permissions (umask, usually 0644), follows symlinks,
  overwrites silently; README examples write to `/tmp`. **Do:** `OpenOptions::create_new(true)` +
  `mode(0o600)` + `O_NOFOLLOW`, `--force` to overwrite, and a stderr notice that the file is biometric.
- Frames (`Vec<u16>` raw, decrypted `Vec<u8>`, normalized `Vec<u8>`, background) and the C worker's
  `buf` are never wiped. **Do:** best-effort `Zeroizing<Vec<_>>` in Rust and `explicit_bzero` in the C
  driver after upscale. Document that this is best-effort, not a guarantee.
- **Acceptance:** test asserts the created file mode is `0600` and that a pre-existing symlink target is refused.

### [x] P1.7 Tighten release and supply chain  — [STATIC]

- `ci.yml` `release` job publishes whenever `Cargo.toml`'s version has no tag, on every push to `main`.
  No protected environment, no hardware gate. CHANGELOG shows 15 releases (0.1.0 → 0.3.4) all dated
  2026-12-05. **Do:** trigger releases from `v*` tags with an approval-protected environment and require
  a "hardware validated: yes/no, device, OS, libfprint rev" line in the release notes.
- The same pins (Fedora digest, Debian digest, libfprint commit) are repeated in three Dockerfiles and
  hard-coded in the `BUILD_METADATA.json` heredoc in `ci.yml`; the metadata can lie about what was built.
  **Do:** one `packaging/pins.env`, passed to builds as args and read by the metadata step; emit metadata
  from the actual build.
- Dependabot covers `cargo` and `github-actions` only; digests in `ARG` lines will rot. Add a scheduled
  workflow/Renovate rule for the base images and libfprint commit.
- `actions/checkout` is pinned at two different majors (v7.0.1 in the check job and the security workflow,
  v4.2.2 elsewhere); normalise.
- Add `cargo deny`/`cargo audit` with a reviewed policy (Trivy fs with `exit-code: 1` fails on any HIGH,
  including unfixed ones).
- Document `gh attestation verify` for users in the README.

---

## P2 — Quality and maintainability

### [x] P2.1 Make the test suite exercise the risky paths

`tests/mock_transport.rs` has three PSK-hash tests. The `GoodixTransport` trait lacks `poll_fdt_event`,
arm/up, `reset_sensor`, `read_otp`, `sleep_mode` and `empty_buffer`, and `open_with_usb`/the FFI state
machine take the concrete `GoodixUsb`, so none of `fdt_down_armed`/`fdt_up_armed` is testable.
- Introduce a trait (or generic) covering the whole device surface and make `Goodix533cHandle` use it.
- Build a `ScriptedTransport` that replays *byte-level* bulk-IN transfers into a real `PackStream` and
  includes an MCU-side TLS client (move `run_loopback_handshake`/`TestClient` out of `tls.rs` into
  `tests/common`). Inject: split transfers, late padding, a dropped frame, a stray ACK, short/garbled FDT
  replies, partial TLS records. Drive `connect`, `calibrate`, `capture_raw_frame`, and the FFI capture loop.
- Known-answer vectors from an independent implementation for AES-CBC record encryption, record HMAC and
  Finished `verify_data` (e.g. generate once with OpenSSL `s_server -psk` against a recorded transcript and
  check in the sanitized bytes). The current "RFC 5246 vector" comment is wrong — RFC 5246 contains no PRF
  test vectors; the vector used is the widely circulated TLS 1.2 PRF-SHA256 vector. Re-cite its source.
- Add `cargo-fuzz` targets in an isolated `fuzz/` directory (so MSRV is unaffected): `PackStream`,
  `take_tls_record`, `handle_client_hello`, `decode_mcu_message`, `decrypt_tls_record`, `normalize_with_background`.
- **Acceptance:** each P0 task has at least one test that fails on the 0.3.4 code.

### [x] P2.2 Fix doc drift and settle provenance

- `notes/protocol.md` is stale: it still says "host drives OpenSSL server state machine" and gives an
  OpenSSL cipher string; describes pre-`PackStream` read reassembly; says FDT is "1-byte op + 24-byte
  base" while the code (and AGENTS.md) use a 26-byte `[op, 0x01, base]` request and 28-byte reply; omits
  the 9-byte prefix on `0xb2` packs. Make `protocol.md` authoritative and have AGENTS.md link to it.
- The project calls itself "clean-room" (README, AGENTS.md, protocol.md), but `notes/binary-analysis.md`
  records symbol names and log strings pulled from the vendor `.so`. That is not what clean-room usually
  means. Owner decision: reword the claim to match reality, or document the real provenance. Also state
  where `DEFAULT_CONFIG` (256-byte register table) came from. (`OTP_HASH_TABLE` is the standard CRC-8,
  poly 0x07; generate or cite it.) This is a documentation/licensing hygiene point, not legal advice.
- README says the sensor is "found in the Dell XPS 15 9500 and related Dell laptops"; the validation matrix
  verifies only the XPS 15 9500. Limit the claim to what is verified.

### [x] P2.3 Capture-pipeline and code hygiene

- `calibrate()` spends a frame (and open-time latency) capturing a background at `dac_l`, but
  `normalize_with_background` ignores it for 108×88 frames, and the name/signature imply otherwise.
  [HW] A/B test; then either use it or remove the capture and rename the function.
- `std::thread::sleep(150ms)` is duplicated in `ffi.rs` and `wait_and_capture_finger`; unify and make
  it interruptible (see P1.1).
- `empty_buffer()` loops until a read fails with no cap; bound it by count/time. `nop()` swallows all
  errors. CLI failure paths call `process::exit` without `sleep_mode()`, leaving the sensor armed.
- `hmac_sha256` uses `unreachable!` (violates the stated zero-panic rule); return a `Result`.
  `wrap_tls_record` truncates with `as u16`; use `try_from`.
- `Cargo.toml` `[package.metadata.deb]` hard-codes `usr/lib/x86_64-linux-gnu` and
  `[package.metadata.generate-rpm]` duplicates the spec; neither is used by the Dockerfiles. Delete or wire up.
- `packaging/Dockerfile.rpm` and `Dockerfile.libfprint-fedora` still install `openssl-devel` with a comment
  claiming libfprint needs it. libfprint 1.94 uses NSS; remove it and confirm the container build [needs container].
- `libfprint/patch-libfprint.py` relies on `assert` (stripped by `python -O`), replaces the first
  `deps = [` it finds, and does not verify the libfprint version. Fail closed with explicit checks and
  assert the project version in `meson.build`.

### [x] P2.4 TLS hardening nits (low risk: the peer is a local USB device)

Add one overall handshake deadline (today up to 8 packs × 2 s per record); decide and document that the
PSK identity and ClientHello extensions are intentionally ignored; zeroize PRF intermediates and the
by-value `psk` copies; name the 10 ms post-Finished sleep as a documented constant; document that
`decrypt_tls_record` timing depends on the claimed padding length; derive `cipher_info()` instead of
returning a literal. Existing tests already cover constant-time-ish CBC behaviour, replay and sequence
handling — keep them.

### [x] P2.5 CI gaps

- The MSRV job only runs `cargo check`; run `cargo test` and `clippy` on 1.88.0 too (1.88 passes today, so
  this just prevents regressions at the API boundary).
- Compile `libfprint/goodix533c.c` with `-Wall -Wextra -Werror` plus `cppcheck`/`scan-build` in the container job.
- Run the C smoke test under `-fsanitize=address,undefined`.
- Add the exports-vs-header diff (P1.5), the panic-strategy assertion, and `cargo deny`.

---

## Status of the previous review (0.3.1 `todo.md`; all items were ticked)

| Prior item | Reality at 0.3.4 |
| --- | --- |
| P0.1 persistent buffering, P0.2 bounds/deadlines, P0.3 ACK checks, P0.4 PID restriction | Implemented, but P0.1 has the padding bug above |
| P1.1 TLS parsing | Mostly done; no overall deadline, PSK identity unchecked |
| P1.2 CBC validation, P1.3 zeroize | Done well (constant-time-style padding/MAC, `ZeroizeOnDrop`) |
| P1.4 TLS tests | Partial: PRF and premaster vectors only; no AES-CBC/HMAC/Finished KATs, no malformed-ClientHello tests |
| P1.5 open_ex / error codes | `open_ex` done; `last_error_code` inconsistent (P0.4) |
| P1.6 ABI docs | Done (header contract is good) |
| P1.7 libfprint lifecycle | **Not done** (P1.1) |
| P1.8 pin libfprint | Commit pinned; patcher still brittle (P2.3) |
| P1.9 Debian multiarch | Done in Dockerfiles; `Cargo.toml` metadata still x86_64-only |
| P1.10 OpenSSL cleanup | README fixed; Dockerfiles and `protocol.md` still reference it |
| P1.11 safe install/uninstall | **Not done** (P1.2) |
| P1.12 reproducible release | Digests/SBOM/attestations added; process gaps remain (P1.7) |
| P2.1 image docs | Done |
| P2.2 validate capture data | Partial: payload length checked; FDT silent fallback remains (P0.3) |
| P2.3 diagnostics | `--verbose` works; restrictive file permissions **not done** (P1.6) |
| P2.7 expand mock tests | **Not done**: still 3 PSK tests (P2.1) |
| P2.8 validation matrix | README matrix exists; no maintainer smoke checklist file |

## Verified good — do not regress

- fmt, clippy `-D warnings`, tests and MSRV 1.88 check all pass.
- No `unsafe` outside `src/ffi.rs`; no `unwrap`/`expect`/`panic!` in non-test code (one `unreachable!`, P2.3).
- `GOODIX_*` exports match the header (12/12); every exported function catches panics and null-checks.
- The `0xe4` PSK-read path is read-only and gated by the factory-hash check; no write opcodes are encoded anywhere.
- CBC padding/MAC verification computes the MAC unconditionally and returns a single error; sequence numbers
  advance only after authentication (tested).
- Workflow actions are pinned by SHA; container bases pinned by digest; SBOM and provenance are published.

## Suggested order

1. P0.1 → P0.2 → P0.3 → P0.4 (each with its failing-first regression test).
2. P2.1 scaffolding (scripted transport) in parallel, since it is how P0.2/P0.3 get tested.
3. P1.4, P1.5 (small, mechanical, unblock packaging).
4. P1.1 and P1.6, then validate on hardware.
5. P1.2, P1.3, P1.7 (packaging, trust model, release process).
6. Remaining P2 items.

## Needs a physical `27c6:533c` (do not guess)

- What `irq_status`/`touch_flag` look like for finger-down vs finger-up (P0.3).
- The 9-byte prefix on `0xb2` image packs, and whether the MCU's TLS record sequence advances per frame (P0.2).
- Whether bulk-IN transfers arrive padded, coalesced or split in practice (P0.1).
- Real FAR/FRR for `bz3_threshold = 12`, and the native pixel pitch behind `ppmm` (P1.1).
- Whether `removable` reads `fixed` for the internal sensor (P1.3).
- Whether the background frame helps normalization at all (P2.3).
- Which `libfprint-2.so.2` `fprintd` actually loads after an RPM install (P1.2).


---

## Mirror & Package Repository Plan (0.3.6+)

Goal: publish GPG-signed DNF (Fedora) and APT (Debian/Ubuntu) package repositories so users can `dnf install` / `apt install` and `upgrade` without `--nogpgcheck`, followed by native Fedora COPR and upstream `libfprint` submission.

### Phase 1 — GPG-Signed GitHub Pages DNF & APT Mirror (Zero Infra)

- [ ] **M1.1 Create dedicated release GPG signing key**
  - Generate an offline-backed release signing key (RSA-4096 or Ed25519).
  - Add `GPG_PRIVATE_KEY` (and `GPG_PASSPHRASE` if used) to GitHub Actions repository secrets (and enable GitHub Pages source = GitHub Actions).
- [x] **M1.2 Sign RPM & generate DNF repo metadata in CI** (`.github/workflows/ci.yml`, `packaging/build-mirror.sh`)
  - `publish-mirror` job runs on `refs/tags/v*` after `release`, imports `GPG_PRIVATE_KEY`, signs `*.rpm` with `rpmsign --addsign`, runs `createrepo_c`, and signs `repodata/repomd.xml.asc`.
- [x] **M1.3 Generate & sign APT repo metadata in CI** (`.github/workflows/ci.yml`, `packaging/build-mirror.sh`)
  - Generates `/deb/bookworm/` (`pool/main/`, `Packages{,.gz}`, `Release`), signs `Release.gpg` + `InRelease`, and exports `RPM-GPG-KEY-goodix-533c` + `goodix-533c-archive-keyring.gpg`.
  - Optional: bundle `libfprint-2.so.2.0.0` + `/etc/ld.so.conf.d/goodix-533c.conf` in `packaging/Dockerfile.deb` (or a companion `goodix-533c-libfprint` `.deb`) so Debian/Ubuntu users get single-command `apt install`.
- [ ] **M1.4 Deploy mirror to GitHub Pages & verify end-to-end**
  - `publish-mirror` deploys via `actions/upload-pages-artifact` + `actions/deploy-pages` and `README.md` documents DNF & APT setup.
  - **Acceptance**: `sudo dnf install goodix-533c-driver` succeeds on Fedora 45 without `--nogpgcheck`, and `sudo apt update && sudo apt install goodix-533c-driver` succeeds on Debian Bookworm without `--allow-insecure-repositories`.

### Phase 2 — Fedora COPR (Native Fedora Multi-Release Mirror)

- [ ] **M2.1 Make RPM build self-contained & offline for COPR mock builders**
  - COPR builders have no network access during `%build`, whereas `packaging/Dockerfile.rpm` currently runs `cargo build --release --locked` (crates.io) and `git clone` (`libfprint`).
  - Add a CI/Makefile target to produce a vendored source tarball (`cargo vendor` + `.cargo/config.toml` + `libfprint` at `LIBFPRINT_COMMIT` from `packaging/pins.env`).
  - Update `packaging/goodix-533c-driver.spec` with full `BuildRequires` (`rust`, `cargo`, `meson`, `ninja-build`, `glib2-devel`, `libgusb-devel`, `pixman-devel`, `nss-devel`, `systemd-devel`, `libgudev-devel`, `checkpolicy`, `policycoreutils`) and run `cargo build --release --offline` + `meson`/`ninja` inside `%build`.
- [ ] **M2.2 Automate COPR builds on `v*` tags**
  - Create COPR project `hellqvio86/goodix-533c` targeting active Fedora releases + Rawhide (`x86_64`).
  - Store COPR API credentials in GitHub Secrets and run `copr-cli build` from `.github/workflows/ci.yml` on `refs/tags/v*`.
  - **Acceptance**: `sudo dnf copr enable hellqvio86/goodix-533c && sudo dnf install goodix-533c-driver` installs and enables `fprintd` on a clean Fedora host.

### Phase 3 — Upstream `libfprint` (Long-Term)

- [ ] **M3.1 Upstream `libfprint/goodix533c.c` to `freedesktop/libfprint`**
  - Eliminates the need to ship a patched `libfprint-2.so.2.0.0` override in `/usr/lib64/goodix-533c/`.
  - Once landed in distro `libfprint`, `goodix-533c-driver` can be submitted as a standard Rust + C-ABI library package to Fedora and Debian official repositories.
