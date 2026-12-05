# Critical Review TODO — goodix-533c-driver

Review basis: `goodix-533c-driver-main.zip` (version `0.3.1`, Rust 2021, MSRV 1.88).
This is an agent execution plan based on static inspection of the supplied source.
No live USB hardware was available. A local Rust test run could not be completed because
the execution environment denied permission to launch `cargo`; do not interpret this
review as a passing or failing build.

## Agent guardrails

- Do not implement or send firmware-write, flash-erase, or PSK-write commands. Keep all
  hardware operations read-only unless the project owner explicitly approves a specific
  write operation.
- Treat fingerprint images, templates, and enrollment data as highly sensitive. Do not
  add persistent capture logging, telemetry, upload, or debug dumps by default.
- Do not claim support for a USB PID merely because it appears related to the 53xc family.
  The supplied protocol and live validation notes establish `27c6:533c`; other PIDs need
  independent validation.
- Preserve the clean-room implementation and document evidence for protocol assumptions.
- Make focused changes. Do not add broad test suites that do not exercise a meaningful
  failure mode. Each task below includes a concrete acceptance criterion.
- Update this file as tasks are completed, and record hardware-dependent results separately
  from CI results.

## Executive assessment

The project has made substantial progress: the Rust modules have understandable
responsibilities, the protocol is documented, the custom TLS implementation has loopback
tests, the C ABI is separated from the libfprint adapter, and packaging/CI are present.
The claimed Fedora 45 end-to-end enrollment and PAM validation is valuable.

However, this is a security-sensitive hardware driver handling biometric data, and several
core reliability and integration risks remain. The highest-priority issue is USB stream
framing: the current read path can discard bytes belonging to a subsequent packet when a
bulk read returns more than one framed message. The TLS implementation is a custom,
security-critical partial TLS 1.2 implementation and needs much stronger negative testing
and explicit bounds. The libfprint adapter and packaging also make support and installation
claims broader than the evidence in the repository.

### Highest-priority findings

1. **USB receive framing can lose data.** `read_pack_timeout()` reads a transfer into a
   temporary vector, extracts one message, and discards any trailing bytes. If the device
   returns multiple messages or a message plus the next message in one transfer, the next
   read starts after those bytes have already been consumed. This is especially dangerous
   around FDT events and TLS records.
2. **The receive parser has no explicit maximum frame size / bounded accumulation.**
   The outer length is 16-bit, but the transport accumulates based on it and repeatedly
   reads without a total deadline or an upper-level stream buffer.
3. **TLS parser and cryptographic state machine are bespoke and narrowly scoped.**
   It does not validate all ClientHello structure, record versions, extensions, or
   handshake ordering/fragmentation cases. CBC error handling has distinguishable padding
   and MAC failures. This is not a general-purpose TLS implementation and must be treated
   as a tightly constrained device protocol implementation.
4. **Supported PID list is over-broad relative to evidence.** `27c6:538c`, `530c`, and
   `5840` are enumerated, allowed by udev, and registered in libfprint, while the protocol
   notes and live validation describe `27c6:533c`. A related family label is not proof of
   identical firmware/protocol/calibration.
5. **The libfprint driver is injected by brittle textual patching into a moving upstream
   checkout.** CI clones the current default branch with `--depth 1`; the patcher asserts
   exact source snippets and inserts a hard-coded `/usr/lib64` dependency path. This can
   break without a project change and the resulting binary may not match the host's
   installed libfprint ABI.
6. **Packaging is architecture-inconsistent.** Debian metadata and Docker packaging hard-code
   `/usr/lib/x86_64-linux-gnu` even though the package architecture is derived dynamically.
   ARM builds would install the shared object into the wrong directory.
7. **README/build metadata are stale after the OpenSSL removal.** The README still asks
   for OpenSSL development packages; the Debian libfprint image installs OpenSSL packages;
   RPM Cargo metadata still declares `openssl-libs`; and the Fedora libfprint image installs
   `openssl-devel`. These are unnecessary dependencies or misleading instructions.
8. **C ABI safety claims are stronger than the actual contract.** `catch_unwind` cannot
   make arbitrary invalid non-null pointers safe. The header must state pointer ownership,
   lifetime, aliasing, thread-safety, and one-handle-at-a-time rules precisely. Open errors
   discard the structured error code.
9. **Test coverage is not representative of the risky paths.** The integration mock tests
   only PSK hash verification. There are no transport stream-reassembly tests, TLS malformed
   record tests, FDT state-machine tests, or libfprint lifecycle tests.
10. **The repository's existing `todo.md` contains stale claims.** It says several old
    tasks are open despite the current code, and references OpenSSL, old versions, and
    incomplete integration state. Replace it with this current plan and keep it current.

---

## P0 — Correctness and data integrity

### [x] P0.1 Implement persistent USB receive buffering

**Files:** `src/usb.rs`, `src/protocol.rs`, `tests/`

- Add a receive buffer owned by `GoodixUsb` (or a dedicated transport/framing type).
- Append each completed bulk-IN transfer to that buffer.
- Parse exactly one outer packet at a time and retain all trailing bytes for the next call.
- Ensure a packet split over multiple USB transfers is reassembled without losing bytes.
- Define how zero-length transfers, short transfers, timeout with partial buffered data, and
  malformed headers are handled.
- Do not silently clear buffered bytes during ordinary recovery unless the caller explicitly
  requests a destructive drain and the state is known to be desynchronized.
- Add deterministic tests for:
  - one packet in one transfer;
  - one packet split over two or more transfers;
  - two complete packets in one transfer;
  - one complete packet plus a partial next packet;
  - partial packet followed by timeout and later completion;
  - malformed length/checksum followed by a known recovery action.

**Acceptance:** all framing cases pass without losing, duplicating, or reordering bytes.
The test must exercise the same buffering implementation used by `GoodixUsb`.

### [x] P0.2 Bound all USB frame accumulation and enforce deadlines

**Files:** `src/usb.rs`, `src/protocol.rs`

- Define a documented maximum outer payload size based on actual device protocol limits,
  not merely the `u16` representational maximum.
- Reject oversized lengths before allocating or reading indefinitely.
- Use one absolute deadline for a multi-transfer packet read; do not restart the full timeout
  for every continuation transfer.
- Distinguish timeout, cancelled transfer, endpoint stall, device removal, and malformed
  protocol data instead of mapping every cancelled transfer to `Timeout`.
- Verify the actual transfer byte count and handle short writes explicitly where the `nusb`
  API exposes it.
- Add tests for oversized advertised lengths, repeated empty/short reads, and deadline expiry.

**Acceptance:** malformed or disconnected devices cannot cause unbounded allocation or
unbounded waiting in a packet read.

### [x] P0.3 Validate ACK semantics consistently

**Files:** `src/protocol.rs`, `src/usb.rs`

- Inspect `decode_ack()` and require the ACK-valid bit, not merely a matching echoed command.
- Reject reserved/unknown status bits if the protocol defines them as invalid.
- In `arm_fdt_down()` and `arm_fdt_up()`, verify that the received MCU message command is
  `CMD_ACK` before decoding its payload.
- Ensure all command paths consistently validate ACK command echo and data-present semantics.
- Do not treat an absent response payload as a successful empty result where the caller
  requires data; return a typed protocol error instead.

**Acceptance:** invalid ACK status, wrong outer command, wrong echoed command, and missing
required data all fail with actionable errors.

### [x] P0.4 Restrict default hardware support to verified devices

**Files:** `src/lib.rs`, `src/usb.rs`, `udev/60-goodix-533c.rules`,
`libfprint/goodix533c.c`, `README.md`, `notes/`

- Default the supported PID list and libfprint ID table to `27c6:533c` unless the project
  has reproducible protocol/capture validation for each additional PID.
- If retaining additional PIDs, add a per-PID compatibility table with hardware identity,
  firmware version, protocol differences, calibration evidence, and test status.
- Avoid enabling udev access for unverified devices.
- Clearly label unverified IDs as experimental rather than supported.
- Add a guard before initialization so an unsupported PID cannot proceed into sensor
  configuration or capture.

**Acceptance:** every PID accepted by enumeration, udev, and libfprint has documented
evidence; otherwise only `27c6:533c` is enabled.

---

## P1 — TLS security and robustness

### [x] P1.1 Harden TLS record framing and handshake parsing

**Files:** `src/tls.rs`, `notes/protocol.md`, `tests/`

- Validate the TLS record version (`03 03`) and permitted record content types.
- Enforce a conservative maximum record length before buffering or allocation.
- Validate ClientHello legacy version, session-ID length, cipher-suite vector length,
  compression methods, and extension vector boundaries.
- Require the expected cipher suite and explicitly reject unsupported extensions or
  negotiate only the exact known-safe subset.
- Validate ClientKeyExchange identity structure and any expected identity value/length
  if the device protocol requires one.
- Reject trailing or concatenated unexpected handshake messages unless explicitly supported.
- Support handshake messages split across TLS records only if the device actually uses this;
  otherwise reject with a documented protocol-specific error.
- Add explicit handshake state transitions so out-of-order CCS, duplicate CKE, duplicate
  Finished, and application data before handshake completion are rejected.

**Acceptance:** malformed/truncated/oversized records and invalid handshake sequences fail
cleanly without panic, hang, or excessive allocation.

### [x] P1.2 Make CBC record validation resistant to distinguishable failure paths

**Files:** `src/tls.rs`

- Current CBC decryption reports padding failures separately from MAC failures and exits
  early after padding validation. Use a well-reviewed constant-time TLS CBC validation
  implementation where possible.
- If retaining the custom implementation, implement constant-time padding and MAC checks
  across the full permitted padding range and return one generic record-authentication error.
- Review whether the current padding-length handling matches TLS 1.2 CBC semantics for all
  valid block-aligned records.
- Add known-answer vectors for valid and invalid padding/MAC combinations.
- Ensure sequence numbers are advanced only after successful authenticated record processing.
- Do not log plaintext, PSK bytes, or decrypted fingerprint image contents.

**Acceptance:** no externally distinguishable padding-vs-MAC error; valid vectors decrypt
correctly; corrupted records fail without state advancement.

### [x] P1.3 Protect secret material lifecycle

**Files:** `src/tls.rs`, `src/ffi.rs`

- Zeroize PSK, premaster secret, master secret, MAC keys, and AES keys when sessions/handshake
  state are dropped. Use a maintained zeroization crate rather than hand-written volatile
  clearing.
- Avoid cloning secret-bearing state unnecessarily.
- Confirm `DEFAULT_PSK` is not printed or exposed through diagnostics.
- Document the all-zero factory PSK assumption and the security implications; do not imply
  that PSK hash verification authenticates a device against a malicious USB peer.
- Consider a future user-supplied PSK interface only if a real device use case exists; do not
  add PSK-write functionality.

**Acceptance:** secret-bearing structs have explicit zeroization-on-drop and no secret values
appear in logs/errors.

### [x] P1.4 Add TLS regression and adversarial tests

**Files:** `src/tls.rs`, `tests/`

- Add independent RFC 5246/RFC 4279 test vectors for PRF, premaster construction, key block,
  record MAC, AES-CBC encryption/decryption, and Finished verify data.
- Add tests for wrong PSK, tampered ClientHello random, malformed cipher list, bad record
  version, oversized record, truncated record, invalid CCS, invalid Finished, wrong sequence
  number, and replayed record.
- Keep loopback tests, but do not use a client implementation that duplicates the same
  helper logic as the server for every assertion; independent vectors are needed to catch
  shared implementation bugs.
- Fuzz the pure parsing functions (`parse_handshake_msg`, `take_tls_record`, protocol decoders)
  with bounded inputs if a fuzz harness is added.

**Acceptance:** tests cover protocol boundaries and cryptographic known-answer vectors, not
just successful self-interaction.

---

## P1 — FFI and libfprint lifecycle

### [x] P1.5 Make C ABI error reporting consistent

**Files:** `src/ffi.rs`, `include/goodix_533c.h`, `libfprint/goodix533c.c`

- `open_with_usb()` returns a structured error code and message, but `goodix_533c_open*()`
  discards the code and only returns NULL. Add an ABI-compatible `open_ex` API that returns
  a status code and writes the handle through an out-parameter, or document and expose a
  stable error-code accessor for the most recent open failure.
- Preserve existing symbols if ABI compatibility matters.
- Ensure every exported function has a documented return/error contract.
- Ensure all error strings are stable enough for diagnostics but are not parsed as API codes.
- Add tests for each error mapping and for open failure reporting.

**Acceptance:** C callers can distinguish not-found, permissions/USB, PSK mismatch, TLS,
capture, timeout, invalid argument, and panic failures without parsing text.

### [x] P1.6 Define and enforce C ABI ownership and concurrency rules

**Files:** `include/goodix_533c.h`, `src/ffi.rs`

- Document that handles are opaque, created only by open, closed exactly once, and must not
  be used after close.
- Document whether a handle may be used from multiple threads. The current mutable access
  through raw pointers is not safe for concurrent calls; either enforce single-threaded use
  in the API contract or add synchronization and a clear busy/error response.
- Document output-buffer validity, size, aliasing, and lifetime requirements.
- Document `goodix_533c_last_error()` thread-local pointer lifetime and that the pointer is
  invalidated by the next API call on the same thread.
- Add C header compile tests and a tiny C smoke consumer in CI.
- Do not claim that null checks plus `catch_unwind` make arbitrary invalid pointers safe.

**Acceptance:** the public header fully specifies ownership/threading/lifetime and compiles
with a C compiler in CI.

### [x] P1.7 Fix libfprint worker cancellation and event sequencing

**Files:** `libfprint/goodix533c.c`, `src/ffi.rs`

- Audit every libfprint callback and worker-thread transition against the supported libfprint
  API version. The worker must not call libfprint APIs directly; main-context delivery must
  remain the only path for reporting results.
- `join_capture_thread()` synchronously joins a worker. Ensure the worker's USB wait is
  bounded and cancellation latency is acceptable during deactivate/close.
- Make cancellation interruptible rather than relying solely on a potentially long timeout.
- Verify that a timed-out finger-down wait remains correctly armed, and that state changes
  do not leave stale FDT events queued for the next operation.
- Review the `need_finger_up` and `stop_requested` state transitions for races, including
  deactivate while waiting for finger-up, close during capture, and rapid activate/deactivate.
- Ensure every path reports finger status consistently and does not report finger-up before
  libfprint has accepted the image.
- Add a reproducible integration test or scripted manual test for enrollment, verification,
  cancellation, daemon restart, and lock/unlock cycles.

**Acceptance:** no stuck `fprintd`, unbounded close/deactivate, stale event reuse, or duplicate
capture callbacks across repeated lifecycle transitions.

### [x] P1.8 Pin and validate the libfprint integration target

**Files:** `packaging/Dockerfile.libfprint-fedora`,
`packaging/Dockerfile.libfprint-debian`, `libfprint/patch-libfprint.py`, `.github/workflows/ci.yml`

- Replace `git clone --depth 1` of an unpinned default branch with a known libfprint tag or
  commit per supported distro.
- Record the upstream commit and supported libfprint ABI/API version in the repository.
- Make patching idempotent and validate all expected insertion points before modifying files.
- Avoid relying on one exact upstream source snippet without a clear diagnostic and version
  check.
- Replace hard-coded `/usr/lib64` library lookup with Meson/compiler multiarch-aware lookup.
- Verify the built plugin's dynamic dependencies and runtime loader path.
- Do not distribute a replacement `libfprint-2.so.2.0.0` without a clear compatibility and
  rollback strategy for the target distro version.

**Acceptance:** CI builds against pinned Fedora and Debian libfprint revisions, and the
patcher fails early with a useful message on unsupported upstream revisions.

---

## P1 — Packaging, installation, and release integrity

### [x] P1.9 Fix Debian multiarch paths

**Files:** `Cargo.toml`, `packaging/Dockerfile.deb`,
`packaging/Dockerfile.libfprint-debian`

- Stop hard-coding `/usr/lib/x86_64-linux-gnu`.
- Use the target's multiarch triplet (`dpkg-architecture -qDEB_HOST_MULTIARCH`) or the
  correct Cargo deb metadata mechanism.
- Ensure the `.deb` control architecture matches the actual binary architecture.
- Add package-content assertions for amd64 and arm64 builds if both are claimed.
- Check `libgoodix_533c.so` ends up in the loader's default search path.

**Acceptance:** package file lists and `ldconfig` resolve the library correctly on each
advertised Debian architecture.

### [x] P1.10 Remove stale OpenSSL dependencies and instructions

**Files:** `README.md`, `Cargo.toml`, `packaging/Dockerfile.libfprint-fedora`,
`packaging/Dockerfile.libfprint-debian`, RPM metadata

- Remove `openssl-devel` from developer prerequisites unless a remaining component actually
  links to OpenSSL.
- Remove `libssl-dev` / `openssl-devel` from container images if not required by upstream
  libfprint build.
- Remove `openssl-libs` from `[package.metadata.generate-rpm.requires]`.
- Search the entire repository for stale OpenSSL references and update only those that are
  genuinely obsolete; keep protocol notes explaining the historical implementation if useful.
- Add a CI check that the produced driver/library does not dynamically link to libssl/libcrypto
  if zero OpenSSL dependency remains a project guarantee.

**Acceptance:** dependency metadata, README, and actual ELF dependencies agree.

### [x] P1.11 Make package install/uninstall scripts safe and reversible

**Files:** `Makefile`, `packaging/debian/postinst`, `packaging/debian/postrm`,
`packaging/goodix-533c-driver.spec`, CI

- RPM spec installs a precompiled SELinux policy module and attempts to load it in scriptlets.
  Ensure the policy file is always built, packaged, labeled correctly, and removed only when
  the package is actually removed.
- Avoid silently swallowing all install failures where doing so leaves a partially installed
  driver. Distinguish optional host tooling from required actions.
- Review Debian maintainer scripts for idempotence and correct upgrade/remove behavior.
- `make install-libfprint-fedora` overwrites the system libfprint shared object. Add explicit
  preflight checks for distro/version/architecture, preserve metadata/permissions/SELinux
  labels, and make rollback possible if any later step fails.
- Ensure uninstall restores the original library and handles missing/partial backup safely.
- Do not restart system services or replace system libraries without clear user confirmation
  and a clear description of the impact.

**Acceptance:** install, upgrade, failed install, uninstall, and rollback are repeatable and
leave the host in a known state.

### [x] P1.12 Make release artifacts reproducible and verifiable

**Files:** `.github/workflows/ci.yml`, packaging Dockerfiles

- Pin container base images to distro release digests or document the intentional moving-base
  policy.
- Pin libfprint source as above.
- Publish build metadata: source commit, Rust version, target triple, distro base, and
  libfprint commit.
- Verify checksums after download and document that SHA256 checksums provide integrity only
  when obtained through a trusted release channel.
- Consider signing release artifacts and publishing provenance/attestations.
- Ensure the release workflow cannot accidentally publish a release built from an unreviewed
  or unexpected branch state; document the current push-to-main release behavior.

**Acceptance:** each artifact can be traced to an exact source commit and build environment.

---

## P2 — Capture quality, diagnostics, and maintainability

### [x] P2.1 Reconcile image-processing documentation with implementation

**Files:** `README.md`, `src/capture.rs`, `notes/`

- README currently describes 4×4 fixed-pattern grid removal, while the current normalization
  implementation performs 4×4 sub-grid equalization followed by a 17×17 local high-pass
  filter. Align the description and changelog terminology with the actual algorithm.
- Explain that `normalize_with_background()` subtracts the background only for non-native
  frame lengths; for the expected full sensor frame it currently processes the finger frame
  directly. Confirm this is intentional and document why, or correct the algorithm.
- Add synthetic image tests that demonstrate the intended removal of grid offsets and
  low-frequency vignetting without destroying ridge-scale detail.
- Test edge behavior, flat images, saturated images, and low-contrast images.
- Record the exact capture parameters and validation method used for any claimed quality
  improvement.

**Acceptance:** documentation matches code and image-processing changes have objective
synthetic regression tests plus recorded hardware comparison.

### [x] P2.2 Validate capture data before image processing

**Files:** `src/capture.rs`, `src/usb.rs`

- Require exact expected decrypted image payload length (`PACKED_IMAGE_BYTES`) before
  decoding.
- Validate OTP response length/status and config upload response before proceeding.
- Validate FDT event command/response structure and expected minimum/exact lengths.
- Avoid silently substituting calibration defaults when an FDT response is malformed unless
  that fallback is explicitly justified and observable.
- Add typed errors for invalid sensor response versus transport failure.

**Acceptance:** malformed device responses cannot produce plausible-looking but invalid
fingerprint images.

### [x] P2.3 Improve diagnostic output without leaking biometrics

**Files:** `src/main.rs`, `src/usb.rs`, `README.md`

- Make `--verbose` effective or remove it. The CLI currently parses the flag, but diagnostics
  should be audited to ensure it actually changes output in every relevant command.
- Add structured stage-level diagnostics for enumeration, interface claim, firmware query,
  PSK verification, reset, OTP, TLS handshake, calibration, FDT, and image capture.
- Include USB bus/address and PID in diagnostics, but never dump PSK, decrypted TLS payload,
  raw fingerprint pixels, or biometric images by default.
- Add an explicit opt-in raw-frame dump only if it writes locally with restrictive permissions,
  clearly warns that the file is biometric data, and never overwrites unexpectedly.

**Acceptance:** `--verbose` gives useful reproducible diagnostics without exposing biometric
or key material.

### [x] P2.4 Improve API and error type consistency

**Files:** `src/protocol.rs`, `src/usb.rs`, `src/tls.rs`, `src/capture.rs`, `src/ffi.rs`

- Give errors stable categories and preserve source errors (`Error::source`) where practical.
- Avoid collapsing USB cancellation into timeout.
- Distinguish missing ACK, invalid ACK, missing response, invalid response, and device removal.
- Add context to errors at subsystem boundaries without duplicating long low-level messages.
- Review `unwrap_or_default()` response handling where it converts missing required data into
  an empty successful result.

**Acceptance:** callers can make safe retry/recovery decisions based on typed error categories.

### [x] P2.5 Reduce unsafe surface and document invariants

**Files:** `src/ffi.rs`, `include/goodix_533c.h`

- Keep all unsafe operations in small documented blocks with explicit safety invariants.
- Consider a small internal wrapper for validated non-null pointers and output slices.
- Ensure no panic can cross the C ABI; retain `catch_unwind` around exported operations.
- Add a test that every exported function clears or sets last-error consistently.
- Review the `close` behavior: it catches panics, but callers must still never double-close or
  pass a fabricated pointer.

**Acceptance:** unsafe blocks have local safety comments and the header accurately documents
what the implementation can and cannot guarantee.

---

## P2 — CI and project quality

### [x] P2.6 Add focused CI matrix and package checks

**Files:** `.github/workflows/ci.yml`, `.github/workflows/security.yml`

- Add a Rust MSRV job for 1.88 and a stable job.
- Add `cargo test --locked`, `cargo fmt --check`, and strict Clippy to the required checks.
- Add C header compile/link smoke test.
- Inspect built ELF dynamic dependencies and package contents.
- Build amd64 packages at minimum; add arm64 only after multiarch packaging is fixed.
- Add a pinned libfprint build job that validates the patched driver is actually included.
- Keep secret scanning and vulnerability scanning; consider `cargo audit`/`cargo deny` with
  an explicit policy and reviewed exceptions rather than blindly failing on every advisory.

**Acceptance:** CI proves Rust, C ABI, package layout, and pinned libfprint build integrity.

### [x] P2.7 Expand mock transport at subsystem boundaries

**Files:** `tests/mock_transport.rs`, `src/usb.rs`, `src/capture.rs`, `src/tls.rs`

- Current mock integration coverage exercises only PSK hash verification. Add only the
  transport behavior required by P0/P1 tasks and a small set of capture-state tests.
- Consider splitting the trait into protocol transport and raw byte transport so framing can
  be tested without physical USB.
- Add scripted responses for ACK/data sequencing, FDT down/up, capture payload, and failure
  injection.
- Keep test fixtures synthetic or sanitized; do not commit private biometric captures.

**Acceptance:** critical state transitions and recovery paths are reproducible without hardware.

### [x] P2.8 Add a maintainable support/validation matrix

**Files:** `README.md`, `notes/`, `.github/`

- Document tested OS, kernel, architecture, device model, USB PID, firmware, Rust version,
  libfprint revision, and the exact tested enrollment/verification flow.
- Separate `verified`, `build-tested`, `untested`, and `unsupported` statuses.
- Clarify that successful build of a Debian libfprint tarball is not equivalent to live
  Debian hardware validation.
- Add a hardware smoke-test checklist for maintainers: probe, info, TLS, calibration,
  repeated finger down/up, enrollment, verify, daemon restart, suspend/resume, lock/unlock.
- Include expected safe behavior when the device is unplugged during each stage.

**Acceptance:** users can tell exactly what has been tested and what remains experimental.

---

## Recommended execution order

1. P0.1 USB persistent receive buffer.
2. P0.2 Bounded framing and absolute deadlines.
3. P0.3 ACK validation and required response validation.
4. P0.4 Restrict supported PIDs to verified hardware.
5. P1.1 TLS parser/state-machine validation.
6. P1.2 CBC validation and P1.3 secret zeroization.
7. P1.5–P1.8 FFI/libfprint contract and lifecycle.
8. P1.9–P1.12 packaging and release integrity.
9. P2.1–P2.8 capture quality, diagnostics, focused CI, and documentation.

## Review limitations / items requiring hardware

- No physical `27c6:533c` device was attached to this review environment.
- Live finger-down/up timing, USB endpoint behavior, suspend/resume, and actual image quality
  cannot be confirmed from static source inspection.
- The supplied archive does not establish that the additional three PIDs behave identically.
- The local environment denied execution of `cargo`, so the test, Clippy, and formatting
  status remains unverified. Run the repository's `make check` and package builds after
  addressing the highest-priority issues.
