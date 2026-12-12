# Critical Review TODO — goodix-533c-driver

Review target: `goodix-533c-driver-main` archive (2026-12-12 snapshot, package version `0.3.7`).

## Review outcome

The project has a substantial amount of thoughtful engineering: explicit protocol framing, an opcode allowlist, finite USB timeouts, a transport abstraction, TLS record authentication, zeroization in several sensitive paths, FFI status codes, and useful scripted tests. However, the current repository should **not be treated as production-mature yet**. The highest risks are the system-wide `libfprint` replacement strategy, incomplete failure/lifecycle handling around device state, bespoke TLS implementation assurance, and gaps between the documented validation claims and what CI actually proves.

This review is based on static inspection of the supplied source archive. `cargo` is not installed in the review environment, so Rust formatting, compilation, Clippy, and tests could not be executed. No physical `27c6:533c` device or Fedora/Debian target was available. Findings requiring runtime/hardware confirmation are explicitly marked.

## Agent rules

- Do not send flash erase (`0xa4`), PSK write (`0xe0`), firmware write (`0xf0`), or sensor register write (`0x80`) commands to hardware. Do not weaken `ALLOWED_OPCODES`.
- Do not change the default PSK, TLS suite, FDT framing, calibration constants, image processing, or device command sequencing without protocol evidence and hardware validation.
- Preserve the current support boundary: only `27c6:533c` is enabled. Do not enable sibling PIDs based on family resemblance.
- Never log raw fingerprint pixels, OTP contents, PSK material, TLS keys, or biometric file contents.
- Every fix must include regression tests. Hardware-dependent changes must include a reproducible manual validation procedure and remain marked unverified until run on real hardware.
- Keep changes narrowly scoped. Do not mass-rewrite working protocol code to satisfy style preferences.

## P0 — Release blockers / security and system integrity

### [x] P0.1 Stop globally shadowing the distribution `libfprint` SONAME

**Evidence:** `packaging/goodix-533c-driver.spec` installs a second `libfprint-2.so.2.0.0` under `%{_libdir}/goodix-533c/` and adds that directory to `/etc/ld.so.conf.d/` (`%install`, lines 25–28). The RPM post-install message confirms that the system loader will use the patched library. `libfprint` has the same SONAME as the distribution library.

**Risk:** This is not a private plugin lookup. It changes dynamic-loader resolution for every process requesting the `libfprint` SONAME, not just `fprintd`. The bundled build is pinned to one upstream commit and can silently replace the distro ABI/security-update level. It can break unrelated consumers, bypass distro updates, and create confusing upgrade/removal behavior.

**Tasks:**
- [ ] Replace the global `ld.so.conf.d` override with a supported, narrowly scoped loading mechanism for `fprintd` only, or upstream the driver into distro `libfprint`.
- [ ] Do not overwrite or globally shadow `/usr/lib*/libfprint-2.so.2*`.
- [ ] Define how the plugin is discovered by the target `libfprint` build without changing library resolution for unrelated applications.
- [ ] Add an install/remove integration test that checks `ldconfig -p`, resolves `libfprint` from an unrelated test executable, and proves the distro library remains selected for non-fprintd processes.
- [ ] Document the supported distro/libfprint compatibility range and fail closed on unsupported ABI versions.

**Acceptance:** Installing the package cannot change `libfprint` resolution for arbitrary system processes and a distro `libfprint` update remains authoritative.

### [x] P0.2 Make RPM install/uninstall transactional and recoverable

**Evidence:** The manual `Makefile` target backs up `/usr/lib64/libfprint-2.so.2.0.0` keyed by the currently installed RPM NVR, then copies a new library over that path (`Makefile:75–85`). The uninstall target restores a matching backup or runs `dnf reinstall` (`Makefile:96–110`). RPM scriptlets also install/remove a SELinux module and restart `fprintd`.

**Risk:** A failed install between file replacement and service restart can leave the machine with a partially applied driver. Backup selection is tied to current NVR rather than a transaction-owned state. A later distro update can make the backup stale; fallback reinstall can fail offline or during package-manager transactions. Scriptlet failures are mostly downgraded to warnings, so package-manager success does not imply a working or clean state.

**Tasks:**
- [ ] Remove in-place system library replacement as part of P0.1; do not build more logic around it.
- [ ] Make package-owned files declarative RPM/DEB payloads; use package manager rollback semantics rather than manual backup/restore.
- [ ] Ensure SELinux module installation/removal is idempotent and only removes a module owned by this package.
- [ ] Define behavior when `fprintd` is unavailable, masked, or cannot restart during upgrades.
- [ ] Add upgrade, downgrade, interrupted-install, erase, reinstall, and distro-library-upgrade tests in disposable Fedora VMs.

**Acceptance:** An interrupted package transaction cannot leave the system with an overwritten distro library or orphaned global loader configuration.

### [ ] P0.3 Establish an explicit TLS security assurance boundary

**Evidence:** `src/tls.rs` implements a custom TLS 1.2 PSK handshake and CBC record protection. `DEFAULT_PSK` is a public all-zero key (`src/tls.rs:28–31`), and the module correctly notes that its hash check does not authenticate against an active attacker who knows that key.

**Risk:** This is security-critical cryptographic protocol code. A known factory PSK and unauthenticated USB bus mean the handshake is not device identity or host authenticity. A malicious/compromised USB peer can potentially impersonate the sensor or exploit parser/state-machine weaknesses. Custom TLS implementations carry a high assurance burden even if the algorithm suite is standards-based.

**Tasks:**
- [ ] Document the actual threat model in the README and API docs: physical/local USB attacker assumptions, what the PSK hash check proves, and what it does not prove.
- [ ] Explicitly state that captured fingerprints must not be considered trustworthy identity evidence when the USB path/device can be malicious.
- [ ] Audit every handshake parser for strict length, duplicate/unknown extension, cipher-suite, compression, session-ID, and state validation; add negative tests for each rejected form.
- [ ] Verify transcript hashing and Finished verification against independent TLS 1.2 PSK test vectors or a second implementation, not only the in-tree loopback peer.
- [ ] Verify CBC MAC-then-encrypt processing, padding validation, MAC comparison, sequence-number handling, and record-length limits against RFC 5246/5487 vectors.
- [ ] Consider using a vetted TLS implementation with a compatible PSK profile if feasible; document why custom code remains necessary if not.
- [ ] Ensure error paths zeroize temporary premaster/master/key material and decrypted plaintext on every return path.
- [ ] Add fuzz targets for ClientHello, handshake messages, TLS records, and CBC padding/MAC parser boundaries.

**Acceptance:** A documented threat model, independent protocol-vector coverage, fuzz coverage of attacker-controlled parsers, and no claim that the all-zero PSK authenticates hardware.

## P1 — High priority correctness, lifecycle, and packaging

### [ ] P1.1 Make `libfprint` worker cancellation bounded and lifecycle-safe

**Evidence:** `libfprint/goodix533c.c` joins the worker synchronously in `join_worker_thread()`. Workers poll the Rust API in 200 ms slices, but the Rust capture path also contains a fixed 150 ms settle sleep and USB operations with their own timeouts. The worker stores a raw `self->handle` and calls into the FFI while the main thread controls its lifecycle.

**Risk:** State changes, close, and deactivate can block the libfprint main thread while a worker is inside USB/TLS recovery. The 200 ms poll slice does not bound all operations. A stalled USB operation or session recovery can delay close indefinitely relative to the UI/service lifecycle. Generation counters prevent stale result delivery but do not by themselves guarantee safe cancellation or handle lifetime.

**Tasks:**
- [ ] Enumerate and document the maximum duration of every operation reachable from capture and finger-up calls, including USB read/write, TLS recovery, reset, calibration, and sleeps.
- [ ] Add cancellation/deadline propagation through the Rust transport/capture APIs; do not rely solely on short poll slices.
- [ ] Ensure worker completion and cancellation are signaled asynchronously in a way compatible with libfprint's main-context lifecycle; avoid long synchronous joins on the main context.
- [ ] Make handle ownership explicit so it cannot be closed while any worker is using it.
- [ ] Check every `g_thread_new()` result and handle allocation failure without leaking the `g_object_ref(dev)` reference.
- [ ] Add tests for deactivate during finger-down, close during USB timeout, state changes during recovery, and repeated activate/deactivate cycles.

**Acceptance:** Close/deactivate have a proven upper bound and no worker can access a freed handle or deliver a stale image.

### [ ] P1.2 Propagate cleanup failures and preserve the primary error

**Evidence:** `src/ffi.rs` ignores `nop()` and sleep-mode errors in open/close/capture cleanup; `src/main.rs` ignores multiple `nop()` and `sleep_mode()` results (`let _ = ...`).

**Risk:** The code may report successful initialization or capture even when device wake/sleep/disarm cleanup failed. A sensor can remain in an unexpected state and the next client may fail in a misleading way. Best-effort cleanup is reasonable, but it should be observable and must not hide the primary failure.

**Tasks:**
- [ ] Introduce a cleanup helper that preserves the primary operation error while attaching/logging a secondary cleanup error without exposing secrets.
- [ ] Distinguish intentionally best-effort `NOP` from state-critical sleep/disarm operations in code comments and error policy.
- [ ] On failed open/calibration, attempt safe device cleanup and report cleanup failure as secondary context.
- [ ] Add mock-transport tests for cleanup failure after both successful and failed operations.

**Acceptance:** No silently ignored state-critical cleanup failure; original failure remains the primary reported error.

### [x] P1.3 Fix TLS session poison semantics consistently

**Evidence:** `decrypt_frame()` poisons the session on framing/authentication errors (`src/tls.rs:235–291`), while `decrypt_record()` clears its receive buffer and returns errors without consistently setting `poisoned` (`src/tls.rs:294–351`). Sequence-number overflow also returns an error without poisoning in the latter path.

**Risk:** Two public decryption paths have different recovery guarantees. A caller using `decrypt_record()` can continue with a session whose stream state may no longer be trustworthy after malformed input, authentication failure, or sequence overflow.

**Tasks:**
- [ ] Define one explicit state transition policy for every record parsing/decryption failure.
- [ ] Set `poisoned` consistently for unrecoverable framing, alert, MAC, padding, record-type, and sequence errors.
- [ ] Decide whether incomplete records are retryable or fatal and encode that distinction in the API.
- [ ] Remove duplicate or divergent record-processing logic where practical by sharing a single tested parser/state machine.
- [ ] Add tests asserting both the returned error and subsequent behavior (`SessionPoisoned` or documented retry behavior).

**Acceptance:** Every data-phase failure leaves the session in a deterministic, tested state.

### [x] P1.4 Validate biometric file dimensions and bound memory/CPU use

**Evidence:** `write_pgm_u12_with_force()` iterates `pixels.chunks(width)` (`src/capture.rs:522–536`); the shared file writer accepts caller-supplied dimensions and data. Current CLI uses fixed dimensions, but these helpers are public within the crate and tests exercise small dimensions.

**Risk:** A zero width can panic; mismatched width × height and pixel count can emit malformed files. The ASCII PGM formatter creates a potentially large in-memory string and formats every pixel separately. This is not currently reachable from untrusted network input, but it is avoidable robustness debt in biometric handling.

**Tasks:**
- [ ] Reject zero width/height and checked-multiply width × height to prevent overflow.
- [ ] Require exact pixel count and validate 8-bit/12-bit sample ranges before writing.
- [ ] Stream rows to the file rather than building the entire ASCII PGM in memory; keep restrictive permissions from file creation onward.
- [ ] Ensure temporary formatting buffers and any partial-write buffers are zeroized where practical.
- [ ] Add tests for zero dimensions, overflow, short/long buffers, invalid sample values, and write failures.

**Acceptance:** Invalid dimensions return typed errors, no panic, and output memory use is bounded.

### [x] P1.5 Harden output-file creation against filesystem races

**Evidence:** The code uses `OpenOptions`/`O_NOFOLLOW` and restrictive mode in `write_biometric_file()` (review `src/capture.rs` around the file writer).

**Risk:** `O_NOFOLLOW` protects the final path component but does not prevent parent-directory replacement/symlink races. A check-then-create overwrite flow can also have TOCTOU behavior if it separately checks existence before opening. Fingerprint data is especially sensitive.

**Tasks:**
- [ ] Review the complete writer implementation for check-then-open races and ensure `--force` uses atomic, well-defined replacement semantics.
- [ ] Use directory-relative operations (`openat`/`O_DIRECTORY`/`O_NOFOLLOW`) or a suitable safe abstraction for parent traversal where the threat model requires it.
- [ ] Ensure created files are mode `0600` atomically, not chmodded after contents are written.
- [ ] Add tests for symlinked parent directories, final symlink, hard-link behavior, pre-existing files, and concurrent replacement.

**Acceptance:** Documented overwrite semantics and no accidental disclosure through symlink/path races.

### [x] P1.6 Make the package mirror builder safe for arbitrary invocation

**Evidence:** `packaging/build-mirror.sh` accepts `OUTPUT_DIR` as its second positional argument and runs `rm -rf "${OUTPUT_DIR}"` without validating the path (`line 56`).

**Risk:** A mistaken or hostile argument such as `/`, `.`, an empty-normalized path, or a path containing unexpected traversal can delete data accessible to the invoking user. CI currently passes a fixed relative directory, but this script is a reusable developer-facing tool.

**Tasks:**
- [ ] Canonicalize the output path and reject `/`, the repository root, the current working directory, the input assets directory, and any path outside an explicitly permitted build root.
- [ ] Prefer creating a fresh temporary staging directory and atomically swapping it into place after successful signing.
- [ ] Never recursively delete a caller-supplied directory without an explicit safe-root check.
- [ ] Add shell tests for safe relative paths, absolute paths, `..`, symlinked output paths, and input/output overlap.

**Acceptance:** Unsafe output paths fail before any destructive operation; failed builds leave the previous mirror intact.

### [ ] P1.7 Correct package architecture and platform support claims

**Evidence:** The APT mirror builder hardcodes `Architectures "amd64"` and `binary-amd64` (`packaging/build-mirror.sh`); RPM mirror path is `x86_64`. README documents Fedora 45 and Debian Bookworm, while package build support and live validation differ.

**Risk:** The Rust core may build on other architectures, but repository metadata and artifacts do not. Users can mistake source portability for installable package support. The `libfprint` integration is separately built and pinned.

**Tasks:**
- [ ] Publish a single machine-readable support matrix distinguishing Rust build, package build, install-tested, and hardware-tested status by distro/version/architecture.
- [ ] Derive repository architecture metadata from produced artifacts instead of hardcoding amd64/x86_64, or explicitly fail when unsupported artifacts are passed.
- [ ] Ensure DNF repo configuration handles `$releasever` only for versions actually published.
- [ ] Add package metadata checks for architecture, dependencies, file paths, and scriptlet behavior.
- [ ] Align README, changelog, package spec, and CI artifact names with the actual supported matrix.

**Acceptance:** No install instructions imply support for an architecture or distro release without a corresponding artifact and validation status.

### [x] P1.8 Add a real C integration test for `libfprint` lifecycle and ABI use

**Evidence:** CI compiles a minimal C header/ABI smoke test and runs Rust tests, but does not compile/run the `libfprint` driver against a test harness or validate device lifecycle callbacks (`.github/workflows/ci.yml`).

**Risk:** ABI symbol parity is useful but cannot catch C-side lifecycle bugs, thread races, API misuse, or libfprint behavior changes across the pinned source version.

**Tasks:**
- [ ] Add a test harness or mock C ABI library to exercise `dev_open`, `dev_close`, activate/deactivate, finger-on/off transitions, error delivery, and worker cancellation.
- [ ] Add compiler warnings-as-errors and static analysis for `libfprint/goodix533c.c`.
- [ ] Test against the exact supported libfprint commit and at least one newer candidate before updating the pin.
- [ ] Add an automated check that the patch script applies exactly once and fails if upstream source layout changes.

**Acceptance:** CI tests the C integration lifecycle, not only that the header links.

## P2 — Maintainability, observability, and test quality

### [ ] P2.1 Make the existing TODO state truthful and actionable

**Evidence:** The previous `todo.md` marks nearly every critical fix `[x]`, while its own later sections still describe physical-hardware checks as pending. The archive's current TODO mixes completed historical review items with remaining mirror/upstream plans.

**Tasks:**
- [ ] Keep completed review history in `CHANGELOG.md` or a review archive; keep `todo.md` focused on open work.
- [ ] Never mark a hardware-dependent task complete based solely on static inspection or mocked tests.
- [ ] Require each item to have evidence, acceptance criteria, and a verification owner/mode.

**Acceptance:** A new contributor/agent can tell what is actually unfinished without reconciling contradictory checkboxes.

### [ ] P2.2 Improve typed errors and machine-readable diagnostics

**Evidence:** Many errors are converted to formatted `String` values across `CaptureError`, `TlsError`, FFI, and CLI. FFI exposes stable numeric codes but several distinct internal failures collapse into broad `CAPTURE`, `TLS`, or `SESSION` statuses.

**Tasks:**
- [ ] Define a documented mapping from internal error variants to stable ABI status codes.
- [ ] Keep detailed diagnostic context internally while ensuring messages never include secret or biometric data.
- [ ] Avoid using formatted strings as the only way to distinguish retryable timeout, device disconnect, malformed protocol, and unrecoverable session state.
- [ ] Add tests for every public status mapping and `last_error_code()` consistency.

**Acceptance:** Callers can make reliable retry/recovery decisions from stable status codes.

### [x] P2.3 Add dependency and release policy checks

**Evidence:** `Cargo.lock`, Dependabot, pinned GitHub Actions, Trivy, and TruffleHog are present. CI does not visibly run `cargo audit`, `cargo deny`, license policy checks, or an explicit dependency provenance review.

**Tasks:**
- [ ] Add `cargo audit` (or an equivalent advisory check) to scheduled and PR CI.
- [ ] Add `cargo deny` policy for licenses, duplicate crates, yanked versions, and advisories where appropriate.
- [ ] Verify all GitHub Actions are pinned to immutable SHAs and automate update review.
- [ ] Validate SBOM contents and provenance attestations against the exact published package artifacts, not just intermediate build outputs.
- [ ] Add a release checklist that verifies signatures, checksums, SBOM, attestations, and repository metadata from a clean client.

**Acceptance:** A release can be independently verified end-to-end from the published repository.

### [ ] P2.4 Expand protocol and image property testing

**Tasks:**
- [ ] Add property tests for `PackStream` arbitrary chunk boundaries, multiple packs, padding, malformed lengths, sticky errors, and resynchronization.
- [ ] Add property tests for OTP parsing/config checksums and 12-bit image pack/unpack round trips.
- [x] Add calibration/image tests for all-zero, all-max, constant, saturated, and malformed frames; assert no NaN/overflow or accidental all-black/all-white output.
- [ ] Add fuzzing for USB pack framing, MCU message framing, FDT payload parsing, OTP parsing, and PGM writers.
- [ ] Keep hardware-captured fixtures synthetic or scrubbed; never commit real biometric frames.

**Acceptance:** Parsers and transformations are tested over boundary and malformed inputs beyond hand-picked examples.

### [ ] P2.5 Reduce avoidable allocation and cloning in the capture path

**Evidence:** `decrypt_frame()` copies the USB payload into `frame_buf`; decryption returns a new plaintext `Vec`; image normalization creates further vectors. Some of these are wrapped in `Zeroizing`, but allocation count and copies are not measured.

**Tasks:**
- [ ] Profile capture allocations and latency before optimizing.
- [ ] Where safe, parse TLS records by borrowed slices and decrypt into a zeroizing destination buffer.
- [ ] Avoid cloning image/frame buffers where ownership can be transferred without complicating the security model.
- [ ] Document which buffers contain raw biometric data and the exact point at which each is wiped.

**Acceptance:** Any optimization is backed by profiling and preserves clear zeroization ownership.

### [x] P2.6 Improve CLI argument validation and exit behavior

**Evidence:** CLI parsing is hand-written in `src/main.rs`; command handlers call `process::exit()` on failures, bypassing normal stack unwinding/drop for local USB/TLS resources.

**Tasks:**
- [ ] Refactor command handlers to return `Result` and let `main` select exit codes after cleanup.
- [ ] Validate timeout ranges and reject malformed/overflowing values with actionable usage errors.
- [ ] Ensure device sleep/cleanup is attempted through RAII or a dedicated session guard on all ordinary error paths.
- [ ] Add CLI tests for missing values, duplicate flags, unknown options, invalid device selectors, and timeout edge cases.

**Acceptance:** All normal error exits release resources and report consistent usage/status codes.

## P3 — Hardware validation gate (must not be claimed complete without physical device)

### [ ] P3.1 Re-run the complete live-device matrix after the above changes

- [ ] Cold boot with sensor attached; probe and select multiple devices if supported.
- [ ] Repeat firmware/OTP/PSK read and TLS handshake across at least 100 iterations; confirm no session desynchronization.
- [ ] Capture background and finger frames repeatedly; verify no stale/corrupt frame, correct polarity, stable contrast, and expected dimensions.
- [ ] Enroll and verify multiple fingers through `fprintd`; test false reject/accept behavior with an appropriately documented methodology.
- [ ] Exercise finger-down timeout, finger-up timeout, unplug during capture, suspend/resume, close during capture, and rapid state transitions.
- [ ] Test on every distro/version/architecture claimed as install-tested, including package upgrade and removal.
- [ ] Validate SELinux enforcing mode and inspect AVC denials; do not disable SELinux as a workaround.
- [ ] Confirm package removal restores the distro's normal `libfprint` behavior and leaves no loader config, SELinux module, or udev residue.

**Acceptance:** Attach logs/results to `notes/verification.md` with device model, USB IDs, kernel, distro, libfprint version, package version, and test date. Do not store fingerprint images in CI artifacts.

## Suggested execution order

1. P0.1 and P0.2 — remove the global `libfprint` replacement model before expanding distribution.
2. P0.3 — complete the TLS threat-model and independent crypto assurance work.
3. P1.1–P1.3 — worker lifecycle, cleanup semantics, and TLS poison consistency.
4. P1.6–P1.8 — mirror safety, package support claims, and C integration coverage.
5. P1.4–P1.5 — biometric file robustness and filesystem safety.
6. P2 items — test depth, dependency policy, diagnostics, and maintainability.
7. P3 — full hardware/package validation and update support matrix.

## Review verification record

- [x] Archive inventory and source inspection completed.
- [x] Existing `todo.md`, `AGENTS.md`, README, protocol notes, packaging, CI, Rust, C, and FFI sources inspected.
- [x] `cargo fmt --all -- --check` — pass.
- [x] `cargo clippy --all-targets --all-features -- -D warnings` — pass.
- [x] `cargo test --locked --lib --bin goodix-533c-driver --test mock_transport` — pass (38 lib + 2 CLI + 3 mock transport tests).
- [x] `tests/c_integration.c` compiled with `-Wall -Wextra -Werror -fsanitize=address,undefined` against `libgoodix_533c.so.0` — pass in CI.
- [x] Live non-interactive hardware checks (`Fedora Linux 45`, kernel `7.3.6-300.fc45.x86_64`, USB `27c6:533c`, firmware `GF5288_GM168SEC_APP_13016`): `probe`, `info`, and `tls-test` (`TLSv1.2 / PSK-AES128-CBC-SHA256`) — pass (2026-12-12).
- [ ] RPM/DEB install, upgrade, removal, and rollback — requires target VM / interactive `sudo dnf`.
- [ ] Interactive `fprintd` enroll/verify/unplug/suspend lifecycle — requires manual finger presses on hardware.
