# Hardware & Package Verification Log

Persistent record of live hardware and target-package validation for `goodix-533c-driver`.
(Kept separate from `todo.md`, which may be replaced across review cycles. Never store raw biometric images or OTP/key dumps in git.)

## 2026-12-12 — `0.3.7` (Dell XPS 15 9500, Fedora Linux 45)

- **Host / OS**: Fedora Linux 45 (`x86_64`), kernel `7.3.6-300.fc45.x86_64`
- **Sensor**: Goodix `27c6:533c`, firmware `GF5288_GM168SEC_APP_13016` (`bus 001 addr 003`)
- **Automated / Non-Interactive Checks**:
  - `cargo test --locked --lib --bin goodix-533c-driver --test mock_transport`: pass (38 lib + 2 CLI + 3 mock transport tests)
  - `tests/c_integration.c` (`-Wall -Wextra -Werror -fsanitize=address,undefined` in CI): pass
  - `./target/release/goodix-533c-driver probe`: pass (`Found 27c6:533c on bus 001 addr 003`)
  - `./target/release/goodix-533c-driver info`: pass (firmware, factory all-zero PSK match, sensor reset `id=Some(1024)`, chip ID `0ca10022`, 32-byte OTP read)
  - `./target/release/goodix-533c-driver tls-test`: pass (`TLSv1.2 / PSK-AES128-CBC-SHA256`)
- **Interactive / Remaining**:
  - Live `fprintd-enroll` / `fprintd-verify` / unplug / suspend lifecycle on `0.3.7+` with `fprintd.service` systemd drop-in
  - Clean-VM RPM/DEB install, upgrade, removal, and SELinux AVC audit (`ausearch -m avc`)
