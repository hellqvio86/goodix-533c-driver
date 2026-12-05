# goodix-533c-driver

Open-source **Rust** Linux driver research & implementation for the Goodix `27c6:533c` (53xc family) USB fingerprint sensor found in the Dell XPS 15 9500 (and related Dell laptops).

## Target Architecture

- **Pure-Rust core (`goodix_533c` crate)**: USB bulk transport (`nusb`), Goodix MCU framing, TLS-PSK session, FDT, and image capture.
- **Integration**: `cdylib` / C-ABI bridge for `libfprint` (`FpImageDevice`) or standalone CLI tooling.

## Quick Start

```bash
cargo run
```

## Hardware

- **USB ID**: `27c6:533c` (`Shenzhen Goodix Technology Co.,Ltd. FingerPrint`)
- **Related IDs in the 53xc family**: `27c6:538c`, `27c6:530c`, `27c6:5840`

## Project Layout

- `src/lib.rs`, `src/main.rs` — Rust driver crate (`rlib` + `cdylib`) and probe CLI
- `notes/` — Reverse-engineering notes from inspecting Dell's `libfprint-2-tod1-goodix` (`0.0.6`) and USB packet captures
- `blob/` — *(gitignored)* Local scratch directory for vendor `.deb` / `.so` inspection

## Next Steps

1. Compare `goodix-fp-linux-dev` (`goodix-fp-dump` / `libfprint` forks) protocol support against `533c`.
2. Map the `Mcu*Stub`, `PskUnify`, `FdtModuleUnify`, and `IoHubWriteTls` call paths in `libfprint-tod-goodix-53xc-0.0.6.so`.
3. Implement USB bulk transfer + MCU command framing in Rust (`nusb`).
4. Implement TLS-PSK + FDT + image capture and expose a `libfprint` C-ABI shim.
