# goodix-533c-driver

Open-source Linux driver research & implementation for the Goodix `27c6:533c` (53xc family) USB fingerprint sensor found in the Dell XPS 15 9500 (and related Dell laptops), targeting upstream `libfprint`.

## Hardware

- **USB ID**: `27c6:533c` (`Shenzhen Goodix Technology Co.,Ltd. FingerPrint`)
- **Related IDs in the 53xc family**: `27c6:538c`, `27c6:530c`, `27c6:5840`

## Project Layout

- `notes/` — Reverse-engineering notes from inspecting Dell's `libfprint-2-tod1-goodix` (`0.0.6`) and USB packet captures
- `src/` — Prototype USB / TLS-PSK / `libfprint` driver code
- `blob/` — *(gitignored)* Local scratch directory for vendor `.deb` / `.so` inspection

## Next Steps

1. Compare `goodix-fp-linux-dev` (`goodix-fp-dump` / `libfprint` forks) protocol support against `533c`.
2. Map the `Mcu*Stub`, `PskUnify`, `FdtModuleUnify`, and `IoHubWriteTls` call paths in `libfprint-tod-goodix-53xc-0.0.6.so`.
3. Capture/verify USB bulk transfers on `27c6:533c` (init, PSK provisioning/verification, TLS-PSK handshake, FDT, image capture).
4. Implement an upstream `libfprint` `FpImageDevice` driver in `src/`.
