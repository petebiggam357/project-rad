# Project Rad — OS Image Builder (`os-builder`)

This directory will house the reproducible, multi-architecture USB image build pipeline for **Project Rad OS** (Phase 2).

## Design Targets
- **Core Image Size:** ~700 MB – 1.2 GB (Zstd-compressed EROFS + `dm-verity`)
- **Boot Targets:** Single GPT USB image supporting `EFI/BOOT/BOOTX64.EFI` (`x86_64` PCs & Intel Macs) and `EFI/BOOT/BOOTAA64.EFI` (`ARM64` & Apple Silicon via Asahi boot flow)
- **Boot Modes:**
  1. **Amnesic Live RAM Mode** — Zero disk writes on host machine.
  2. **Encrypted Persistence Mode** — `LUKS2` (`AES-256-XTS` + `Argon2id`) partition for user data and on-demand `.rad-ext` runtimes.
  3. **SSD Installer Mode** — Permanent installation to internal storage.
- **On-Demand Signed Extensions (`.rad-ext`):**
  - `rad-win.ext` — Wine/Proton + DXVK/VKD3D
  - `rad-mac.ext` — `7z`/`apfs-fuse` + Darling
  - `rad-xcpu.ext` — Box64 / FEX-Emu
  - `rad-vm.ext` — Lightweight KVM/Cloud Hypervisor disposable microVMs
