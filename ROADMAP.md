# Project Rad — Development Roadmap

## Phase 1: Universal Sandboxed App Runtime (`rad-run` & `rad-pq`) — *Complete Core*
Build the core zero-dependency Rust runtime that works on any existing Linux host before packaging the full OS image.
- [x] Binary magic & header inspector (`ELF`, `AppImage`, `PE32/PE32+ .exe`, `MSI`, `Mach-O / Fat`, `DMG UDIF`, scripts)
- [x] Host vs. target CPU architecture detection (`x86_64`, `ARM64`, `RISC-V`, `x86`)
- [x] Execution router (Native, Cross-CPU Box64/FEX, Wine/Proton, Darling/DMG, MicroVM fallback)
- [x] Zero-trust Bubblewrap (`bwrap`) sandbox launcher (network off by default, isolated namespaces, read-only root, isolated `$HOME`, `--ai-agent` + `--ro-workspace` mode)
- [x] Isolated per-app persistent Wine prefix & extracted `.dmg` `.app/Contents/MacOS` scanner (`profiles.rs`)
- [x] Pure-Rust SHA-256 + Hybrid Post-Quantum (`WOTS+-SHA256-MERKLE16` + `Ed25519`) signing & verification (`crates/rad-pq` + `rad-sign` + `--verify-key` gate in `rad-run`)
- [ ] Optional crates.io upgrade to NIST FIPS 204 `ml-dsa` / FIPS 205 `slh-dsa` alongside WOTS+
- [x] Linux Landlock LSM native syscall enforcement & live security probing inside `rad-run` (`landlock.rs` + `sandbox.rs`)

## Phase 2: Tiny (< 1 GB) Bootable USB OS Image (`os-builder`) — *In Progress*
- [x] Reproducible Zstd SquashFS + `dm-verity` + Hybrid PQ signed `.rad-ext` extension builder (`os-builder/build-ext.sh`)
- [x] Local core OS builder (`os-builder/build-usb-image.sh --local-demo`) with hardened PQ configs (`sshd_pq.conf`, `sysctl_hardened.conf`, `nftables_egress.conf`)
- [ ] Full bootable GPT USB image (`--alpine-usb`: `BOOTX64.EFI` + `BOOTAA64.EFI` + Amnesic Live RAM + LUKS2 persistence)
- [ ] On-demand extension downloader & verifier (`rad-win.ext`, `rad-mac.ext`, `rad-xcpu.ext`, `rad-vm.ext`)

## Phase 3: Hardware Polish & Disposable MicroVMs
- [ ] Apple Silicon boot & GPU acceleration integration (Asahi Linux kernel flavor)
- [ ] 1-click "Run in Disposable MicroVM" via KVM / Cloud Hypervisor for untrusted binaries
- [ ] eBPF per-app egress firewall & behavioral anomaly monitor
- [ ] Dedicated AI-Agent sandbox profile with domain allowlists

## Phase 4: Unified Desktop UX & Ecosystem
- [x] Lightweight Wayland shell integration (`binfmt_misc`, GUI Sandbox Gate `/gate`, `rad-gate`, MIME double-click handlers, Waybar Wi-Fi/Volume & `mako` notifications)
- [ ] Visual Permission & Egress Dashboard (camera/mic/clipboard/network gates)
- [ ] Community Compatibility Profile Registry (signed with Hybrid PQ keys)
