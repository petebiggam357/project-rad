<p align="center">
  <img src="docs/banner.svg" alt="Project Rad — Universal Post-Quantum Portable OS" width="100%" />
</p>

<p align="center">
  <a href="ROADMAP.md"><img src="https://img.shields.io/badge/Version-0.0.1--alpha-38BDF8?style=for-the-badge" alt="Version 0.0.1-alpha" /></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Platforms-x86__64%20%7C%20ARM64%20%7C%20RISC--V-6366F1?style=for-the-badge" alt="Platforms x86_64 ARM64 RISC-V" /></a>
  <a href="ARCHITECTURE.md#4-post-quantum--anti-ai-security-model"><img src="https://img.shields.io/badge/Security-Hybrid%20Post--Quantum%20%2B%20Zero--Trust-A855F7?style=for-the-badge" alt="Hybrid Post-Quantum and Zero-Trust Security" /></a>
  <a href="os-builder/README.md"><img src="https://img.shields.io/badge/USB%20Core-%3C%201%20GB%20Live%20%2B%20LUKS2-34D399?style=for-the-badge" alt="Under 1 GB USB Bootable" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-FBBF24?style=for-the-badge" alt="MIT / Apache-2.0 License" /></a>
</p>

<p align="center">
  <strong>A compact, USB-bootable, post-quantum operating system that runs Linux, Windows (.exe/.msi), macOS (.dmg), Android (.apk), and iOS (.ipa) software inside zero-trust sandboxes — without a VM.</strong><br/>
  Zero-Dependency Rust Runtime • Multi-CPU Translation (Box64/FEX) • Hybrid PQ (WOTS+ / Ed25519) • Amnesic & Encrypted USB Boot
</p>

---

```text
╔══════════════════════════════════════════════════════════════════════╗
║  ██████╗ ██████╗  ██████╗      ██╗███████╗ ██████╗████████╗         ║
║  ██╔══██╗██╔══██╗██╔═══██╗     ██║██╔════╝██╔════╝╚══██╔══╝         ║
║  ██████╔╝██████╔╝██║   ██║     ██║█████╗  ██║        ██║            ║
║  ██╔═══╝ ██╔══██╗██║   ██║██   ██║██╔══╝  ██║        ██║            ║
║  ██║     ██║  ██║╚██████╔╝╚█████╔╝███████╗╚██████╗   ██║            ║
║  ╚═╝     ╚═╝  ╚═╝ ╚═════╝  ╚════╝ ╚══════╝ ╚═════╝   ╚═╝            ║
║                                                                      ║
║          ██████╗  █████╗ ██████╗      [ v0.0.1-alpha ]              ║
║          ██╔══██╗██╔══██╗██╔══██╗     POST-QUANTUM • ZERO-TRUST     ║
║          ██████╔╝███████║██║  ██║     LINUX • WIN • MAC • APK • IPA ║
║          ██╔══██╗██╔══██║██║  ██║     AI-AGENT & CRYPTO NATIVE      ║
║          ██║  ██║██║  ██║██████╔╝                                   ║
║          ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝      < 1 GB PORTABLE USB OS        ║
╚══════════════════════════════════════════════════════════════════════╝
```

## Why Project Rad?

Modern computing forces a painful choice: lock into one OS ecosystem, bloat your system with gigabytes of insecure compatibility layers, or sacrifice usability for security.

**Project Rad** combines an immutable, **< 1 GB USB-bootable Linux core** with a **Rust Universal App Runtime (`rad-run`)** that inspects any binary, loads signed on-demand compatibility layers, and executes it inside a **network-denied, home-isolated zero-trust sandbox**.

| Capability | How Project Rad Delivers It |
| :--- | :--- |
| **Linux Apps** (`ELF`, `AppImage`, scripts) | Native execution inside Bubblewrap (`bwrap`) zero-trust sandboxes. |
| **Windows Apps** (`.exe`, `.msi`) | On-demand signed `rad-win.ext` (Wine/Proton + DXVK/VKD3D) in isolated prefixes. |
| **macOS Apps** (`.dmg`, `Mach-O`, Universal Fat) | On-demand signed `rad-mac.ext` (`7z`/`apfs-fuse` extraction + Darling CLI/runtime). |
| **Android Apps** (`.apk`, VM-Free) | On-demand signed `rad-android.ext` (**Waydroid** LXC / **Android Translation Layer** + microG, sharing host Linux kernel + `libndk`/`libhoudini`). |
| **iOS Apps** (`.ipa`, VM-Free) | On-demand signed `rad-ios.ext` (**touchHLE** for legacy 32-bit UIKit/OpenGL ES apps + Darling/Payload inspector; modern 64-bit UIKit/SwiftUI/FairPlay DRM remains experimental). |
| **Multi-CPU Portability** (`x86_64`, `ARM64`, `RISC-V`) | Automatic CPU mismatch detection + `rad-xcpu.ext` (`Box64` / `FEX-Emu` / `qemu-user`). |
| **Post-Quantum Security** | Hybrid `WOTS+-SHA256-MERKLE16` + `Ed25519` image signing (`rad-sign`), Hybrid PQ TLS/SSH, Rosenpass WireGuard, `LUKS2` AES-256-XTS. |
| **Anti-AI Threat Defense** | Immutable `dm-verity` root, deny-by-default network/filesystem sandboxes, `--ai-agent` read-only workspace mode, and `nftables` egress firewall. |
| **Crypto-Native & x402** | OS-isolated zero-custody vault (keys never in browser/`$HOME`), USB-HID hardware signers (Ledger/Trezor/FIDO2), multi-rail (BTC, EVM/L2, Solana, XRPL, USDC), and deterministic **x402** spending caps (`rad-run crypto`). |
| **AI-Agent Native** | Local-first AI inference (`ollama`/`llama.cpp`), audited `/run/rad/mcp.sock`, capability manifests (`rad-run agent init`), and Bubblewrap read-only workspace sandboxes blocking prompt-injection exfiltration. |
| **USB-Key Footprint** | ~700 MB – 1.2 GB Zstd SquashFS/EROFS core with Amnesic RAM Live Mode or LUKS2 encrypted persistence. |

---

## Repository Structure

```text
Project Rad/
├── ARCHITECTURE.md                 # Full technical, multi-CPU, PQC & anti-AI security specification
├── ROADMAP.md                      # Phased milestones (Phase 1 -> Phase 4)
├── docs/banner.svg                 # Project hero banner
├── crates/
│   ├── rad-flasher/                # Cross-Platform (Win/Mac/Linux) GUI USB Flasher & GitHub Release Puller
│   │   └── src/
│   │       ├── drives.rs           # Safe removable-USB detection (Linux lsblk, macOS diskutil, Windows Get-Disk)
│   │       ├── github.rs           # Latest GitHub Release fetcher & asset downloader
│   │       ├── writer.rs           # Cross-platform SHA-256 verified USB image writer
│   │       ├── wizard_ui.html      # Embedded BBS ASCII 3-step GUI Wizard
│   │       └── main.rs             # `rad-flasher` loopback GUI launcher
│   ├── rad-pq/                     # Zero-dependency SHA-256 + Hybrid PQ (WOTS+ Merkle + Ed25519)
│   │   └── src/
│   │       ├── sha256.rs           # Pure-Rust FIPS 180-4 SHA-256
│   │       ├── wots.rs             # Hash-based WOTS+ Merkle Tree Post-Quantum signatures
│   │       ├── hybrid.rs           # Hybrid PQ + OpenSSL Ed25519 signing & verification
│   │       └── bin/rad_sign.rs     # `rad-sign` CLI (`keygen`, `sign`, `verify`)
│   └── rad-run/                    # Zero-dependency Rust Universal Sandboxed App Runtime
│       └── src/
│           ├── agent.rs            # AI-Agent native runtime, local AI probe & `.rad-agent.toml` auditor
│           ├── banner.rs           # Retro BBS ASCII block-art "PROJECT RAD" banner
│           ├── compat.rs           # Smart compatibility & Zero-Trust security profile engine
│           ├── crypto.rs           # Crypto-native vault posture & deterministic x402 payment policy guard
│           ├── ext.rs              # Signed `.rad-ext` extension manager (`list`, `verify`, `mount`)
│           ├── inspector.rs        # Binary parser (ELF, AppImage, PE, MSI, Mach-O, DMG, APK, IPA)
│           ├── landlock.rs         # Live Linux Landlock LSM, AppArmor/SELinux & Seccomp probe
│           ├── profiles.rs         # Isolated per-app Wine prefixes & extracted DMG .app scanner
│           ├── router.rs           # Host vs. target CPU & compatibility backend router
│           ├── sandbox.rs          # Zero-trust Bubblewrap (`bwrap`) & AI-Agent sandbox builder
│           ├── server.rs           # Loopback-only (`127.0.0.1`) Control Center UI + JSON API
│           ├── usb_wizard.rs       # Safe interactive USB setup wizard & built-in image writer
│           └── main.rs             # `rad-run` CLI (`inspect`, `run`, `ext`, `agent`, `crypto`, `usb-wizard`, `serve`, `ui`, `doctor`)
├── ui/
│   └── index.html                  # Zero-dependency glassmorphic Control Center & Universal Launcher
├── desktop/                        # "Double-Click Anything" XDG MIME & `binfmt_misc` integration
└── os-builder/                     # Tiny (< 1 GB) USB OS & signed `.rad-ext` image builder
    ├── build-ext.sh                # Zstd SquashFS + dm-verity + Hybrid PQ extension packer
    ├── build-usb-image.sh          # Local demo (`--local-demo`) & bootable GPT USB (`--alpine-usb`)
    └── configs/                    # `sshd_pq.conf`, `sysctl_hardened.conf`, `nftables_egress.conf`
```

---

## Quickstart

Build, test (19 unit tests), and run the end-to-end signed OS core pipeline locally on Linux:

```bash
# Run all unit tests (ELF, AppImage, PE, MSI, Mach-O, DMG, SHA-256, WOTS+ Merkle PQ)
cargo test

# Build release binaries (`rad-run` + `rad-sign`)
cargo build --release

# Audit host CPU, sandbox engine, image tools, and compatibility layers
./target/release/rad-run doctor

# Inspect any Linux ELF, Windows .exe/.msi, or macOS .dmg/Mach-O file
./target/release/rad-run inspect /bin/ls

# Dry-run the Zero-Trust Bubblewrap sandbox (or strict AI-Agent read-only workspace mode)
./target/release/rad-run run --dry-run /bin/ls -- -la /home/rad
./target/release/rad-run run --ai-agent --ro-workspace . --dry-run /bin/ls

# Generate Hybrid PQ keys, pack Zstd SquashFS + dm-verity core image, sign & verify
./os-builder/build-usb-image.sh --local-demo

# List & dry-run mount verified `.rad-ext` runtime bundles
./target/release/rad-run ext list
./target/release/rad-run ext mount os-builder/dist/keys os-builder/dist/rad-core-0.0.1-alpha.rad-ext /mnt/rad --dry-run

# Audit AI-Agent local runtimes & Crypto-Native / x402 spending guardrails
./target/release/rad-run agent doctor
./target/release/rad-run crypto status
./target/release/rad-run crypto x402-check --amount-cents 25 --allowlisted

# Launch the Cross-Platform (Win/Mac/Linux) GUI USB Flasher Wizard (pulls latest GitHub release & flashes USB)
./target/release/rad-flasher --dry-run

# Or build the bootable UEFI USB image locally & flash via terminal wizard
sudo ./os-builder/build-usb-image.sh --alpine-usb --arch x86_64
sudo ./target/release/rad-run usb-wizard

# Or preview the USB wizard safely without writing to any drive
./target/release/rad-run usb-wizard --dry-run

# Start the live loopback Control Center UI & JSON API (http://127.0.0.1:7420)
./target/release/rad-run serve

# Or open the static Control Center UI directly (`ui/index.html`)
./target/release/rad-run ui

# Install "Double-Click Anything" MIME desktop integration for your user
./desktop/install-desktop-integration.sh
```

---

## Security & Legal Notes

- **macOS Virtualization:** `rad-run` inspects `.dmg` images and routes compatible Mach-O binaries to **Darling**. Full macOS GUI virtualization is restricted by Apple's EULA to Apple-branded hardware.
- **Pre-Release Software:** Project Rad is currently `0.0.1-alpha` and under active development. See [ARCHITECTURE.md](ARCHITECTURE.md) and [ROADMAP.md](ROADMAP.md) for current implementation status.
