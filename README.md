<p align="center">
  <img src="docs/banner.svg" alt="PROJECT RAD — Animated Retro BBS 3D Pixel-Graffiti Post-Quantum Portable OS" width="100%" />
</p>

<p align="center">
  <a href="ROADMAP.md"><img src="https://img.shields.io/badge/Version-0.0.1--alpha-22D3EE?style=for-the-badge" alt="Version 0.0.1-alpha" /></a>
  <a href="https://petebiggam357.github.io/project-rad/"><img src="https://img.shields.io/badge/Website-Live%20Demo-F472B6?style=for-the-badge" alt="Live Demo Website" /></a>
  <a href="https://github.com/petebiggam357/project-rad/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/petebiggam357/project-rad/ci.yml?style=for-the-badge&label=CI%20Multi-Arch" alt="GitHub Actions CI Status" /></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Platforms-x86__64%20%7C%20ARM64%20%7C%20RISC--V-6366F1?style=for-the-badge" alt="Platforms x86_64 ARM64 RISC-V" /></a>
  <a href="#threat-model-quantum--ai-attacks"><img src="https://img.shields.io/badge/Security-Hybrid%20PQ%20%2B%20Zero--Trust-E879F9?style=for-the-badge" alt="Hybrid Post-Quantum and Zero-Trust Security" /></a>
  <a href="#how-to-install--boot-project-rad"><img src="https://img.shields.io/badge/USB%20Core-%3C%201%20GB%20Live%20%2B%20LUKS2-34D399?style=for-the-badge" alt="Under 1 GB USB Bootable" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-FBBF24?style=for-the-badge" alt="MIT / Apache-2.0 License" /></a>
</p>

<p align="center">
  <strong>A compact, USB-bootable, post-quantum operating system that runs Linux, Windows (.exe/.msi), macOS (.dmg), Android (.apk), and iOS (.ipa) software inside zero-trust sandboxes — without a VM.</strong><br/>
  Zero-Dependency Rust Runtime • Multi-CPU Translation • Hybrid PQ (WOTS+ / Ed25519) • AI-Agent &amp; x402 Crypto Native
</p>

---

<p align="center">
  <a href="#live-boot--inspection-preview">Preview</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#threat-model-quantum--ai-attacks">Threat Model</a> •
  <a href="#cross-platform-compatibility-matrix">Compatibility</a> •
  <a href="#how-to-install--boot-project-rad">Install &amp; Boot</a> •
  <a href="#developer-quickstart">Developers</a> •
  <a href="ROADMAP.md">Roadmap</a>
</p>

---

## Live Boot & Inspection Preview

<p align="center">
  <img src="docs/demo.svg" alt="Project RAD Terminal Boot Animation and Binary Inspection Preview" width="92%" />
</p>

<details>
<summary><strong>View Retro 90s BBS ANSI Terminal Logo</strong> (rendered natively on terminal boot &amp; <code>rad-run boot-splash</code>)</summary>

```ansi
[1;36m░░▒▒▓▓████████████████████████████████████████████████████████████████████████████████▓▓▒▒░░[0m
[1;96m██████╗ ██████╗  ██████╗      ██╗███████╗ ██████╗████████╗    ██████╗  █████╗ ██████╗ [0m
[1;36m██╔══██╗██╔══██╗██╔═══██╗     ██║██╔════╝██╔════╝╚══██╔══╝    ██╔══██╗██╔══██╗██╔══██╗[0m
[1;94m██████╔╝██████╔╝██║   ██║     ██║█████╗  ██║        ██║       ██████╔╝███████║██║  ██║[0m
[1;95m██╔═══╝ ██╔══██╗██║   ██║██   ██║██╔══╝  ██║        ██║       ██╔══██╗██╔══██║██║  ██║[0m
[1;35m██║     ██║  ██║╚██████╔╝╚█████╔╝███████╗╚██████╗   ██║       ██║  ██║██║  ██║██████╔╝[0m
[1;93m╚═╝     ╚═╝  ╚═╝ ╚═════╝  ╚════╝ ╚══════╝ ╚═════╝   ╚═╝       ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ [0m
[1;36m░░▒▒▓▓[1;97m   [ v0.0.1-alpha ]   POST-QUANTUM • ZERO-TRUST • AI & CRYPTO USB OS   [1;36m▓▓▒▒░░[0m
```

</details>

---

## Architecture

Instead of bloating the OS to 5–10 GB, **Project RAD** boots an immutable **< 1 GB** Zstd SquashFS + `dm-verity` core from any USB stick or SSD, and mounts **Hybrid Post-Quantum signed `.rad-ext` compatibility runtimes** on demand:

```mermaid
flowchart TD
    A["Any File: ELF • .AppImage • .exe • .msi • .dmg • .apk • .ipa"] --> B["rad-run Binary Inspector (Rust)"]
    B --> C{"Hybrid PQ Verification<br/>WOTS+-SHA256 + Ed25519"}
    C -- "Tampered / Invalid" --> X["BLOCKED (Zero-Trust Policy)"]
    C -- "Verified" --> D["Zero-Trust Sandbox<br/>Bubblewrap + Landlock + Network DENY"]
    D --> E1["Linux Native<br/>(Core OS)"]
    D --> E2["Windows (.exe/.msi)<br/>rad-win.ext (Wine/Proton + DXVK)"]
    D --> E3["Android (.apk)<br/>rad-android.ext (Waydroid / ATL)"]
    D --> E4["macOS / iOS (.dmg/.ipa)<br/>rad-mac.ext / rad-ios.ext"]
    D --> E5["AI-Agent & Crypto<br/>Local Ollama + x402 Vault Guard"]
    E1 & E2 & E3 & E4 --> F["Cross-CPU Layer if Arch Differs<br/>rad-xcpu.ext (Box64 / FEX-Emu)"]
    F --> G["Immutable < 1 GB USB Core<br/>dm-verity • LUKS2 AES-256-XTS • Hybrid PQ TLS/SSH"]
```

---

## Threat Model: Quantum & AI Attacks

| Real-World Threat | Why Standard OSes Fail | Project RAD Structural Defense |
| :--- | :--- | :--- |
| **Quantum "Harvest Now, Decrypt Later"** | Classical RSA/ECDSA/ECDH keys can be retroactively broken by Shor's algorithm. | **Hybrid Post-Quantum** everywhere: `WOTS+-SHA256-MERKLE16` + `Ed25519` image signing (`rad-sign`), `mlkem768x25519-sha256` SSH/TLS, and `LUKS2 AES-256-XTS`. |
| **AI-Generated / Polymorphic Malware** | Signature-based antivirus cannot detect newly mutated AI payloads. | **Containment over signatures:** Read-only `dm-verity` root, Landlock LSM, Bubblewrap `--unshare-all` (network denied by default, host `$HOME` hidden), and `nftables` egress firewall. |
| **Prompt-Injected AI Agents & Wallet Drainers** | Agents and browser extensions share `$HOME`, `~/.ssh`, and hot wallet keys. | **OS-enforced boundary outside the LLM:** Read-only `/workspace`, OS-isolated hardware crypto vault (Ledger/Trezor/FIDO2), and deterministic **x402** per-tx/daily spend caps (`rad-run crypto`). |
| **Untrusted Host Hardware / Forensics** | Installing an OS leaves persistent traces on host drives. | **Amnesic Live RAM Mode** boots directly from USB into RAM with zero host disk writes — or switch to **LUKS2 AES-256** encrypted persistence on the same USB key. |

---

## Cross-Platform Compatibility Matrix

| Target Platform | Mode | Status | On-Demand Runtime |
| :--- | :--- | :--- | :--- |
| **Linux** (`ELF`, `AppImage`, scripts) | Native | ✅ **Native (100%)** | Built into Core (`< 1 GB`) |
| **Windows** (`.exe`, `.msi`) | VM-Free | ⚡ **High (~85–95%)** | `rad-win.ext` (Wine/Proton + DXVK/VKD3D in isolated prefix) |
| **Android** (`.apk`) | VM-Free | ⚡ **High (~90%+)** | `rad-android.ext` (Waydroid LXC / ATL + microG + `libndk`) |
| **macOS** (`.dmg`, `Mach-O`, Fat) | VM-Free | 🧪 **Partial (CLI+)** | `rad-mac.ext` (`7z`/`apfs-fuse` unpack + Darling) |
| **iOS** (`.ipa`) | VM-Free | 🧪 **Experimental** | `rad-ios.ext` (`touchHLE` 32-bit UIKit + Darling) |
| **Multi-CPU** (`x86_64`, `ARM64`, `RISC-V`) | Transparent | ⚡ **Supported** | `rad-xcpu.ext` (`Box64` / `FEX-Emu` / `qemu-user`) |
| **AI-Agents & Crypto** (`Ollama`, `x402`) | Native | 🛡️ **Enforced** | Built into Core (`rad-run agent`, 1-Click Docker Ollama Copilot, `rad-run crypto`) |

---

## How to Install & Boot Project RAD

### Option A: Test in VirtualBox (No USB Stick Needed — `.vdi`)
1. Download **`project-rad-0.0.1-alpha-x86_64.vdi`** from the [Releases](https://github.com/petebiggam357/project-rad/releases) page.
2. Open **VirtualBox** and click **New**.
3. Set **Name:** `Project RAD OS`, **Type:** `Linux`, **Version:** `Debian (64-bit)` → **Next**.
4. Set **Memory:** `2048 MB`, **Processors:** `2`, and **check `Enable EFI (special OSes only)`** *(required for UEFI boot)* → **Next**.
5. Select **`Use an Existing Virtual Hard Disk File`**, click the **folder icon** → **Add** → pick `project-rad-0.0.1-alpha-x86_64.vdi` → **Choose** → **Finish**.
6. Click **Start** — boots automatically into the **Flagship Obsidian + Synthwave Wayland Desktop** (user `rad`, password `rad`, with a first-boot password & encryption wizard), featuring **Brave Browser** (default browser with Retro theme), **`💎 RAD Vault ATM`** (`/wallet` — interactive pixel-art Crypto ATM with real `secp256k1`/`Ed25519` key derivation, offline transaction/payload signing, Ledger/Trezor/YubiKey HID detection, 30s clipboard auto-wipe guard, `AES-256-CBC + PBKDF2-600k + HKDF-HMAC-SHA256`, Proof of Encryption strip, live RPC balances & native DEX rails), **`🛡️ RAD Security Suite`** (`/security` — Live Proof of Encryption, Offline AI Security Analyst, Landlock LSM ABI enforcement & 1-click Install/Launch/Uninstall for ClamTk, OpenSnitch, Safing Portmaster, KeePassXC, rkhunter, BleachBit, Wireshark, Nmap, Lynis, MAT2, YARA, WireGuard/Tor, Hybrid PQ), **`🛡️ RAD Sandbox Gate`** (`/gate` — GUI inspect-and-confirm prompt for double-clicking `.exe`, `.apk`, `.dmg`, `AppImage`, ELF files), **`🕹️ RAD Game Room`** (`/gameroom`), **`🃏 RAD Solitaire`** (`/solitaire`), **`🎵 FlowAmp Music Player`** ([`petebiggam357/flowamp`](https://github.com/petebiggam357/flowamp)), **`📡 Retro BBS Dialer`** (`/bbs`), **`⚙️ Desktop Settings`** (`/settings`), clickable Waybar Wi-Fi (`nmtui`) & PipeWire Volume (`wpctl`) controls, `mako` notifications, screenshots (`Print` / `Shift+Print`), and **`Tubular` Power Terminal**!

**Dual-First Desktop & Terminal Shortcuts:**
- `Right-Click Desktop` → Context Menu (**🖼️ Background**, **🖥️ Display & Resolution**, **🔋 Power & Sleep**, **⚙️ Desktop Settings**, **🎵 FlowAmp**, **🃏 Solitaire**, **📡 Retro BBS**, **📸 Screenshot**, Apps)
- `Super + Enter` → Instant `Tubular` Power Terminal (`104×32`) | `Super + Space` → Top-Left Neon Glass App Menu (`fuzzel`) | `Super + E` → File Manager (`pcmanfm`)
- `Print` / `Shift + Print` → Full / Region Screenshot (auto-copied to Wayland clipboard) | `Super + Left / Right / Up` → Window Snapping & Maximize | `Alt + Tab` → Switch Windows | `Ctrl + Alt + F2` → Raw TTY Console (or pick **Amnesic Live RAM Mode** / **Terminal-Only Mode** in GRUB)

> **Shortcut (1-command auto-setup):** If you cloned this repo and have VirtualBox installed, run `./os-builder/build-vbox.sh --create-vm` to create and attach the UEFI VM automatically.

---

### Option B: Flash a Bootable USB Key with **USB RADIZER** (Windows, macOS, or Linux)

**USB RADIZER (`rad-flasher`)** is a single **601 KB** 80s Outrun retro-neon cross-platform GUI wizard that pulls the latest Project RAD release directly from GitHub, verifies its SHA-256 digest, and flashes it safely to any removable USB key (internal drives are automatically hidden).

1. Download **`usb-radizer`** (`usb-radizer-windows-x86_64.exe` or `usb-radizer-linux-x86_64`) from [Releases](https://github.com/petebiggam357/project-rad/releases) and launch it (auto-opens the 3-step Outrun GUI Wizard in your browser):
   ```bash
   ./usb-radizer-linux-x86_64
   # Safe preview mode (no disk writes):
   ./usb-radizer-linux-x86_64 --dry-run
   ```
2. Click **Pull Latest GitHub Release** (select `project-rad-0.0.1-alpha-x86_64.img`) and choose your removable USB stick.
3. Type **`FLASH`** to verify SHA-256 and write — then reboot any PC or Mac into the **Project RAD** 3-mode UEFI boot menu (**Amnesic Live RAM**, **Encrypted LUKS2 Persistence**, or **SSD Installer**).

---

### Option C: Install `rad-run` on Your Existing Linux Desktop

Run `.exe`, `.msi`, `.dmg`, `.apk`, `.ipa`, and Linux apps inside Zero-Trust sandboxes right on your current Linux machine:

```bash
cargo build --release --workspace
./desktop/install-desktop-integration.sh   # Installs `rad-run`, `rad-sign` + double-click MIME handlers
rad-run serve                              # Opens the live Control Center UI at http://127.0.0.1:7420
```

---

## Developer Quickstart

Zero external crates — builds offline in under 1 second and runs **29 unit tests** across all three workspace crates:

```bash
# 1. Run all 29 workspace tests (binary parsers, SHA-256, RIPEMD-160, Keccak-256, EIP-55, Bech32, WOTS+ PQ, 7-chain AES-256 vault, encryption proof, desktop settings, x402 hash-chain, USB drive filters)
cargo test --workspace

# 2. Build release binaries (`rad-run`, `rad-sign`, `rad-flasher`)
cargo build --release --workspace

# 3. Watch the retro ANSI BBS boot animation & audit encryption / host posture
./target/release/rad-run boot-splash
./target/release/rad-run doctor
./target/release/rad-run encryption-audit

# 4. Launch the live loopback Control Center UI (http://127.0.0.1:7420)
./target/release/rad-run serve

# 5. Build & verify a signed Zstd SquashFS + dm-verity core image offline
./os-builder/build-usb-image.sh --local-demo

# 6. Build the full < 1 GB UEFI bootable USB image (requires sudo + internet)
sudo ./os-builder/build-usb-image.sh --alpine-usb --arch x86_64

# 7. Test in VirtualBox (.vdi) or UEFI QEMU before flashing a USB stick
./os-builder/build-vbox.sh --create-vm
./os-builder/test-qemu.sh
```

---

<details>
<summary><strong>Repository Structure</strong> (click to expand)</summary>

```text
Project Rad/
├── ARCHITECTURE.md                 # Full technical, multi-CPU, PQC & anti-AI security specification
├── ROADMAP.md                      # Phased milestones (Phase 1 -> Phase 4)
├── .github/workflows/ci.yml        # Multi-arch CI (x86_64, ARM64, Windows, macOS, Linux)
├── docs/
│   ├── banner.svg                  # Animated pixel-perfect 3D slanted graffiti hero banner
│   └── demo.svg                    # Animated retro terminal boot & inspect demo
├── crates/
│   ├── rad-flasher/                # Cross-Platform (Win/Mac/Linux) GUI USB Flasher & GitHub Release Puller
│   │   └── src/
│   │       ├── drives.rs           # Safe removable-USB detection (lsblk, diskutil, PowerShell Get-Disk)
│   │       ├── github.rs           # Latest GitHub Release fetcher & asset downloader
│   │       ├── writer.rs           # Cross-platform SHA-256 verified USB image writer
│   │       ├── wizard_ui.html      # Embedded 3-step BBS GUI Wizard
│   │       └── main.rs             # `rad-flasher` loopback GUI launcher
│   ├── rad-pq/                     # Zero-dependency SHA-256 + Hybrid PQ (WOTS+ Merkle + Ed25519)
│   │   └── src/
│   │       ├── sha256.rs           # Pure-Rust FIPS 180-4 SHA-256
│   │       ├── wots.rs             # Hash-based WOTS+ Merkle Tree Post-Quantum signatures
│   │       ├── hybrid.rs           # Hybrid PQ + OpenSSL Ed25519 signing & verification
│   │       └── bin/rad_sign.rs     # `rad-sign` CLI (`keygen`, `sign`, `verify`)
│   └── rad-run/                    # Zero-dependency Rust Universal Sandboxed App Runtime
│       └── src/
│           ├── agent.rs            # AI-Agent native runtime, local Ollama runner & `.rad-agent.toml` auditor
│           ├── banner.rs           # Retro 3D ANSI Shadow logo & animated `boot-splash`
│           ├── compat.rs           # Smart compatibility & Zero-Trust security profile engine
│           ├── crypto.rs           # Crypto-native vault posture & deterministic x402 payment policy guard
│           ├── ext.rs              # Signed `.rad-ext` extension manager (`list`, `verify`, `mount`)
│           ├── inspector.rs        # Binary parser (ELF, AppImage, PE, MSI, Mach-O, DMG, APK, IPA)
│           ├── landlock.rs         # Live Linux Landlock LSM, AppArmor/SELinux & Seccomp probe
│           ├── profiles.rs         # Isolated per-app Wine prefixes & extracted DMG .app scanner
│           ├── router.rs           # Host vs. target CPU & compatibility backend router
│           ├── sandbox.rs          # Zero-trust Bubblewrap (`bwrap`) & AI-Agent sandbox builder
│           ├── server.rs           # Loopback-only (`127.0.0.1`) Control Center UI + JSON API
│           ├── usb_wizard.rs       # Safe interactive terminal USB setup wizard
│           └── main.rs             # `rad-run` CLI entrypoint
├── ui/
│   ├── index.html                  # Zero-dependency glassmorphic Control Center & Universal Launcher
│   ├── wallet.html                 # 7-Chain RAD Vault ATM interactive GUI
│   ├── security.html               # Post-Quantum, Proof of Encryption & Security Suite GUI
│   ├── gameroom.html               # 1980s Retro CRT Arcade & ROM Folder Scanner
│   ├── solitaire.html              # Built-in Klondike Solitaire Card Game
│   ├── bbs.html                    # Retro BBS Dialer (Terminal Telnet/SSH + Web fTelnet Portals)
│   ├── gate.html                   # GUI Zero-Trust Sandbox Gate ("Double-Click Anything")
│   └── settings.html               # Wallpaper, Display Resolution & Power/Sleep GUI
├── desktop/                        # "Double-Click Anything" XDG MIME & `binfmt_misc` integration
└── os-builder/                     # Tiny (< 1 GB) UEFI USB OS & signed `.rad-ext` image builder
    ├── build-ext.sh                # Zstd SquashFS + dm-verity + Hybrid PQ extension packer
    ├── build-usb-image.sh          # Local demo (`--local-demo`) & bootable GPT USB (`--alpine-usb`)
    ├── build-vbox.sh               # VirtualBox `.vdi` converter & 1-click UEFI VM creator (`--create-vm`)
    ├── test-qemu.sh                # 1-command UEFI QEMU live boot tester
    └── configs/                    # `sshd_pq.conf`, `sysctl_hardened.conf`, `nftables_egress.conf`
```

</details>

<details>
<summary><strong>Complete CLI Reference</strong> (<code>rad-run</code>, <code>rad-sign</code>, <code>rad-flasher</code>)</summary>

| Command | Description |
| :--- | :--- |
| `rad-run boot-splash [--fast]` | Play the retro 3D ANSI BBS boot animation sequence |
| `rad-run doctor` | Audit host CPU, Landlock LSM, AppArmor/SELinux, Seccomp, and installed runtimes |
| `rad-run inspect <file>` | Inspect ELF, AppImage, `.exe`, `.msi`, `.dmg`, Mach-O, `.apk`, or `.ipa` + SHA-256 + route |
| `rad-run run [opts] <file>` | Run inside Zero-Trust Bubblewrap sandbox (`--allow-net`, `--persistent`, `--ai-agent`, `--ro-workspace`, `--verify-key`, `--dry-run`) |
| `rad-run ext <list\|verify\|mount>` | List, Hybrid-PQ verify, and mount signed `.rad-ext` SquashFS + `dm-verity` extensions |
| `rad-run agent <doctor\|init\|policy-check\|run>` | Audit local Ollama/GPU, scaffold/check `.rad-agent.toml`, and run local-first AI agents |
| `rad-run crypto <status\|x402-check>` | Audit TPM 2.0 / USB HID signers and evaluate deterministic x402 spending caps |
| `rad-run serve [--port 7420]` | Start live loopback Control Center UI & CSRF-protected JSON API |
| `rad-run usb-wizard [--dry-run]` | Terminal USB setup wizard & safe image writer |
| `rad-sign <keygen\|sign\|verify>` | Generate Hybrid `WOTS+ / Ed25519` keys, sign `.rad-ext` bundles, and verify `.radsig` |
| `rad-flasher [--repo owner/repo] [--dry-run]` | Cross-platform (Win/Mac/Linux) GUI USB Flasher & GitHub Release puller |

</details>

<details>
<summary><strong>Hardware & Legal Notes</strong></summary>

- **Supported Hardware:** `x86_64` PCs & Intel Macs (`BOOTX64.EFI`), `ARM64` PCs/SBCs & Apple Silicon Macs (`BOOTAA64.EFI` + Asahi Linux kernel path), and `RISC-V` binary inspection/routing.
- **macOS / iOS Legal Note:** `rad-run` inspects `.dmg`/`.ipa` bundles and routes compatible binaries to **Darling** / **touchHLE** without a VM. Full macOS GUI virtualization is restricted by Apple's EULA to Apple-branded hardware.
- **Pre-Release Software:** Project RAD is `0.0.1-alpha` and under active development. See [ARCHITECTURE.md](ARCHITECTURE.md) and [ROADMAP.md](ROADMAP.md) for current implementation status.

</details>
