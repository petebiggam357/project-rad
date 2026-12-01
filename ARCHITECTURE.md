# Project Rad — Technical & Security Architecture

## 1. Mission & Design Principles

**Project Rad** is a compact, immutable, USB-bootable Linux-based operating system designed around four core pillars:

1. **Universal Binary Execution:** Run Linux binaries (ELF, AppImage, Flatpak), Windows binaries (`.exe`, `.msi`), and macOS bundles (`.dmg` / Mach-O via Darling/extractors) through one unified, zero-config runtime (`rad-run`).
2. **Multi-Hardware & Multi-CPU Portability:** Boot on `x86_64` PCs, Intel Macs, and `ARM64` hardware (including Apple Silicon via Asahi Linux kernels) with transparent cross-CPU translation (`Box64` / `FEX-Emu`).
3. **Post-Quantum & Anti-AI Defense-in-Depth:** NIST-standardized Hybrid Post-Quantum Cryptography (`ML-KEM`, `ML-DSA`, `SLH-DSA`) paired with `dm-verity` immutability, zero-trust per-app sandboxing, eBPF egress filtering, and disposable microVMs.
4. **Tiny USB-First Footprint:** Core OS image targets **~700 MB – 1.2 GB** (Zstd-compressed EROFS/SquashFS), with larger compatibility runtimes loaded on demand as signed `.rad-ext` extension images.

---

## 2. Layered System Architecture

```text
+-------------------------------------------------------------------+
|             Lightweight Wayland Shell & XDG Portals               |
+-------------------------------------------------------------------+
|               `rad-run` Universal App Runtime (Rust)              |
|  1. Inspect binary magic/headers (ELF / PE / MSI / Mach-O / DMG)  |
|  2. Verify SHA-256 + Hybrid PQ signature (Ed25519 + ML-DSA)       |
|  3. Route to Runner + Cross-CPU Translator if arch != host        |
|  4. Enforce Zero-Trust Sandbox (Bubblewrap + Landlock + seccomp)  |
+-------------+-----------------+-----------------+-----------------+
| Linux Apps  |  Windows Apps   |   macOS Apps    | High-Risk Mode  |
| Native /    | rad-win.ext     | rad-mac.ext     | rad-vm.ext      |
| AppImage    | Wine/Proton+DXVK| dmg/apfs+Darling| KVM MicroVM     |
+-------------+-----------------+-----------------+-----------------+
|      Cross-CPU Layer (`rad-xcpu.ext`: Box64 / FEX-Emu)            |
+-------------------------------------------------------------------+
|  Immutable Core (`dm-verity` EROFS) + Hardened Linux Kernel       |
|  Hybrid PQ TLS/SSH/Rosenpass | eBPF Egress Firewall | LUKS2 AES256|
+-------------------------------------------------------------------+
```

---

## 3. Binary Compatibility Matrix & Honest Limits

| Format | Detection Mechanism | Execution Backend | Notes & Current Limits |
| :--- | :--- | :--- | :--- |
| **Linux ELF** (`x86_64`, `ARM64`, `RISC-V`) | Magic `\x7FELF` + `e_machine` | Native (or Box64/FEX if arch mismatches) | 100% native performance on matching CPU. |
| **AppImage** | ELF + `AI\x02` header | Native FUSE/extract inside sandbox | Sandboxed home & network by default. |
| **Windows PE (`.exe`, `.dll`)** | `MZ` + `PE\0\0` + COFF Machine | `rad-win.ext` (Wine/Proton + DXVK/VKD3D) | ~85–95% compatibility. Kernel anti-cheat requires KVM VM fallback. |
| **Windows Installer (`.msi`)** | OLE2 Compound Binary (`D0 CF 11 E0`) | `rad-win.ext` (`msiexec` in isolated prefix) | Installed strictly into per-app prefix. |
| **macOS Mach-O / Fat Universal** | `FEEDFACE`, `FEEDFACF`, `CAFEBABE` | `rad-mac.ext` (Darling) | CLI tools work well; Cocoa/Metal GUI apps are experimental. |
| **macOS Disk Image (`.dmg`)** | UDIF `koly` trailer (last 512 bytes) | Extract (`7z`/`dmg2img`/`apfs-fuse`) -> inspect `.app` | Full GUI macOS virtualization is legally restricted by Apple EULA to Apple hardware. |
| **Android App (`.apk`)** | ZIP `PK\x03\x04` + `AndroidManifest.xml`/`classes.dex` | `rad-android.ext` (**Waydroid** LXC or **ATL** + microG) | **VM-free** (~90%+ compatibility) sharing the host Linux kernel + `libndk`/`libhoudini` for ARM64 on `x86_64`. |
| **iOS App (`.ipa`)** | ZIP `PK\x03\x04` + `Payload/` | `rad-ios.ext` (**touchHLE** / Darling) | **VM-free** high-level emulation works for legacy 32-bit UIKit/OpenGL ES apps; modern 64-bit UIKit/SwiftUI/Metal & FairPlay DRM apps remain experimental/limited. |

---

## 4. Post-Quantum & Anti-AI Security Model

### 4.1 Post-Quantum Cryptography (Hybrid Mode)
- **At Rest:** `LUKS2` with `AES-256-XTS` + `Argon2id` + TPM 2.0 / FIDO2 sealing.
- **In Transit:** System-wide Hybrid PQ TLS 1.3 (`X25519MLKEM768`), OpenSSH `mlkem768x25519-sha256`, and built-in **WireGuard + Rosenpass** PQ VPN.
- **Supply Chain & Extensions:** Every OS image and `.rad-ext` runtime is signed with **Hybrid Ed25519 + ML-DSA (FIPS 204)** and verified before mounting.

### 4.2 Defending Against AI-Driven Threats
- **Polymorphic / AI-Generated Malware:** Defeated structurally via read-only `dm-verity` root, Rust memory-safe runtime, and **deny-by-default Bubblewrap + Landlock + seccomp sandboxes** (no access to `$HOME`, credentials, or network unless explicitly granted).
- **AI Phishing & Social Engineering:** OS-integrated **FIDO2 / WebAuthn passkeys** + XDG Portals gating camera, mic, screen, and clipboard.
- **Prompt Injection & Rogue AI Agents:** Dedicated AI-agent sandbox profile with read-only mounts, domain allowlists, and human-in-the-loop approval for writes or outbound connections.
- **eBPF Egress Firewall:** Per-process outbound network blocking by default to halt C2 beacons and silent data exfiltration.

---

## 5. USB-First Storage Layout (Multi-Arch)

```text
GPT USB Key (>= 8 GB recommended)
├── Partition 1: EFI System Partition (FAT32, 256 MB)
│   ├── EFI/BOOT/BOOTX64.EFI   (x86_64 Signed Unified Kernel Image)
│   └── EFI/BOOT/BOOTAA64.EFI  (ARM64 Signed Unified Kernel Image)
├── Partition 2: RAD_CORE (Read-Only EROFS + dm-verity, ~800 MB)
│   └── Core OS, Wayland shell, `rad-run`, PQ crypto, eBPF firewall
└── Partition 3: RAD_DATA (Optional LUKS2 AES-256-XTS Persistence)
    ├── /extensions/           (Signed .rad-ext on-demand runtimes)
    ├── /sandboxes/            (Isolated per-app prefixes & state)
    └── /home/                 (Encrypted user data)
```

In **Amnesic Live Mode**, Partition 3 is never mounted and all runtime state stays in volatile RAM.
