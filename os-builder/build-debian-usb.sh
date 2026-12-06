#!/usr/bin/env bash
# Project RAD OS — Debian 12 (Bookworm) Minimal + COSMIC-Style Dual-First Wayland Desktop Builder
#
# Builds a bootable UEFI GPT USB `.img` (ready for real PCs, Intel Macs, VirtualBox, and QEMU)
# featuring:
#   - Debian 12 (Bookworm) native glibc base (full Wine, Waydroid, Flatpak, GPU driver ecosystem)
#   - COSMIC-inspired Wayland Desktop (`labwc` + `waybar` + `fuzzel` + `pcmanfm` + Control Center UI)
#   - First-class Power-Terminal (`foot` on Super+Enter, raw TTY2 on Ctrl+Alt+F2, GRUB CLI-Only mode)
#   - Zero-Trust Bubblewrap, Landlock, nftables egress firewall, Hybrid PQ `rad-run` & `rad-sign`
#
# Usage:
#   sudo ./os-builder/build-debian-usb.sh [--arch x86_64] [--profile full|core]

set -euo pipefail

ARCH="x86_64"
PROFILE="full"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:-x86_64}"
      shift 2
      ;;
    --profile)
      PROFILE="${2:-full}"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done

if [[ "$EUID" -ne 0 ]]; then
  echo "error: build-debian-usb.sh requires root (sudo) for debootstrap, chroot, and loop mounting."
  exit 1
fi

for cmd in debootstrap parted mkfs.vfat mkfs.ext4 losetup chroot; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required host tool '${cmd}' is not installed (install via: sudo apt install debootstrap parted dosfstools e2fsprogs)."
    exit 1
  fi
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/os-builder/dist"
KEY_DIR="${DIST_DIR}/keys"
ROOTFS_DIR="${DIST_DIR}/debian-rootfs-${ARCH}"
USB_IMG="${DIST_DIR}/project-rad-0.0.1-alpha-${ARCH}.img"
DEB_ARCH="amd64"
EFI_BIN="BOOTX64.EFI"
GRUB_FMT="x86_64-efi"

mkdir -p "$DIST_DIR"

echo "======================================================================"
echo "  Project RAD OS — Debian 12 + COSMIC-Style Wayland Desktop Builder"
echo "======================================================================"

if [[ ! -x "${ROOT_DIR}/target/release/rad-run" || ! -x "${ROOT_DIR}/target/release/rad-sign" ]]; then
  (cd "$ROOT_DIR" && cargo build --release)
fi

if [[ ! -f "${KEY_DIR}/rad.pq.key" ]]; then
  "${ROOT_DIR}/target/release/rad-sign" keygen "$KEY_DIR"
fi

echo "[1/6] Bootstrapping minimal Debian 13 (trixie) rootfs..."
rm -rf "$ROOTFS_DIR"
debootstrap --variant=minbase --arch="$DEB_ARCH" trixie "$ROOTFS_DIR" http://deb.debian.org/debian

# Configure apt sources (main + non-free-firmware for real laptop/Mac Wi-Fi & GPU firmware)
cat > "${ROOTFS_DIR}/etc/apt/sources.list" <<'EOF'
deb http://deb.debian.org/debian trixie main contrib non-free-firmware
deb http://deb.debian.org/debian trixie-updates main contrib non-free-firmware
deb http://security.debian.org/debian-security trixie-security main contrib non-free-firmware
EOF

mount --bind /dev "${ROOTFS_DIR}/dev"
mount --bind /proc "${ROOTFS_DIR}/proc"
mount --bind /sys "${ROOTFS_DIR}/sys"
LOOP_DEV=""
cleanup() {
  umount "${DIST_DIR}/mnt-efi" 2>/dev/null || true
  umount "${DIST_DIR}/mnt-root" 2>/dev/null || true
  if [[ -n "$LOOP_DEV" ]]; then
    losetup -d "$LOOP_DEV" 2>/dev/null || true
  fi
  umount "${ROOTFS_DIR}/sys" 2>/dev/null || true
  umount "${ROOTFS_DIR}/proc" 2>/dev/null || true
  umount "${ROOTFS_DIR}/dev" 2>/dev/null || true
}
trap cleanup EXIT

echo "[2/6] Installing Linux kernel, Brave Browser, Wayland Desktop & Post-Quantum Security Suite..."
DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get update
DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends \
  linux-image-amd64 systemd-sysv libpam-systemd dbus udev initramfs-tools \
  grub-efi-amd64-bin grub2-common dosfstools e2fsprogs \
  network-manager ca-certificates curl gnupg sudo bash-completion \
  bubblewrap nftables openssh-server cryptsetup-bin squashfs-tools \
  labwc waybar fuzzel foot pcmanfm swaybg swayidle swaylock wlr-randr papirus-icon-theme \
  libgl1-mesa-dri mesa-vulkan-drivers fonts-dejavu-core fonts-noto-color-emoji librsvg2-bin xwayland \
  clamav clamtk keepassxc rkhunter bleachbit wireguard-tools tor torsocks libhidapi-hidraw0

# Optional OpenSnitch anti-spyware / AI egress firewall & wlopm Wayland DPMS control (install if present in Debian Trixie)
DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends opensnitch python3-opensnitch-ui || true
DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends wlopm || true
# Wayland desktop notifications, screenshots, clipboard guard & audio mixer
DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends mako-notifier libnotify-bin grim slurp wl-clipboard alsa-utils pipewire-audio wireplumber || true
# Retro BBS terminal dialer tools (Telnet, Netcat & CP437 ANSI art translator)
DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends inetutils-telnet netcat-openbsd luit || true

if [[ "$PROFILE" == "full" ]]; then
  # Optional Safing Portmaster privacy firewall & encrypted DNS (disabled at boot by default to avoid OpenSnitch nfqueue conflict; auto-starts on launch)
  DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends libnetfilter-queue1 || true
  if curl -fsSL "https://updates.safing.io/latest/linux_amd64/packages/portmaster-installer.deb" -o "${ROOTFS_DIR}/tmp/portmaster-installer.deb"; then
    DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y /tmp/portmaster-installer.deb || true
    rm -f "${ROOTFS_DIR}/tmp/portmaster-installer.deb"
    chroot "$ROOTFS_DIR" systemctl disable portmaster 2>/dev/null || true
  fi
  # Packet capture, network/hardening audit, metadata anonymiser & YARA malware rules (allow non-root capture via wireshark group)
  echo "wireshark-common wireshark-common/install-setuid boolean true" | chroot "$ROOTFS_DIR" debconf-set-selections 2>/dev/null || true
  DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends wireshark tshark nmap lynis mat2 yara || true
fi

# Install official Brave Browser from Brave's signed Debian APT repository
curl -fsSL https://brave-browser-apt-release.s3.brave.com/brave-browser-archive-keyring.gpg \
  -o "${ROOTFS_DIR}/usr/share/keyrings/brave-browser-archive-keyring.gpg"
echo "deb [signed-by=/usr/share/keyrings/brave-browser-archive-keyring.gpg] https://brave-browser-apt-release.s3.brave.com/ stable main" \
  > "${ROOTFS_DIR}/etc/apt/sources.list.d/brave-browser-release.list"
DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get update
DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends brave-browser
# Make Brave Browser the OS-wide default browser
chroot "$ROOTFS_DIR" update-alternatives --set x-www-browser /usr/bin/brave-browser-stable 2>/dev/null || true

if [[ "$PROFILE" == "full" ]]; then
  # Install RetroArch & open-source libretro cores for Game Room (optional cores won't fail build)
  DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends retroarch || true
  DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends \
    libretro-nestopia libretro-snes9x libretro-mgba libretro-genesisplusgx libretro-mupen64plus-next || true

  # Pre-install Docker engine for 1-Click Docker Ollama Copilot (optional)
  DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y --no-install-recommends docker.io || true

  # Pre-install FlowAmp Music Player (.deb from https://github.com/petebiggam357/flowamp)
  if curl -fsSL "https://github.com/petebiggam357/flowamp/releases/download/v0.0.1-alpha/FlowAmp-0.0.1-alpha-linux-x64.deb" -o "${ROOTFS_DIR}/tmp/flowamp.deb"; then
    DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" apt-get install -y /tmp/flowamp.deb || true
    rm -f "${ROOTFS_DIR}/tmp/flowamp.deb"
  fi
fi

echo "[3/6] Installing Project RAD runtime, Wallet & Security GUIs, Brave policy, Wallpaper & user 'rad'..."
mkdir -p \
  "${ROOTFS_DIR}/usr/bin" \
  "${ROOTFS_DIR}/usr/share/project-rad/ui" \
  "${ROOTFS_DIR}/etc/brave/policies/managed" \
  "${ROOTFS_DIR}/etc/project-rad/keys" \
  "${ROOTFS_DIR}/etc/project-rad/extensions" \
  "${ROOTFS_DIR}/etc/xdg/labwc" \
  "${ROOTFS_DIR}/etc/xdg/waybar" \
  "${ROOTFS_DIR}/etc/xdg/fuzzel" \
  "${ROOTFS_DIR}/etc/xdg/foot" \
  "${ROOTFS_DIR}/etc/xdg/mako" \
  "${ROOTFS_DIR}/etc/ssh/sshd_config.d" \
  "${ROOTFS_DIR}/etc/sysctl.d" \
  "${ROOTFS_DIR}/etc/nftables.d" \
  "${ROOTFS_DIR}/etc/binfmt.d"

cp "${ROOT_DIR}/target/release/rad-run" "${ROOTFS_DIR}/usr/bin/rad-run"
ln -sf /usr/bin/rad-run "${ROOTFS_DIR}/usr/bin/rad"
cp "${ROOT_DIR}/target/release/rad-sign" "${ROOTFS_DIR}/usr/bin/rad-sign"
cp "${ROOT_DIR}/ui/index.html" "${ROOTFS_DIR}/usr/share/project-rad/ui/index.html"
cp "${ROOT_DIR}/ui/wallet.html" "${ROOTFS_DIR}/usr/share/project-rad/ui/wallet.html"
cp "${ROOT_DIR}/ui/wallet-atm-bg.jpg" "${ROOTFS_DIR}/usr/share/project-rad/ui/wallet-atm-bg.jpg"
cp "${ROOT_DIR}/ui/security.html" "${ROOTFS_DIR}/usr/share/project-rad/ui/security.html"
cp "${ROOT_DIR}/ui/gameroom.html" "${ROOTFS_DIR}/usr/share/project-rad/ui/gameroom.html"
cp "${ROOT_DIR}/ui/gameroom-bg.jpg" "${ROOTFS_DIR}/usr/share/project-rad/ui/gameroom-bg.jpg"
cp "${ROOT_DIR}/ui/settings.html" "${ROOTFS_DIR}/usr/share/project-rad/ui/settings.html"
cp "${ROOT_DIR}/ui/solitaire.html" "${ROOTFS_DIR}/usr/share/project-rad/ui/solitaire.html"
cp "${ROOT_DIR}/ui/bbs.html" "${ROOTFS_DIR}/usr/share/project-rad/ui/bbs.html"
cp "${ROOT_DIR}/ui/gate.html" "${ROOTFS_DIR}/usr/share/project-rad/ui/gate.html"
mkdir -p "${ROOTFS_DIR}/usr/share/project-rad/ui/wallpapers"
cp "${ROOT_DIR}/ui/wallpapers/"*.jpg "${ROOTFS_DIR}/usr/share/project-rad/ui/wallpapers/"
cp "${ROOT_DIR}/os-builder/configs/rad-brave-policy.json" "${ROOTFS_DIR}/etc/brave/policies/managed/rad-policy.json"
cp "${KEY_DIR}/rad.pq.pub" "${ROOTFS_DIR}/etc/project-rad/keys/rad.pq.pub"
[[ -f "${KEY_DIR}/rad.ed25519.pub" ]] && cp "${KEY_DIR}/rad.ed25519.pub" "${ROOTFS_DIR}/etc/project-rad/keys/rad.ed25519.pub"

cp "${ROOT_DIR}/os-builder/configs/sshd_pq.conf" "${ROOTFS_DIR}/etc/ssh/sshd_config.d/99-rad-pq.conf"
cp "${ROOT_DIR}/os-builder/configs/sysctl_hardened.conf" "${ROOTFS_DIR}/etc/sysctl.d/99-rad-hardened.conf"
cp "${ROOT_DIR}/os-builder/configs/nftables_egress.conf" "${ROOTFS_DIR}/etc/nftables.d/99-rad-egress.conf"
cp "${ROOT_DIR}/desktop/rad-binfmt.conf" "${ROOTFS_DIR}/etc/binfmt.d/99-rad-run.conf"

cp "${ROOT_DIR}/os-builder/desktop-session/autostart" "${ROOTFS_DIR}/etc/xdg/labwc/autostart"
cp "${ROOT_DIR}/os-builder/desktop-session/rc.xml" "${ROOTFS_DIR}/etc/xdg/labwc/rc.xml"
cp "${ROOT_DIR}/os-builder/desktop-session/menu.xml" "${ROOTFS_DIR}/etc/xdg/labwc/menu.xml"
cp "${ROOT_DIR}/os-builder/desktop-session/themerc" "${ROOTFS_DIR}/etc/xdg/labwc/themerc"
mkdir -p "${ROOTFS_DIR}/usr/share/themes/ProjectRAD/openbox-3"
cp "${ROOT_DIR}/os-builder/desktop-session/themerc" "${ROOTFS_DIR}/usr/share/themes/ProjectRAD/openbox-3/themerc"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-desktop-ctl" "${ROOTFS_DIR}/usr/bin/rad-desktop-ctl"
chmod +x "${ROOTFS_DIR}/usr/bin/rad-desktop-ctl"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-bbs-dial" "${ROOTFS_DIR}/usr/bin/rad-bbs-dial"
chmod +x "${ROOTFS_DIR}/usr/bin/rad-bbs-dial"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-flowamp" "${ROOTFS_DIR}/usr/bin/rad-flowamp"
chmod +x "${ROOTFS_DIR}/usr/bin/rad-flowamp"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-first-boot" "${ROOTFS_DIR}/usr/bin/rad-first-boot"
chmod +x "${ROOTFS_DIR}/usr/bin/rad-first-boot"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-screenshot" "${ROOTFS_DIR}/usr/bin/rad-screenshot"
chmod +x "${ROOTFS_DIR}/usr/bin/rad-screenshot"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-clip-guard" "${ROOTFS_DIR}/usr/bin/rad-clip-guard"
chmod +x "${ROOTFS_DIR}/usr/bin/rad-clip-guard"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-gate" "${ROOTFS_DIR}/usr/bin/rad-gate"
chmod +x "${ROOTFS_DIR}/usr/bin/rad-gate"
cp "${ROOT_DIR}/os-builder/desktop-session/mako.conf" "${ROOTFS_DIR}/etc/xdg/mako/config"
cp "${ROOT_DIR}/os-builder/desktop-session/waybar-config.json" "${ROOTFS_DIR}/etc/xdg/waybar/config.jsonc"
cp "${ROOT_DIR}/os-builder/desktop-session/waybar-style.css" "${ROOTFS_DIR}/etc/xdg/waybar/style.css"
cp "${ROOT_DIR}/os-builder/desktop-session/fuzzel.ini" "${ROOTFS_DIR}/etc/xdg/fuzzel/fuzzel.ini"
cp "${ROOT_DIR}/os-builder/desktop-session/foot.ini" "${ROOTFS_DIR}/etc/xdg/foot/foot.ini"
cat > "${ROOTFS_DIR}/usr/bin/tubular" <<'EOF'
#!/bin/sh
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
exec /usr/bin/foot --title="Tubular" -c /etc/xdg/foot/foot.ini "$@"
EOF
chmod +x "${ROOTFS_DIR}/usr/bin/tubular"

# Bulletproof Wayland + VirtualBox/VM Brave Browser wrapper (fixes silent exit on Wayland/pixman VMs)
cat > "${ROOTFS_DIR}/usr/bin/rad-browser" <<'EOF'
#!/bin/sh
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
export XDG_CONFIG_HOME="${HOME}/.config"
export XDG_CACHE_HOME="${HOME}/.cache"
export XDG_DATA_HOME="${HOME}/.local/share"
mkdir -p "${XDG_CONFIG_HOME}/BraveSoftware/Brave-Browser" "${XDG_CACHE_HOME}"
FLAGS="--no-first-run --no-default-browser-check --password-store=basic --user-data-dir=${XDG_CONFIG_HOME}/BraveSoftware/Brave-Browser --ozone-platform=wayland --enable-features=UseOzonePlatform"
if systemd-detect-virt -q 2>/dev/null || [ "${WLR_RENDERER:-}" = "pixman" ]; then
  FLAGS="$FLAGS --disable-gpu --disable-gpu-compositing --disable-dev-shm-usage"
fi
exec /usr/bin/brave-browser $FLAGS "$@" >/tmp/rad-browser.log 2>&1
EOF
chmod +x "${ROOTFS_DIR}/usr/bin/rad-browser"

# Clean desktop entries for the top-left RAD drop-down menu (and hide raw foot clutter)
mkdir -p "${ROOTFS_DIR}/usr/share/applications"
cp "${ROOT_DIR}/desktop/rad-run.desktop" "${ROOTFS_DIR}/usr/share/applications/rad-run.desktop"
cat > "${ROOTFS_DIR}/usr/share/applications/rad-wallet.desktop" <<'EOF'
[Desktop Entry]
Name=RAD Vault ATM (Multi-Chain Wallet)
Comment=Encrypted Multi-Chain Crypto Wallet (XRP, XAH, BTC, ETH, SOL, XMR, ZEC)
Exec=rad-browser --app=http://127.0.0.1:7420/wallet
Icon=security-high
Type=Application
Categories=Finance;Utility;
EOF
cat > "${ROOTFS_DIR}/usr/share/applications/rad-security.desktop" <<'EOF'
[Desktop Entry]
Name=RAD Security Suite
Comment=Post-Quantum, Anti-Malware & Anti-AI Defense Center
Exec=rad-browser --app=http://127.0.0.1:7420/security
Icon=security-high
Type=Application
Categories=System;Security;
EOF
cat > "${ROOTFS_DIR}/usr/share/applications/rad-control.desktop" <<'EOF'
[Desktop Entry]
Name=RAD Control Center
Comment=Universal Zero-Trust App Launcher & 1-Click Docker Ollama Copilot
Exec=rad-browser --app=http://127.0.0.1:7420/
Icon=preferences-system
Type=Application
Categories=System;
EOF
cat > "${ROOTFS_DIR}/usr/share/applications/rad-tubular.desktop" <<'EOF'
[Desktop Entry]
Name=Tubular Terminal
Comment=Retro 80s Power Terminal
Exec=tubular
Icon=utilities-terminal
Type=Application
Categories=System;TerminalEmulator;
EOF
cat > "${ROOTFS_DIR}/usr/share/applications/rad-gameroom.desktop" <<'EOF'
[Desktop Entry]
Name=Game Room (Retro Arcade)
Comment=Play retro ROMs from NES, SNES, Atari, GBA, Genesis, N64, PS1 & Arcade
Exec=rad-browser --app=http://127.0.0.1:7420/gameroom
Icon=applications-games
Type=Application
Categories=Game;Emulator;
EOF
cat > "${ROOTFS_DIR}/usr/share/applications/rad-settings.desktop" <<'EOF'
[Desktop Entry]
Name=RAD Desktop Settings
Comment=Change Desktop Wallpaper & Display Resolution
Exec=rad-browser --app=http://127.0.0.1:7420/settings
Icon=preferences-desktop-display
Type=Application
Categories=Settings;System;
EOF
cat > "${ROOTFS_DIR}/usr/share/applications/rad-bbs.desktop" <<'EOF'
[Desktop Entry]
Name=Retro BBS Dialer (Terminal & Web)
Comment=Auto-dial active Telnet/SSH BBSes in Tubular Terminal & Web fTelnet Portals
Exec=rad-browser --app=http://127.0.0.1:7420/bbs
Icon=utilities-terminal
Type=Application
Categories=Network;Utility;
EOF
cat > "${ROOTFS_DIR}/usr/share/applications/rad-solitaire.desktop" <<'EOF'
[Desktop Entry]
Name=RAD Solitaire (Klondike)
Comment=Play Classic Offline Klondike Solitaire
Exec=rad-browser --app=http://127.0.0.1:7420/solitaire
Icon=applications-games
Type=Application
Categories=Game;CardGame;
EOF
cat > "${ROOTFS_DIR}/usr/share/applications/flowamp.desktop" <<'EOF'
[Desktop Entry]
Name=FlowAmp Music Player
Comment=Winamp-inspired Google Flow Music Desktop Player with 10 Built-in Themes
Exec=rad-flowamp %U
Icon=flowamp
Type=Application
Categories=AudioVideo;Audio;Player;Music;
StartupWMClass=flowamp
EOF
for hide_app in foot.desktop foot-server.desktop footclient.desktop pcmanfm-desktop-pref.desktop; do
  if [[ -f "${ROOTFS_DIR}/usr/share/applications/${hide_app}" ]]; then
    echo "NoDisplay=true" >> "${ROOTFS_DIR}/usr/share/applications/${hide_app}"
  fi
done
echo "LANG=C.UTF-8" > "${ROOTFS_DIR}/etc/default/locale"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-wallpaper.jpg" "${ROOTFS_DIR}/usr/share/project-rad/wallpaper.jpg"
cp "${ROOT_DIR}/os-builder/desktop-session/rad-wallpaper.svg" "${ROOTFS_DIR}/usr/share/project-rad/wallpaper.svg"
chroot "$ROOTFS_DIR" /usr/bin/rsvg-convert -w 1920 -h 1080 /usr/share/project-rad/wallpaper.svg -o /usr/share/project-rad/wallpaper.png || true
chmod +x "${ROOTFS_DIR}/etc/xdg/labwc/autostart"

echo "project-rad" > "${ROOTFS_DIR}/etc/hostname"
cat > "${ROOTFS_DIR}/etc/os-release" <<'EOF'
NAME="Project RAD OS"
ID=project-rad
ID_LIKE=debian
VERSION="0.0.1-alpha"
PRETTY_NAME="Project RAD OS 0.0.1-alpha (Debian + COSMIC-Style Wayland)"
HOME_URL="https://github.com/petebiggam357/project-rad"
EOF

cat > "${ROOTFS_DIR}/etc/fstab" <<'EOF'
LABEL=RAD_CORE  /          ext4  defaults,noatime  0 1
LABEL=RAD_EFI   /boot/efi  vfat  defaults          0 2
EOF

# Create non-root desktop user 'rad' (password: rad) with seat/video/sudo permissions
chroot "$ROOTFS_DIR" useradd -m -s /bin/bash -G sudo,video,render,input,netdev rad
mkdir -p "${ROOTFS_DIR}/home/rad/Games/ROMs" "${ROOTFS_DIR}/home/rad/.config"
cat > "${ROOTFS_DIR}/home/rad/.config/mimeapps.list" <<'EOF'
[Default Applications]
text/html=brave-browser.desktop
x-scheme-handler/http=brave-browser.desktop
x-scheme-handler/https=brave-browser.desktop
EOF
echo "rad:rad" | chroot "$ROOTFS_DIR" chpasswd
echo "root:rad" | chroot "$ROOTFS_DIR" chpasswd
echo "rad ALL=(ALL) NOPASSWD: ALL" > "${ROOTFS_DIR}/etc/sudoers.d/rad"
chmod 0440 "${ROOTFS_DIR}/etc/sudoers.d/rad"
chroot "$ROOTFS_DIR" usermod -aG docker rad 2>/dev/null || true
chroot "$ROOTFS_DIR" usermod -aG wireshark rad 2>/dev/null || true

# Auto-login user 'rad' on tty1 -> launches COSMIC-style Wayland desktop (or pure CLI if rad.mode=cli)
mkdir -p "${ROOTFS_DIR}/etc/systemd/system/getty@tty1.service.d"
cat > "${ROOTFS_DIR}/etc/systemd/system/getty@tty1.service.d/autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin rad --noclear %I $TERM
EOF

cat > "${ROOTFS_DIR}/home/rad/.bash_profile" <<'EOF'
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
if [ "$(tty)" = "/dev/tty1" ]; then
  if grep -q "rad.mode=cli" /proc/cmdline 2>/dev/null; then
    /usr/bin/rad-run boot-splash --fast || true
    exec bash
  fi
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  mkdir -p "$XDG_RUNTIME_DIR" "$HOME/.config" "$HOME/.cache" "$HOME/.local/share"
  chmod 700 "$XDG_RUNTIME_DIR"
  export XDG_CONFIG_HOME="$HOME/.config"
  export XDG_CONFIG_DIRS="/etc/xdg"
  export XDG_SESSION_TYPE="wayland"
  export XDG_CURRENT_DESKTOP="labwc:wlroots"
  # Reliable software renderer fallback inside VirtualBox/QEMU/VMware VMs
  if systemd-detect-virt -q 2>/dev/null; then
    export WLR_RENDERER=pixman
    export WLR_NO_HARDWARE_CURSORS=1
    export LIBGL_ALWAYS_SOFTWARE=1
  fi
  labwc -C /etc/xdg/labwc >/tmp/rad-labwc.log 2>&1
  echo "Wayland session exited. Log (/tmp/rad-labwc.log):"
  cat /tmp/rad-labwc.log
  exec bash
fi
EOF
chroot "$ROOTFS_DIR" chown -R rad:rad /home/rad
chroot "$ROOTFS_DIR" systemctl enable NetworkManager 2>/dev/null || true

# Clean apt caches to keep USB/VDI image compact
chroot "$ROOTFS_DIR" apt-get clean
rm -rf "${ROOTFS_DIR}/var/lib/apt/lists/"*

echo "[4/6] Building standalone UEFI GRUB (${EFI_BIN}) with Desktop & CLI-Only modes..."
mkdir -p "${DIST_DIR}/efi-stage/EFI/BOOT" "${DIST_DIR}/efi-stage/boot/grub"
VMLINUZ="$(ls "${ROOTFS_DIR}"/boot/vmlinuz-* | head -n 1)"
INITRD="$(ls "${ROOTFS_DIR}"/boot/initrd.img-* | head -n 1)"
cp "$VMLINUZ" "${DIST_DIR}/efi-stage/boot/vmlinuz"
cp "$INITRD" "${DIST_DIR}/efi-stage/boot/initrd.img"

cat > "${DIST_DIR}/efi-stage/boot/grub/grub.cfg" <<'EOF'
insmod part_gpt
insmod fat
insmod ext2
insmod all_video
search --no-floppy --file /boot/vmlinuz --set=root
set timeout=5
set default=0
set menu_color_normal=light-cyan/black
set menu_color_highlight=black/light-cyan

menuentry "Project RAD OS 0.0.1-alpha — Graphical Wayland Desktop (Debian)" {
    linux /boot/vmlinuz root=LABEL=RAD_CORE rw rootwait quiet loglevel=3 tsc=nowatchdog
    initrd /boot/initrd.img
}

menuentry "Project RAD OS 0.0.1-alpha — Amnesic Live RAM Mode (Zero Host Writes)" {
    linux /boot/vmlinuz root=LABEL=RAD_CORE ro rootwait rad.mode=ram toram quiet loglevel=3 tsc=nowatchdog
    initrd /boot/initrd.img
}

menuentry "Project RAD OS 0.0.1-alpha — Terminal-Only Mode (Zero-Overhead CLI)" {
    linux /boot/vmlinuz root=LABEL=RAD_CORE rw rootwait rad.mode=cli loglevel=3 tsc=nowatchdog
    initrd /boot/initrd.img
}

menuentry "Project RAD OS 0.0.1-alpha — Verbose Debug Boot" {
    linux /boot/vmlinuz root=LABEL=RAD_CORE rw rootwait console=tty0
    initrd /boot/initrd.img
}
EOF

cat > "${ROOTFS_DIR}/tmp/grub-early.cfg" <<'EOF'
insmod part_gpt
insmod fat
insmod search
insmod search_fs_file
search --no-floppy --file /boot/vmlinuz --set=root
set prefix=($root)/boot/grub
configfile /boot/grub/grub.cfg
EOF

chroot "$ROOTFS_DIR" /usr/bin/grub-mkstandalone \
  -O "$GRUB_FMT" \
  --modules="part_gpt fat ext2 search search_fs_file normal linux configfile echo all_video" \
  -o "/tmp/${EFI_BIN}" \
  "boot/grub/grub.cfg=/tmp/grub-early.cfg"
mv "${ROOTFS_DIR}/tmp/${EFI_BIN}" "${DIST_DIR}/efi-stage/EFI/BOOT/${EFI_BIN}"
rm -f "${ROOTFS_DIR}/tmp/grub-early.cfg"

# Unmount chroot pseudo-filesystems before copying rootfs
umount "${ROOTFS_DIR}/sys"
umount "${ROOTFS_DIR}/proc"
umount "${ROOTFS_DIR}/dev"

IMG_MB="4800"
PART_END="4799MiB"
if [[ "$PROFILE" == "core" ]]; then
  IMG_MB="2400"
  PART_END="2399MiB"
fi
echo "[5/6] Creating ${IMG_MB} MB GPT USB disk image (${USB_IMG}, profile=${PROFILE})..."
rm -f "$USB_IMG"
truncate -s "${IMG_MB}M" "$USB_IMG"
parted -s "$USB_IMG" mklabel gpt
parted -s "$USB_IMG" mkpart ESP fat32 1MiB 193MiB
parted -s "$USB_IMG" set 1 esp on
parted -s "$USB_IMG" mkpart RAD_CORE ext4 193MiB "$PART_END"

LOOP_DEV="$(losetup --find --show --partscan "$USB_IMG")"
partprobe "$LOOP_DEV" 2>/dev/null || true
sleep 1

mkfs.vfat -F 32 -n "RAD_EFI" "${LOOP_DEV}p1" >/dev/null
mkfs.ext4 -q -m 0 -L "RAD_CORE" "${LOOP_DEV}p2"

echo "[6/6] Copying UEFI bootloader, kernel & Debian Wayland rootfs into image..."
mkdir -p "${DIST_DIR}/mnt-efi" "${DIST_DIR}/mnt-root"
mount "${LOOP_DEV}p1" "${DIST_DIR}/mnt-efi"
mount "${LOOP_DEV}p2" "${DIST_DIR}/mnt-root"
cp -a "${DIST_DIR}/efi-stage/." "${DIST_DIR}/mnt-efi/"
cp -a "${ROOTFS_DIR}/." "${DIST_DIR}/mnt-root/"
mkdir -p "${DIST_DIR}/mnt-root/boot/efi"
sync

echo "======================================================================"
echo "Built Debian + COSMIC-Style Wayland Desktop Image: ${USB_IMG}"
echo "Default User : rad (password: rad, passwordless sudo)"
echo "Shortcuts    : Super+Enter (Terminal) | Super+Space (Apps) | Super+E (Files)"
echo "======================================================================"
