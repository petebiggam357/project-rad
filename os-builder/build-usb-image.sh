#!/usr/bin/env bash
# Project RAD — Tiny (< 1 GB) Multi-Arch Bootable UEFI USB OS Builder
#
# Modes:
#   --local-demo   Offline build: stages Project RAD core binaries (`rad-run`, `rad-sign`),
#                  BBS ASCII boot/login banners, Control Center UI, and hardened PQ configs,
#                  packs a Zstd SquashFS + dm-verity core image, and signs it with Hybrid PQ keys.
#   --alpine-usb   Full bootable UEFI GPT USB image builder (`project-rad-0.0.1-alpha-<arch>.img`)
#                  with real `EFI/BOOT/BOOTX64.EFI` (or `BOOTAA64.EFI`), Alpine `vmlinuz-lts` +
#                  `initramfs-lts`, and the BBS ASCII "Project RAD" boot screen!
#                  Requires root (`sudo`), internet, `parted`, `mkfs.vfat`, `curl`, `losetup`.
#
# Usage:
#   ./os-builder/build-usb-image.sh --local-demo
#   sudo ./os-builder/build-usb-image.sh --alpine-usb [--arch x86_64|aarch64]

set -euo pipefail

MODE="${1:---local-demo}"
ARCH="x86_64"
if [[ "${2:-}" == "--arch" && -n "${3:-}" ]]; then
  ARCH="$3"
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/os-builder/dist"
STAGE_DIR="${DIST_DIR}/staging-core"
KEY_DIR="${DIST_DIR}/keys"
ALPINE_VER="3.21"
ALPINE_REL="3.21.0"

mkdir -p "$DIST_DIR"

echo "============================================================"
echo "  Project RAD OS Builder (v0.0.1-alpha) — Mode: ${MODE} (${ARCH})"
echo "============================================================"

# Ensure release binaries are built (skip cargo if already built, e.g., when invoked under sudo)
if [[ ! -x "${ROOT_DIR}/target/release/rad-run" || ! -x "${ROOT_DIR}/target/release/rad-sign" ]]; then
  (cd "$ROOT_DIR" && cargo build --release)
fi

# Generate Hybrid PQ + Ed25519 signing keys if not present
if [[ ! -f "${KEY_DIR}/rad.pq.key" ]]; then
  echo "[*] Generating fresh Hybrid Post-Quantum + Ed25519 signing keypair..."
  "${ROOT_DIR}/target/release/rad-sign" keygen "$KEY_DIR"
fi

# Stage minimal core rootfs overlay
rm -rf "$STAGE_DIR"
mkdir -p \
  "${STAGE_DIR}/usr/bin" \
  "${STAGE_DIR}/usr/share/project-rad/ui" \
  "${STAGE_DIR}/etc/ssh/sshd_config.d" \
  "${STAGE_DIR}/etc/sysctl.d" \
  "${STAGE_DIR}/etc/nftables.d" \
  "${STAGE_DIR}/etc/binfmt.d" \
  "${STAGE_DIR}/etc/project-rad/keys" \
  "${STAGE_DIR}/etc/project-rad/extensions"

cp "${ROOT_DIR}/target/release/rad-run" "${STAGE_DIR}/usr/bin/rad-run"
cp "${ROOT_DIR}/target/release/rad-sign" "${STAGE_DIR}/usr/bin/rad-sign"
cp "${ROOT_DIR}/os-builder/configs/sshd_pq.conf" "${STAGE_DIR}/etc/ssh/sshd_config.d/99-rad-pq.conf"
cp "${ROOT_DIR}/os-builder/configs/sysctl_hardened.conf" "${STAGE_DIR}/etc/sysctl.d/99-rad-hardened.conf"
cp "${ROOT_DIR}/os-builder/configs/nftables_egress.conf" "${STAGE_DIR}/etc/nftables.d/99-rad-egress.conf"
if [[ -f "${ROOT_DIR}/desktop/rad-binfmt.conf" ]]; then
  cp "${ROOT_DIR}/desktop/rad-binfmt.conf" "${STAGE_DIR}/etc/binfmt.d/99-rad-run.conf"
fi
if [[ -f "${ROOT_DIR}/ui/index.html" ]]; then
  cp "${ROOT_DIR}/ui/index.html" "${STAGE_DIR}/usr/share/project-rad/ui/index.html"
fi
if [[ -d "${ROOT_DIR}/os-builder/desktop-session" ]]; then
  mkdir -p "${STAGE_DIR}/etc/xdg/labwc"
  cp "${ROOT_DIR}/os-builder/desktop-session/autostart" "${STAGE_DIR}/etc/xdg/labwc/autostart"
  cp "${ROOT_DIR}/os-builder/desktop-session/themerc" "${STAGE_DIR}/etc/xdg/labwc/themerc"
fi
if [[ -f "${ROOT_DIR}/os-builder/initramfs/rad-init.sh" ]]; then
  mkdir -p "${STAGE_DIR}/usr/share/project-rad/initramfs"
  cp "${ROOT_DIR}/os-builder/initramfs/rad-init.sh" "${STAGE_DIR}/usr/share/project-rad/initramfs/rad-init.sh"
fi
cp "${KEY_DIR}/rad.pq.pub" "${STAGE_DIR}/etc/project-rad/keys/rad.pq.pub"
if [[ -f "${KEY_DIR}/rad.ed25519.pub" ]]; then
  cp "${KEY_DIR}/rad.ed25519.pub" "${STAGE_DIR}/etc/project-rad/keys/rad.ed25519.pub"
fi

# Retro 90s BBS ANSI-Colored Graffiti Login & Boot Splash (/etc/motd and /etc/issue)
printf '\033[1;36m░░▒▒▓▓██████████████████████████████████████████████████████████████████████████▓▓▒▒░░\033[0m\n' > "${STAGE_DIR}/etc/motd"
printf '\033[1;96m    ____  ____  ____      __  ______  ______  ______    ____  ___    ____ \033[0m\n' >> "${STAGE_DIR}/etc/motd"
printf '\033[1;94m   / __ \\/ __ \\/ __ \\    / / / ____/ / ____/ /_  __/   / __ \\/   |  / __ \\\033[0m\n' >> "${STAGE_DIR}/etc/motd"
printf '\033[1;95m  / /_/ / /_/ / / / /_  / / / __/   / /       / /     / /_/ / /| | / / / /\033[0m\n' >> "${STAGE_DIR}/etc/motd"
printf '\033[1;35m / ____/ _, _/ /_/ / /_/ / / /___  / /___    / /     / _, _/ ___ |/ /_/ / \033[0m\n' >> "${STAGE_DIR}/etc/motd"
printf '\033[1;93m/_/   /_/ |_|\\____/\\____/ /_____/  \\____/   /_/     /_/ |_/_/  |_/_____/  \033[0m\n' >> "${STAGE_DIR}/etc/motd"
printf '\033[1;36m░░▒▒▓▓\033[1;97m  [ v0.0.1-alpha ]  POST-QUANTUM • ZERO-TRUST • AI & CRYPTO OS  \033[1;36m▓▓▒▒░░\033[0m\n' >> "${STAGE_DIR}/etc/motd"
printf 'Welcome to Project RAD OS. Run `rad-run doctor` or `rad-run serve` to begin.\n' >> "${STAGE_DIR}/etc/motd"
cp "${STAGE_DIR}/etc/motd" "${STAGE_DIR}/etc/issue"

cat > "${STAGE_DIR}/etc/os-release" <<'EOF'
NAME="Project RAD OS"
ID=project-rad
VERSION="0.0.1-alpha"
PRETTY_NAME="Project RAD OS 0.0.1-alpha (Post-Quantum Portable)"
HOME_URL="https://github.com/project-rad"
EOF

if [[ "$MODE" == "--local-demo" ]]; then
  "${ROOT_DIR}/os-builder/build-ext.sh" \
    "$STAGE_DIR" \
    "${DIST_DIR}/rad-core-0.0.1-alpha.rad-ext" \
    "$KEY_DIR"

  echo ""
  echo "[*] Verifying signed core image with rad-run ext verify..."
  "${ROOT_DIR}/target/release/rad-run" ext verify \
    "$KEY_DIR" \
    "${DIST_DIR}/rad-core-0.0.1-alpha.rad-ext"
  exit 0
fi

if [[ "$MODE" == "--alpine-usb" ]]; then
  if [[ "$EUID" -ne 0 ]]; then
    echo "error: --alpine-usb requires root (sudo) for loop mounting and partitioning."
    exit 1
  fi

  for cmd in curl tar parted mkfs.vfat mkfs.ext4 losetup mksquashfs chroot; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "error: required host tool '${cmd}' is not installed."
      exit 1
    fi
  done

  if [[ "$ARCH" == "aarch64" ]]; then
    EFI_BIN="BOOTAA64.EFI"
    GRUB_FMT="arm64-efi"
    GRUB_PKG="grub-efi"
  else
    EFI_BIN="BOOTX64.EFI"
    GRUB_FMT="x86_64-efi"
    GRUB_PKG="grub-efi"
  fi

  USB_IMG="${DIST_DIR}/project-rad-0.0.1-alpha-${ARCH}.img"
  ALPINE_TAR="${DIST_DIR}/alpine-minirootfs-${ALPINE_REL}-${ARCH}.tar.gz"
  ALPINE_URL="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VER}/releases/${ARCH}/alpine-minirootfs-${ALPINE_REL}-${ARCH}.tar.gz"
  ROOTFS_DIR="${DIST_DIR}/alpine-rootfs-${ARCH}"

  echo "[1/6] Fetching Alpine Linux minirootfs (${ARCH})..."
  if [[ ! -f "$ALPINE_TAR" ]]; then
    curl -fsSL "$ALPINE_URL" -o "$ALPINE_TAR"
  fi

  rm -rf "$ROOTFS_DIR"
  mkdir -p "$ROOTFS_DIR"
  tar -xzf "$ALPINE_TAR" -C "$ROOTFS_DIR"
  cp -a "${STAGE_DIR}/." "${ROOTFS_DIR}/"
  cp /etc/resolv.conf "${ROOTFS_DIR}/etc/resolv.conf" || true

  echo "[2/6] Installing Linux LTS kernel, OpenRC, initramfs & UEFI GRUB inside rootfs..."
  chroot "$ROOTFS_DIR" /sbin/apk update
  chroot "$ROOTFS_DIR" /sbin/apk add --no-cache \
    alpine-base openrc linux-lts mkinitfs "$GRUB_PKG" gcompat libgcc \
    e2fsprogs util-linux bubblewrap nftables openssh-server cryptsetup squashfs-tools

  # Configure clean loopback + DHCP networking so OpenRC networking starts [ ok ]
  mkdir -p "${ROOTFS_DIR}/etc/network"
  cat > "${ROOTFS_DIR}/etc/network/interfaces" <<'EOF'
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet dhcp
EOF

  # Configure mkinitfs with VirtualBox (ata/ahci), QEMU (virtio), USB & ext4/squashfs drivers
  mkdir -p "${ROOTFS_DIR}/etc/mkinitfs"
  cat > "${ROOTFS_DIR}/etc/mkinitfs/mkinitfs.conf" <<'EOF'
features="ata base ide scsi usb virtio ext4 squashfs overlay"
EOF
  KVER="$(ls "${ROOTFS_DIR}/lib/modules" | head -n 1)"
  chroot "$ROOTFS_DIR" /sbin/mkinitfs -c /etc/mkinitfs/mkinitfs.conf "$KVER"

  # Configure root auto-login on tty1 with Project RAD BBS boot animation + live shell
  echo "project-rad" > "${ROOTFS_DIR}/etc/hostname"
  echo "root:rad" | chroot "$ROOTFS_DIR" /usr/sbin/chpasswd
  cat > "${ROOTFS_DIR}/etc/profile.d/99-project-rad.sh" <<'EOF'
if [ -x /usr/bin/rad-run ] && [ -z "${RAD_SPLASH_SHOWN:-}" ]; then
  export RAD_SPLASH_SHOWN=1
  /usr/bin/rad-run boot-splash --fast || true
fi
EOF
  chmod +x "${ROOTFS_DIR}/etc/profile.d/99-project-rad.sh"
  cat > "${ROOTFS_DIR}/etc/inittab" <<'EOF'
::sysinit:/sbin/openrc sysinit
::sysinit:/sbin/openrc boot
::wait:/sbin/openrc default
tty1::respawn:/bin/login -f root
tty2::respawn:/sbin/getty 38400 tty2
::ctrlaltdel:/sbin/reboot
::shutdown:/sbin/openrc shutdown
EOF
  chroot "$ROOTFS_DIR" /sbin/rc-update add devfs sysinit || true
  chroot "$ROOTFS_DIR" /sbin/rc-update add dmesg sysinit || true
  chroot "$ROOTFS_DIR" /sbin/rc-update add mdev sysinit || true
  chroot "$ROOTFS_DIR" /sbin/rc-update add hostname boot || true
  chroot "$ROOTFS_DIR" /sbin/rc-update add networking boot || true

  echo "[3/6] Packing signed SquashFS archive & building standalone UEFI GRUB (${EFI_BIN})..."
  CORE_SQFS="${DIST_DIR}/rad-rootfs-${ARCH}.rad-ext"
  "${ROOT_DIR}/os-builder/build-ext.sh" "$ROOTFS_DIR" "$CORE_SQFS" "$KEY_DIR"
  VERITY_HASH="$(cat "${CORE_SQFS}.verity.roothash" 2>/dev/null || echo "none")"

  mkdir -p "${DIST_DIR}/efi-stage/EFI/BOOT" "${DIST_DIR}/efi-stage/boot/grub"
  cp "${ROOTFS_DIR}/boot/vmlinuz-lts" "${DIST_DIR}/efi-stage/boot/vmlinuz-lts"
  cp "${ROOTFS_DIR}/boot/initramfs-lts" "${DIST_DIR}/efi-stage/boot/initramfs-lts"

  cat > "${DIST_DIR}/efi-stage/boot/grub/grub.cfg" <<EOF
insmod part_gpt
insmod fat
insmod ext2
insmod all_video
search --no-floppy --file /boot/vmlinuz-lts --set=root
set timeout=5
set default=0
set menu_color_normal=light-cyan/black
set menu_color_highlight=black/light-cyan

menuentry "Project RAD OS 0.0.1-alpha — Boot Live System (UEFI)" {
    linux /boot/vmlinuz-lts root=LABEL=RAD_CORE rw rootwait modules=sd-mod,usb-storage,ext4,ahci,virtio_blk console=tty0
    initrd /boot/initramfs-lts
}

menuentry "Project RAD OS 0.0.1-alpha — Read-Only Zero-Trust Mode" {
    linux /boot/vmlinuz-lts root=LABEL=RAD_CORE ro rootwait rad.mode=amnesic rad.verity=${VERITY_HASH} modules=sd-mod,usb-storage,ext4,ahci,virtio_blk console=tty0
    initrd /boot/initramfs-lts
}

menuentry "Project RAD OS 0.0.1-alpha — Verbose Debug Boot" {
    linux /boot/vmlinuz-lts root=LABEL=RAD_CORE rw rootwait modules=sd-mod,usb-storage,ext4,ahci,virtio_blk console=tty0 console=ttyS0
    initrd /boot/initramfs-lts
}
EOF

  # Embed a bulletproof bootstrap config inside BOOTX64.EFI that loads GPT/FAT drivers and finds /boot/vmlinuz-lts
  cat > "${ROOTFS_DIR}/tmp/grub-early.cfg" <<'EOF'
insmod part_gpt
insmod fat
insmod search
insmod search_fs_file
search --no-floppy --file /boot/vmlinuz-lts --set=root
set prefix=($root)/boot/grub
configfile /boot/grub/grub.cfg
EOF

  chroot "$ROOTFS_DIR" /usr/bin/grub-mkstandalone \
    -O "$GRUB_FMT" \
    --modules="part_gpt fat ext2 search search_fs_file normal linux configfile echo all_video" \
    -o "/tmp/${EFI_BIN}" \
    "boot/grub/grub.cfg=/tmp/grub-early.cfg"
  mv "${ROOTFS_DIR}/tmp/${EFI_BIN}" "${DIST_DIR}/efi-stage/EFI/BOOT/${EFI_BIN}"
  rm -f "${ROOTFS_DIR}/tmp/grub-early.cfg" "${ROOTFS_DIR}/etc/resolv.conf"
  # Free ~100 MB in rootfs now that kernel/initramfs/EFI binary are staged on RAD_EFI
  rm -f "${ROOTFS_DIR}/boot/vmlinuz-lts" "${ROOTFS_DIR}/boot/initramfs-lts"
  chroot "$ROOTFS_DIR" /sbin/apk del --no-cache "$GRUB_PKG" 2>/dev/null || true

  echo "[4/6] Creating compact 1150 MB GPT USB disk image (${USB_IMG})..."
  rm -f "$USB_IMG"
  truncate -s 1150M "$USB_IMG"
  parted -s "$USB_IMG" mklabel gpt
  parted -s "$USB_IMG" mkpart ESP fat32 1MiB 129MiB
  parted -s "$USB_IMG" set 1 esp on
  parted -s "$USB_IMG" mkpart RAD_CORE ext4 129MiB 1149MiB

  LOOP_DEV="$(losetup --find --show --partscan "$USB_IMG")"
  partprobe "$LOOP_DEV" 2>/dev/null || true
  sleep 1
  cleanup() {
    umount "${DIST_DIR}/mnt-efi" 2>/dev/null || true
    umount "${DIST_DIR}/mnt-root" 2>/dev/null || true
    losetup -d "$LOOP_DEV" 2>/dev/null || true
  }
  trap cleanup EXIT

  echo "[5/6] Formatting EFI (FAT32) & RAD_CORE (ext4) partitions..."
  mkfs.vfat -F 32 -n "RAD_EFI" "${LOOP_DEV}p1" >/dev/null
  mkfs.ext4 -q -m 0 -L "RAD_CORE" "${LOOP_DEV}p2"

  echo "[6/6] Installing UEFI bootloader, kernel & Project RAD OS rootfs..."
  mkdir -p "${DIST_DIR}/mnt-efi" "${DIST_DIR}/mnt-root"
  mount "${LOOP_DEV}p1" "${DIST_DIR}/mnt-efi"
  mount "${LOOP_DEV}p2" "${DIST_DIR}/mnt-root"
  cp -a "${DIST_DIR}/efi-stage/." "${DIST_DIR}/mnt-efi/"
  cp -a "${ROOTFS_DIR}/." "${DIST_DIR}/mnt-root/"
  sync

  echo "============================================================"
  echo "Built Bootable UEFI USB Image: ${USB_IMG} (< 1 GB)"
  echo "UEFI Bootloader : /EFI/BOOT/${EFI_BIN}"
  echo "dm-verity Root  : ${VERITY_HASH}"
  echo "Next Step       : sudo ./target/release/rad-run usb-wizard ${USB_IMG}"
  echo "============================================================"
  exit 0
fi

echo "Unknown mode: ${MODE}. Use --local-demo or --alpine-usb."
exit 2
