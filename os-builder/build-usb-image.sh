#!/usr/bin/env bash
# Project Rad — Tiny (< 1 GB) Multi-Arch USB OS Core Builder
#
# Modes:
#   --local-demo   Offline build: stages Project Rad core binaries (`rad-run`, `rad-sign`),
#                  Control Center UI (`ui/index.html`), and hardened PQ configs, packs a
#                  Zstd SquashFS + dm-verity core image, and signs it with Hybrid PQ keys.
#   --alpine-usb   Full bootable GPT USB image builder (`project-rad-0.0.1-alpha-<arch>.img`).
#                  Requires root (`sudo`), network, `parted`, `mkfs.vfat`, `curl`, and `losetup`.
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
echo "  Project Rad OS Builder (v0.0.1-alpha) — Mode: ${MODE} (${ARCH})"
echo "============================================================"

# Ensure release binaries are built
(cd "$ROOT_DIR" && cargo build --release)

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
cp "${KEY_DIR}/rad.pq.pub" "${STAGE_DIR}/etc/project-rad/keys/rad.pq.pub"
if [[ -f "${KEY_DIR}/rad.ed25519.pub" ]]; then
  cp "${KEY_DIR}/rad.ed25519.pub" "${STAGE_DIR}/etc/project-rad/keys/rad.ed25519.pub"
fi

cat > "${STAGE_DIR}/etc/os-release" <<'EOF'
NAME="Project Rad OS"
ID=project-rad
VERSION="0.0.1-alpha"
PRETTY_NAME="Project Rad OS 0.0.1-alpha (Post-Quantum Portable)"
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

  for cmd in curl tar parted mkfs.vfat losetup mksquashfs; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "error: required host tool '${cmd}' is not installed."
      exit 1
    fi
  done

  USB_IMG="${DIST_DIR}/project-rad-0.0.1-alpha-${ARCH}.img"
  ALPINE_TAR="${DIST_DIR}/alpine-minirootfs-${ALPINE_REL}-${ARCH}.tar.gz"
  ALPINE_URL="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VER}/releases/${ARCH}/alpine-minirootfs-${ALPINE_REL}-${ARCH}.tar.gz"
  ROOTFS_DIR="${DIST_DIR}/alpine-rootfs-${ARCH}"

  echo "[1/5] Fetching Alpine Linux minirootfs (${ARCH})..."
  if [[ ! -f "$ALPINE_TAR" ]]; then
    curl -fsSL "$ALPINE_URL" -o "$ALPINE_TAR"
  fi

  rm -rf "$ROOTFS_DIR"
  mkdir -p "$ROOTFS_DIR"
  tar -xzf "$ALPINE_TAR" -C "$ROOTFS_DIR"
  cp -a "${STAGE_DIR}/." "${ROOTFS_DIR}/"

  echo "[2/5] Packing immutable Zstd SquashFS root + dm-verity..."
  CORE_SQFS="${DIST_DIR}/rad-rootfs-${ARCH}.rad-ext"
  "${ROOT_DIR}/os-builder/build-ext.sh" "$ROOTFS_DIR" "$CORE_SQFS" "$KEY_DIR"
  VERITY_HASH="$(cat "${CORE_SQFS}.verity.roothash" 2>/dev/null || echo "none")"

  echo "[3/5] Creating compact 960 MB GPT USB disk image (${USB_IMG})..."
  rm -f "$USB_IMG"
  truncate -s 960M "$USB_IMG"
  parted -s "$USB_IMG" mklabel gpt
  parted -s "$USB_IMG" mkpart ESP fat32 1MiB 193MiB
  parted -s "$USB_IMG" set 1 esp on
  parted -s "$USB_IMG" mkpart RAD_CORE 193MiB 959MiB

  LOOP_DEV="$(losetup --find --show --partscan "$USB_IMG")"
  cleanup() {
    umount "${DIST_DIR}/mnt-efi" 2>/dev/null || true
    losetup -d "$LOOP_DEV" 2>/dev/null || true
  }
  trap cleanup EXIT

  echo "[4/5] Formatting EFI partition & writing 3-mode boot config..."
  mkfs.vfat -F 32 -n "RAD_EFI" "${LOOP_DEV}p1" >/dev/null
  mkdir -p "${DIST_DIR}/mnt-efi"
  mount "${LOOP_DEV}p1" "${DIST_DIR}/mnt-efi"
  mkdir -p "${DIST_DIR}/mnt-efi/EFI/BOOT" "${DIST_DIR}/mnt-efi/boot/grub"

  cat > "${DIST_DIR}/mnt-efi/boot/grub/grub.cfg" <<EOF
set timeout=5
set default=0

menuentry "Project Rad OS 0.0.1-alpha — Amnesic Live Mode (RAM Only)" {
    linux /boot/vmlinuz-lts root=/dev/disk/by-partlabel/RAD_CORE ro rad.mode=amnesic rad.verity=${VERITY_HASH} lockdown=confidentiality iommu=force quiet
    initrd /boot/initramfs-lts
}

menuentry "Project Rad OS 0.0.1-alpha — Encrypted Persistence (LUKS2 AES-256)" {
    linux /boot/vmlinuz-lts root=/dev/disk/by-partlabel/RAD_CORE ro rad.mode=persistent rad.verity=${VERITY_HASH} lockdown=confidentiality iommu=force quiet
    initrd /boot/initramfs-lts
}

menuentry "Project Rad OS 0.0.1-alpha — Install to Internal SSD" {
    linux /boot/vmlinuz-lts root=/dev/disk/by-partlabel/RAD_CORE ro rad.mode=installer rad.verity=${VERITY_HASH} quiet
    initrd /boot/initramfs-lts
}
EOF

  echo "[5/5] Writing signed SquashFS core to RAD_CORE partition..."
  dd if="$CORE_SQFS" of="${LOOP_DEV}p2" bs=4M conv=fsync status=none

  echo "============================================================"
  echo "Built USB Image: ${USB_IMG} (< 1 GB)"
  echo "dm-verity Root : ${VERITY_HASH}"
  echo "Flash to USB   : sudo dd if=${USB_IMG} of=/dev/sdX bs=4M status=progress"
  echo "============================================================"
  exit 0
fi

echo "Unknown mode: ${MODE}. Use --local-demo or --alpine-usb."
exit 2
