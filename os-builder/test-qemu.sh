#!/usr/bin/env bash
# Project RAD OS — 1-Command UEFI QEMU Live Boot Tester
# Boots the < 1 GB USB `.img` inside QEMU with OVMF UEFI firmware before flashing a real USB key.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMG="${1:-${ROOT_DIR}/os-builder/dist/project-rad-0.0.1-alpha-x86_64.img}"

if [[ ! -f "$IMG" ]]; then
  echo "error: USB image not found: ${IMG}"
  echo "Build it first with: sudo ./os-builder/build-usb-image.sh --alpine-usb --arch x86_64"
  exit 1
fi

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  echo "error: qemu-system-x86_64 is not installed (install via: sudo apt install qemu-system-x86 ovmf)"
  exit 1
fi

OVMF=""
for candidate in \
  /usr/share/OVMF/OVMF_CODE_4M.fd \
  /usr/share/OVMF/OVMF_CODE.fd \
  /usr/share/edk2/ovmf/OVMF_CODE.fd \
  /usr/share/qemu/OVMF.fd; do
  if [[ -f "$candidate" ]]; then
    OVMF="$candidate"
    break
  fi
done

KVM_FLAGS=""
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  KVM_FLAGS="-enable-kvm -cpu host"
fi

echo "Booting Project RAD OS in UEFI QEMU: ${IMG}"
if [[ -n "$OVMF" ]]; then
  exec qemu-system-x86_64 $KVM_FLAGS -m 2048 -smp 2 \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
    -drive format=raw,file="$IMG",if=virtio \
    -vga virtio -display default
else
  echo "warning: OVMF UEFI firmware not found; falling back to legacy BIOS boot."
  exec qemu-system-x86_64 $KVM_FLAGS -m 2048 -smp 2 \
    -drive format=raw,file="$IMG",if=virtio \
    -vga virtio -display default
fi
