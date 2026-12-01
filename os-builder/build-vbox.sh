#!/usr/bin/env bash
# Project RAD OS — VirtualBox (.vdi) Image Converter & 1-Click VM Setup
#
# Converts the raw UEFI USB `.img` into a VirtualBox `.vdi` disk image (using
# `VBoxManage` or `qemu-img`), signs it with Hybrid PQ (`rad-sign`), and optionally
# creates a pre-configured UEFI VirtualBox VM ready to boot!
#
# Usage:
#   ./os-builder/build-vbox.sh [input.img] [--create-vm]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/os-builder/dist"
KEY_DIR="${DIST_DIR}/keys"
RAD_SIGN="${ROOT_DIR}/target/release/rad-sign"

IMG="${DIST_DIR}/project-rad-0.0.1-alpha-x86_64.img"
CREATE_VM=false

for arg in "$@"; do
  case "$arg" in
    --create-vm) CREATE_VM=true ;;
    *.img) IMG="$arg" ;;
  esac
done

VDI="${IMG%.img}.vdi"

if [[ ! -f "$IMG" ]]; then
  echo "error: raw OS image not found: ${IMG}"
  echo "Build it first with: sudo ./os-builder/build-usb-image.sh --alpine-usb --arch x86_64"
  exit 1
fi

rm -f "$VDI" "${VDI}.radsig"

echo "[1/3] Converting raw image to VirtualBox VDI: ${VDI}"
if command -v VBoxManage >/dev/null 2>&1; then
  VBoxManage convertfromraw "$IMG" "$VDI" --format VDI
elif command -v qemu-img >/dev/null 2>&1; then
  qemu-img convert -f raw -O vdi "$IMG" "$VDI"
else
  echo "error: neither 'VBoxManage' nor 'qemu-img' is installed."
  echo "Install VirtualBox (virtualbox) or qemu-utils (sudo apt install qemu-utils)."
  exit 1
fi

if [[ -x "$RAD_SIGN" && -f "${KEY_DIR}/rad.pq.key" ]]; then
  echo "[2/3] Signing VirtualBox VDI with Hybrid Post-Quantum + Ed25519..."
  "$RAD_SIGN" sign "$KEY_DIR" "$VDI"
else
  echo "[2/3] Skipping PQ signing (run --local-demo first to generate signing keys)"
fi

SIZE=$(du -h "$VDI" | awk '{print $1}')
echo "[3/3] Built VirtualBox image: ${VDI} (${SIZE})"

if [[ "$CREATE_VM" == true ]]; then
  if ! command -v VBoxManage >/dev/null 2>&1; then
    echo "warning: VBoxManage not found — import '${VDI}' manually in VirtualBox (enable EFI!)."
    exit 0
  fi
  VM_NAME="Project RAD OS"
  echo "Creating pre-configured UEFI VirtualBox VM: ${VM_NAME}..."
  VBoxManage unregistervm "$VM_NAME" --delete 2>/dev/null || true
  VBoxManage createvm --name "$VM_NAME" --ostype "Linux_64" --register
  VBoxManage modifyvm "$VM_NAME" \
    --memory 2048 --cpus 2 --firmware efi \
    --vram 128 --graphicscontroller vmsvga \
    --nic1 nat --audio-enabled off
  VBoxManage storagectl "$VM_NAME" --name "SATA" --add sata --controller IntelAhci
  VBoxManage storageattach "$VM_NAME" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "$VDI"
  echo "Done! Open VirtualBox and click Start on '${VM_NAME}' (or run: VBoxManage startvm \"${VM_NAME}\")."
else
  echo "Tip: Import '${VDI}' in VirtualBox (System -> Enable EFI) or re-run with --create-vm."
fi
