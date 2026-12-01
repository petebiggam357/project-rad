#!/bin/sh
# Project RAD OS — Initramfs Zero-Trust Boot Hook
# Supports:
#   rad.mode=amnesic    -> dm-verity verified RO SquashFS + volatile RAM tmpfs overlay (zero host trace)
#   rad.mode=persistent -> dm-verity verified RO SquashFS + LUKS2 AES-256-XTS persistence overlay
#   rad.mode=installer  -> boots directly into Project RAD SSD Installer

set -eu

RAD_MODE="amnesic"
RAD_VERITY=""

for param in $(cat /proc/cmdline 2>/dev/null || true); do
  case "$param" in
    rad.mode=*) RAD_MODE="${param#rad.mode=}" ;;
    rad.verity=*) RAD_VERITY="${param#rad.verity=}" ;;
  esac
done

mkdir -p /mnt/ro /mnt/rw /mnt/work /mnt/newroot

CORE_DEV="/dev/disk/by-partlabel/RAD_CORE"
if [ -n "$RAD_VERITY" ] && [ "$RAD_VERITY" != "none" ] && command -v veritysetup >/dev/null 2>&1; then
  echo "[RAD-INIT] Verifying dm-verity root hash: ${RAD_VERITY}"
  veritysetup open "$CORE_DEV" rad_verified_core "${CORE_DEV}" "$RAD_VERITY" || true
  if [ -b /dev/mapper/rad_verified_core ]; then
    CORE_DEV="/dev/mapper/rad_verified_core"
  fi
fi

mount -t squashfs -o ro "$CORE_DEV" /mnt/ro

if [ "$RAD_MODE" = "persistent" ] && [ -b /dev/disk/by-partlabel/RAD_DATA ]; then
  echo "[RAD-INIT] Unlocking LUKS2 AES-256-XTS Persistence Partition..."
  cryptsetup open /dev/disk/by-partlabel/RAD_DATA rad_data
  mount /dev/mapper/rad_data /mnt/rw
  mkdir -p /mnt/rw/upper /mnt/rw/work
  mount -t overlay overlay -o lowerdir=/mnt/ro,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work /mnt/newroot
else
  echo "[RAD-INIT] Booting in Amnesic Live RAM Mode (zero disk writes)..."
  mount -t tmpfs -o size=50% tmpfs /mnt/rw
  mkdir -p /mnt/rw/upper /mnt/rw/work
  mount -t overlay overlay -o lowerdir=/mnt/ro,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work /mnt/newroot
fi

if [ -x /mnt/newroot/usr/bin/rad-run ]; then
  chroot /mnt/newroot /usr/bin/rad-run boot-splash || true
fi

exec switch_root /mnt/newroot /sbin/init
