#!/usr/bin/env bash
# Project Rad — Signed On-Demand Extension Builder (.rad-ext)
# Packages any directory into a Zstd-compressed SquashFS image, generates a
# real dm-verity cryptographic Merkle root hash, and signs it with Hybrid PQ + Ed25519.

set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <source-dir> <output-ext-file> <key-dir>"
  echo "Example: $0 ./staging/rad-core ./dist/rad-core.rad-ext ./keys"
  exit 2
fi

SRC_DIR="$1"
OUT_EXT="$2"
KEY_DIR="$3"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RAD_SIGN="${ROOT_DIR}/target/release/rad-sign"

if [[ ! -x "$RAD_SIGN" ]]; then
  echo "Building rad-sign..."
  (cd "$ROOT_DIR" && cargo build --release --bin rad-sign)
fi

mkdir -p "$(dirname "$OUT_EXT")"
rm -f "$OUT_EXT" "${OUT_EXT}.verity" "${OUT_EXT}.verity.roothash" "${OUT_EXT}.radsig"

echo "[1/3] Packing Zstd-compressed SquashFS extension: ${OUT_EXT}"
mksquashfs "$SRC_DIR" "$OUT_EXT" -comp zstd -Xcompression-level 15 -noappend -all-root -quiet

VERITYSETUP="$(command -v veritysetup || echo /usr/sbin/veritysetup)"
if [[ -x "$VERITYSETUP" ]]; then
  echo "[2/3] Generating dm-verity Merkle hash tree..."
  ROOT_HASH=$("$VERITYSETUP" format "$OUT_EXT" "${OUT_EXT}.verity" | awk '/Root hash:/ {print $3}')
  echo "$ROOT_HASH" > "${OUT_EXT}.verity.roothash"
  echo "      dm-verity Root Hash: ${ROOT_HASH}"
else
  echo "[2/3] Skipping dm-verity (veritysetup not found)"
fi

echo "[3/3] Signing extension with Hybrid Post-Quantum + Ed25519 (rad-sign)..."
"$RAD_SIGN" sign "$KEY_DIR" "$OUT_EXT"

SIZE=$(du -h "$OUT_EXT" | awk '{print $1}')
echo "Done! Built signed extension '${OUT_EXT}' (${SIZE})."
