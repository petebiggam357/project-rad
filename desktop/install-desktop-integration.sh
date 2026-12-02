#!/usr/bin/env bash
# Installs Project Rad's "Double-Click Anything" MIME desktop entry and user binaries
# cleanly into ~/.local/bin and ~/.local/share/applications (no root required).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"

mkdir -p "$BIN_DIR" "$APP_DIR"

if [[ ! -x "${ROOT_DIR}/target/release/rad-run" ]]; then
  echo "Building release binaries..."
  (cd "$ROOT_DIR" && cargo build --release)
fi

cp "${ROOT_DIR}/target/release/rad-run" "${BIN_DIR}/rad-run"
ln -sf "${BIN_DIR}/rad-run" "${BIN_DIR}/rad"
cp "${ROOT_DIR}/target/release/rad-sign" "${BIN_DIR}/rad-sign"
cp "${ROOT_DIR}/desktop/rad-run.desktop" "${APP_DIR}/rad-run.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" || true
fi

echo "Installed Project Rad Desktop Integration:"
echo "  - Binaries      : ${BIN_DIR}/rad-run, ${BIN_DIR}/rad-sign"
echo "  - Desktop Entry : ${APP_DIR}/rad-run.desktop"
echo "Tip: Ensure ~/.local/bin is in your PATH, then right-click any .exe/.msi/.dmg/.apk/.ipa -> Open With Project Rad Universal Runner."
