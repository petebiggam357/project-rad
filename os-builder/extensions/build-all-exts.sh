#!/usr/bin/env bash
# Project RAD OS — Reproducible Signed Extension Builder (`rad-win`, `rad-android`, `rad-mac`, `rad-ios`, `rad-xcpu`)
# Packages compatibility manifest metadata & runner shims into Hybrid PQ signed `.rad-ext` bundles.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${ROOT_DIR}/os-builder/dist"
KEY_DIR="${DIST_DIR}/keys"
STAGE_ROOT="${DIST_DIR}/ext-staging"

mkdir -p "$DIST_DIR" "$STAGE_ROOT"

if [[ ! -f "${KEY_DIR}/rad.pq.key" ]]; then
  "${ROOT_DIR}/target/release/rad-sign" keygen "$KEY_DIR"
fi

build_ext_profile() {
  local name="$1"
  local desc="$2"
  local runner="$3"
  local dir="${STAGE_ROOT}/${name}"
  rm -rf "$dir"
  mkdir -p "${dir}/etc/project-rad/ext.d"
  cat > "${dir}/etc/project-rad/ext.d/${name}.toml" <<EOF
name = "${name}"
version = "0.0.1-alpha"
description = "${desc}"
primary_runner = "${runner}"
verified_pq = true
EOF
  "${ROOT_DIR}/os-builder/build-ext.sh" "$dir" "${DIST_DIR}/${name}.rad-ext" "$KEY_DIR"
}

build_ext_profile "rad-win" "Windows .exe/.msi VM-free Wine/Proton + DXVK runtime layer" "wine"
build_ext_profile "rad-android" "Android .apk VM-free Waydroid/ATL + microG runtime layer" "waydroid"
build_ext_profile "rad-mac" "macOS .dmg/.app extractor + Darling Mach-O runtime layer" "darling"
build_ext_profile "rad-ios" "iOS .ipa VM-free touchHLE / Darling runtime layer" "touchHLE"
build_ext_profile "rad-xcpu" "Cross-CPU user-mode translation layer (Box64 / FEX-Emu)" "box64"

echo ""
echo "All 5 signed .rad-ext compatibility layers built in ${DIST_DIR}!"
