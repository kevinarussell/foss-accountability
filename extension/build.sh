#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$ROOT_DIR/src"
DIST_DIR="$ROOT_DIR/dist"

build_target() {
  local target="$1"
  local manifest="$ROOT_DIR/manifest.${target}.json"
  local out="$DIST_DIR/$target"

  rm -rf "$out"
  mkdir -p "$out"
  cp -r "$SRC_DIR"/. "$out"/
  cp "$manifest" "$out/manifest.json"
  echo "Built $target extension -> $out"
}

build_target chromium
build_target firefox
