#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
UNIT_DIR="${HOME}/.config/systemd/user"
CONFIG_PATH="${HOME}/.config/foss-accountability/config.toml"

echo "==> Building release binary..."
(cd "$REPO_ROOT" && cargo build --release)

mkdir -p "$BIN_DIR" "$UNIT_DIR"
install -m 0755 "$REPO_ROOT/target/release/foss-accountability" "$BIN_DIR/foss-accountability"
install -m 0644 "$REPO_ROOT/packaging/linux/foss-accountability.service" "$UNIT_DIR/foss-accountability.service"

if [[ ! -f "$CONFIG_PATH" ]]; then
  echo "==> Running streamlined setup (config, high-entropy ntfy topic, blocklists, local model)..."
  "$BIN_DIR/foss-accountability" setup --skip-notify
else
  echo "==> Keeping existing config at $CONFIG_PATH"
fi

echo "==> Enabling and starting systemd user service..."
systemctl --user daemon-reload
systemctl --user enable --now foss-accountability.service

echo ""
echo "Installed! Useful commands:"
echo "  systemctl --user status foss-accountability.service"
echo "  journalctl --user -u foss-accountability.service -f"
echo "  $BIN_DIR/foss-accountability download-model"
echo "  $BIN_DIR/foss-accountability status"
