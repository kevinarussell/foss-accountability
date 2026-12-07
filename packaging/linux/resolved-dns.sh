#!/usr/bin/env bash
# Opt-in helper for pointing systemd-resolved on a network interface at the local
# foss-accountability DNS listener (127.0.0.1:5353) — and cleanly reverting it.
# Note: custom-port DNS servers in resolvectl require systemd >= 250.
set -euo pipefail

usage() {
  cat <<EOF
Usage:
  $0 status [INTERFACE]
  $0 enable [INTERFACE] [LISTEN_ADDR]
  $0 disable [INTERFACE]

Examples:
  $0 status
  sudo $0 enable wlan0 127.0.0.1:5353
  sudo $0 disable wlan0
EOF
}

detect_default_iface() {
  ip route show default 2>/dev/null | awk '/default/ {print $5; exit}'
}

cmd="${1:-}"
iface="${2:-$(detect_default_iface)}"
listen_addr="${3:-127.0.0.1:5353}"

if ! command -v resolvectl >/dev/null 2>&1; then
  echo "Error: resolvectl not found. This helper is for systems using systemd-resolved." >&2
  exit 1
fi

case "$cmd" in
  status)
    if [[ -n "$iface" ]]; then
      resolvectl status "$iface"
    else
      resolvectl status
    fi
    ;;
  enable)
    if [[ -z "$iface" ]]; then
      echo "Error: could not detect default network interface; pass it explicitly." >&2
      exit 1
    fi
    echo "Routing DNS on interface '$iface' to $listen_addr (fallback disabled for '~.')"
    resolvectl dns "$iface" "$listen_addr"
    resolvectl domain "$iface" "~."
    resolvectl flush-caches
    resolvectl status "$iface"
    ;;
  disable)
    if [[ -z "$iface" ]]; then
      echo "Error: could not detect default network interface; pass it explicitly." >&2
      exit 1
    fi
    echo "Reverting DNS settings on interface '$iface' to DHCP/NetworkManager defaults..."
    resolvectl revert "$iface"
    resolvectl flush-caches
    resolvectl status "$iface"
    ;;
  *)
    usage
    exit 1
    ;;
esac
