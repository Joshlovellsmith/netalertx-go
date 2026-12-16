#!/usr/bin/env bash
set -euo pipefail

BIN_SRC="${1:-./bin/netalertx-darwin-arm64}"
INSTALL_DIR="/opt/netalertx"
DATA_DIR="/Library/Application Support/NetAlertX"
LOG_DIR="/Library/Logs/NetAlertX"
PLIST_DST="/Library/LaunchDaemons/local.netalertx.plist"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binary not found: $BIN_SRC" >&2
  echo "Build it first with: make build-darwin-arm64" >&2
  exit 1
fi

echo "Installing NetAlertX-Go to $INSTALL_DIR ..."
sudo mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$LOG_DIR"
sudo install -m 755 "$BIN_SRC" "$INSTALL_DIR/netalertx"
sudo install -m 644 "$SCRIPT_DIR/local.netalertx.plist" "$PLIST_DST"
sudo chown root:wheel "$PLIST_DST"

sudo launchctl bootout system/local.netalertx 2>/dev/null || true
sudo launchctl bootstrap system "$PLIST_DST"
sudo launchctl kickstart -k system/local.netalertx

echo "Installed and started! Dashboard: http://localhost:20211"
echo "Logs: tail -f $LOG_DIR/netalertx.log"
echo "Optional faster L2 discovery: brew install arp-scan"
