#!/usr/bin/env bash
set -euo pipefail

LABEL="local.netalertx"
INSTALL_DIR="/opt/netalertx"
BIN_DST="$INSTALL_DIR/netalertx"
DATA_DIR="/Library/Application Support/NetAlertX"
LOG_DIR="/Library/Logs/NetAlertX"
PLIST_DST="/Library/LaunchDaemons/${LABEL}.plist"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLIST_SRC="$SCRIPT_DIR/${LABEL}.plist"
HEALTH_URL="http://127.0.0.1:20211/api/health"

if [[ "${1:-}" == "--uninstall" ]]; then
  echo "Stopping and removing $LABEL (preserving $DATA_DIR)..."
  sudo launchctl bootout "system/$LABEL" 2>/dev/null || true
  sudo rm -f "$PLIST_DST" "$BIN_DST"
  echo "Uninstalled. User data preserved at: $DATA_DIR"
  exit 0
fi

BIN_SRC="${1:-./bin/netalertx-darwin-arm64}"

if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binary not found: $BIN_SRC" >&2
  echo "Build it first with: make build-darwin-arm64" >&2
  exit 1
fi

# Preflight: verify binary is Mach-O and plist is valid XML before touching live service.
if command -v file >/dev/null 2>&1; then
  if ! file "$BIN_SRC" | grep -q "Mach-O"; then
    echo "Refusing to install non-Mach-O binary: $BIN_SRC" >&2
    exit 1
  fi
fi
if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$PLIST_SRC" >/dev/null
fi

echo "Preparing directories with restrictive permissions..."
sudo install -d -o root -g wheel -m 755 "$INSTALL_DIR"
sudo install -d -o root -g wheel -m 700 "$DATA_DIR" "$LOG_DIR"

# Back up previous binary and plist for automatic rollback on failed start.
BACKUP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$BACKUP_DIR"; }
trap cleanup EXIT

HAD_PREV=0
if [[ -f "$BIN_DST" && -f "$PLIST_DST" ]]; then
  HAD_PREV=1
  sudo cp -p "$BIN_DST" "$BACKUP_DIR/netalertx"
  sudo cp -p "$PLIST_DST" "$BACKUP_DIR/${LABEL}.plist"
fi

rollback() {
  echo "Health check failed; rolling back..." >&2
  sudo launchctl bootout "system/$LABEL" 2>/dev/null || true
  if [[ "$HAD_PREV" -eq 1 ]]; then
    sudo install -o root -g wheel -m 755 "$BACKUP_DIR/netalertx" "$BIN_DST"
    sudo install -o root -g wheel -m 644 "$BACKUP_DIR/${LABEL}.plist" "$PLIST_DST"
    sudo launchctl enable "system/$LABEL" 2>/dev/null || true
    sudo launchctl bootstrap system "$PLIST_DST" || true
  fi
  echo "Check logs: tail -n 50 $LOG_DIR/netalertx.err.log" >&2
  exit 1
}

echo "Stopping existing service (if running)..."
sudo launchctl bootout "system/$LABEL" 2>/dev/null || true

echo "Installing binary and LaunchDaemon plist..."
sudo install -o root -g wheel -m 755 "$BIN_SRC" "$BIN_DST"
sudo install -o root -g wheel -m 644 "$PLIST_SRC" "$PLIST_DST"

sudo launchctl enable "system/$LABEL" 2>/dev/null || true
sudo launchctl bootstrap system "$PLIST_DST" || rollback

# Verify health endpoint responds within 10s.
HEALTH_OK=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 1
done

if [[ "$HEALTH_OK" -ne 1 ]]; then
  rollback
fi

echo "Installed and healthy! Dashboard: http://127.0.0.1:20211"
echo "Logs (stderr): tail -f $LOG_DIR/netalertx.err.log"
echo "To expose on LAN: set a password in $DATA_DIR/config.json and change listenAddr to 0.0.0.0"
