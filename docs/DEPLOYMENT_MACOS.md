# macOS Apple Silicon (`darwin/arm64`) Deployment Guide

## Prerequisites

- macOS on Apple Silicon (`arm64`)
- Either a prebuilt `bin/netalertx-darwin-arm64` binary or Go 1.24+ to compile locally with `make build-darwin-arm64`

## 1. Install as a System `LaunchDaemon`

Running as a system `LaunchDaemon` ensures:
- Automatic exemption from macOS Local Network privacy prompts (Apple TN3179)
- Unattended startup after reboot, even with no graphical user logged in
- System-only `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`) and `Umask 0077`

```bash
./packaging/macos/install-macos.sh ./bin/netalertx-darwin-arm64
```

What the installer does:
1. Preflights the binary (`file` checks for Mach-O) and validates `local.netalertx.plist` with `plutil -lint`.
2. Creates `/opt/netalertx` (`0755`) and `/Library/Application Support/NetAlertX` + `/Library/Logs/NetAlertX` (`root:wheel`, `0700`).
3. Backs up any existing binary and plist before replacing them.
4. Bootstraps `system/local.netalertx` and verifies `GET http://127.0.0.1:20211/api/health` responds within 10 seconds — rolling back automatically if health check fails.

## 2. Expose on LAN or Tailscale (with Password Auth)

Fresh installs listen on `127.0.0.1:20211` for safety. To access the dashboard from other devices on your LAN or Tailscale tailnet:

```bash
sudo nano "/Library/Application Support/NetAlertX/config.json"
```

Set a strong `"password"` and update `"listenAddr"`:

```json
{
  "listenAddr": "0.0.0.0",
  "port": 20211,
  "password": "your-strong-password-here"
}
```

Restart the daemon:

```bash
sudo launchctl kickstart -k system/local.netalertx
```

When you open the dashboard in a browser, the sign-in modal will prompt for your password and set an `HttpOnly; SameSite=Strict` session cookie.

## 3. Optional Faster L2 Discovery (`arp-scan`)

NetAlertX-Go discovers devices out of the box without `arp-scan` using its unprivileged concurrent subnet sweeper + macOS `arp -an` / `ndp -an`.

If you want sub-second L2 ARP scanning, note that the root `LaunchDaemon` intentionally refuses user-writable binaries (like default `/opt/homebrew/bin/arp-scan`) to prevent local privilege escalation. To use `arp-scan` safely with the root daemon, install a root-owned copy (e.g., `/usr/local/sbin/arp-scan` owned by `root:wheel`, mode `0755`, not group/world-writable).

## 4. Operations & Logs

```bash
# View live daemon logs (Go logs to stderr)
sudo tail -f /Library/Logs/NetAlertX/netalertx.err.log

# Check daemon status
sudo launchctl print system/local.netalertx | head -n 30

# Restart daemon
sudo launchctl kickstart -k system/local.netalertx

# Take a consistent hot SQLite backup
/opt/netalertx/netalertx backup ~/netalertx-backup.db
```

## 5. Migrating from Upstream NetAlertX

1. In upstream NetAlertX, export your devices to CSV (**Maintenance → Export CSV**).
2. In NetAlertX-Go, open the **Devices** tab and click **Import CSV** (supports upstream `devMAC`, `devName`, `devOwner`, `devType`, `devLastIP`, `devFavorite`, `devArchived`, `devAlertDown`, `devComments` columns directly).

## 6. Upgrade & Uninstall

- **Upgrade**: Re-run `./packaging/macos/install-macos.sh ./bin/netalertx-darwin-arm64`. If the new binary fails `/api/health`, the previous binary and plist are restored automatically.
- **Uninstall** (preserves your database and config in `/Library/Application Support/NetAlertX`):
  ```bash
  ./packaging/macos/install-macos.sh --uninstall
  ```
