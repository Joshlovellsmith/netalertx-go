# NetAlertX-Go Status

## Current State
Initial native Go v0.1 implementation complete and verified:
- **Zero-CGO single static binary** targeting `darwin/arm64` (Apple Silicon), `darwin/amd64`, and `linux/amd64`.
- **SQLite WAL Store** (`internal/store`): `modernc.org/sqlite`, 4 tables (`devices`, `events`, `sessions`, `online_history`), full CRUD, search/filtering, session tracking, dashboard stats, retention pruning.
- **Embedded IEEE OUI Database** (`internal/oui`): 38,184 vendor prefixes compressed in-binary (364 KB) + automatic Apple Private Wi-Fi (LAA) MAC detection.
- **Native Go Scanner Engine** (`internal/scanner`):
  - Darwin/Linux interface discovery (filters `lo*`, `utun*`, `awdl*`, `llw*`, `ap*`, `p2p*`, `docker*`, `veth*`) + local host observation.
  - Unprivileged concurrent active subnet sweeper + OS neighbor cache (`arp -an` / `ndp -an` on macOS, `/proc/net/arp` / `ip neigh` on Linux) + optional Homebrew `arp-scan` acceleration.
  - Concurrent in-process Reverse DNS (PTR), pure-Go mDNS (`.local` reverse PTR), and pure-Go NetBIOS (`UDP:137` NBSTAT).
  - Presence state machine (New, Connected, Disconnected, Down, IP Changed) with macOS sleep/wake storm guard.
  - Interactive NetTools: Wake-on-LAN, Ping (Darwin/Linux flags), concurrent TCP Port Scanner, DNS Lookup.
- **Notifications** (`internal/notify`): Webhook, ntfy, macOS native `osascript` notifications, and real-time SSE broadcasts.
- **REST API + SSE + Embedded Dark-Mode Web UI** (`internal/api`, `internal/web`): Single-origin HTTP server, zero external CDN dependencies, offline-capable dashboard.
- **macOS Packaging** (`packaging/macos/`): System `LaunchDaemon` plist (TN3179 Local Network exempt) + installer script.

## Next Steps
- Deploy `bin/netalertx-darwin-arm64` to the Mac mini (`joshuas-mac-mini-5`) and verify live `arp -an` / `ndp -an` / active sweep / optional `brew install arp-scan` + `launchd` startup.
- Optionally add high-value router/controller plugins (e.g., UniFi, OpenWrt, Pi-hole API, or Tailscale) as native Go scanners.
- Add optional native macOS menu-bar companion or Homebrew formula if desired.
