# NetAlertX-Go

A fast, native, single-binary Go rewrite of [NetAlertX](https://github.com/jokob-sk/NetAlertX) built for **macOS Apple Silicon (`darwin/arm64`)** and Linux.

Zero Python, zero PHP, zero nginx, zero supercronic, zero CGO. One ~12 MB static binary with an embedded SQLite WAL database, embedded 38,184-entry IEEE OUI vendor table, concurrent in-process network scanners, explicit presence state machine, WAN monitor, built-in CLI, Streamable HTTP MCP server, and an offline dark-mode web UI.

---

## Performance Benchmarks (Measured)

Measured on-disk against SQLite WAL comparing our Go port against the upstream NetAlertX baseline (Python + Flask + GraphQL + nginx + PHP-FPM + supercronic):

| Metric | Upstream NetAlertX | NetAlertX-Go | Improvement |
|---|---:|---:|---:|
| **Idle RSS** | 300–500 MB | **23.8 MB** (8 goroutines) | **13–21× smaller** |
| **Cold start → `/api/health` 200** | >800 ms (import + 20 scripts) | **17.1–32.0 ms** | **12–47× faster** |
| **Deployment footprint** | Docker / 37 OS pkgs / 38 pip pkgs | **11.4 MiB** (`darwin/arm64`) | **Single static binary** |
| **5,000-device scan peak RSS** | ~55 MB spikes × 5.6 spawns/min | **31.2 MB** (0 interpreter spawns) | **Zero spawn churn** |
| **5,000-device SQLite reconcile** | Full-table JSON dump every 5s | **208–227 ms** (0.044 ms/device) | **Incremental & atomic** |
| **50k-event feed payload** | 11 MB JSON every 5s | **32 KB** on demand (0.24 ms query) | **~350× smaller** |
| **50 SSE + 500 concurrent HTTP** | — | **0 errors · 0 `SQLITE_BUSY` · 0 leaks** | **540 req/s @ 5k devices** |

- **SQLite concurrency**: Dedicated 8-connection read-only pool (`mode=ro`) for HTTP reads alongside a single WAL writer, plain ASCII `LIKE` search (1,355 req/s at 1k devices), and composite `(timestamp DESC, id DESC)` indexes.
- **SSE fan-out**: Frames are marshaled once per broadcast, with 15s write deadlines and 25s heartbeats to evict stuck clients cleanly.

---

## Key Features

### Discovery & Presence
- **Unprivileged LAN Discovery**: Bounded concurrent active IPv4 subnet sweeper (RFC 1918 only, `/8`–`/22` clamped to the host's actual `/24`, max 1,024 hosts) + OS neighbor cache (`arp -an` / `ndp -an` on macOS, `/proc/net/arp` / `ip neigh` on Linux) + optional root-owned `arp-scan` acceleration per interface.
- **Darwin-Aware Interface Filtering**: Automatically skips `lo*`, `utun*`, `awdl*`, `llw*`, `ap*`, `p2p*`, `bridge*`, `docker*`, `veth*`, and `anpi*` unless explicitly allowlisted.
- **Concurrent In-Process Name Enrichment**: Reverse DNS (PTR), pure-Go mDNS/Bonjour (`.local`), and pure-Go NetBIOS (`UDP:137` NBSTAT).
- **Embedded IEEE OUI Table + Online Refresh**: 38,184 vendors compressed in-binary (364 KB) with on-demand IEEE refresh (`POST /api/oui/refresh`) cached at `0600`, plus automatic Apple Private Wi-Fi (Locally Administered MAC / LAA) badging.
- **macOS Sleep/Wake Guard**: Detects wall-vs-monotonic clock divergence during host sleep and suppresses false "entire network offline" alert storms on wake.
- **Public WAN IP Monitor**: Tracks public IPv4 address and internet connectivity (`GET /api/wan`, header pill, alerts on WAN IP change or outage).
- **Native Go Router & Network Integrations** (configured in **Settings → Integrations**, write-only secrets, failure-safe so a temporary router/service hiccup never causes false offline storms):
  - **AsusWRT / AsusWRT-Merlin**: Pure-Go HTTP client (`login.cgi` + `get_clientlist()`) importing active clients, router nicknames, and vendors across main LAN, Wi-Fi, and AiMesh nodes.
  - **AdGuard Home**: Pure-Go REST client (`/control/dhcp/status` + `/control/clients`) importing DHCP leases and enriching LAN device hostnames even when DHCP is handled elsewhere.
  - **Tailscale**: Parses local `tailscale status --json` (auto-detects macOS `Tailscale.app` and Linux CLI) with deterministic synthetic LAA MACs (`02:73:...`) so online/offline tailnet peers participate in presence, sessions, and alerts.

### Explicit Presence State Machine

```mermaid
stateDiagram-v2
    [*] --> Unknown
    Unknown --> Online : Observed (NewDevice, OpenSession)
    Online --> Online : Observed (optional IPChanged)
    Online --> Grace : Missed (< OfflineGraceScans)
    Grace --> Online : Observed (reset MissedScans)
    Grace --> Grace : Missed (SleepWakeGuarded = no-op)
    Grace --> Offline : Missed (>= grace, !AlertDown, CloseSession)
    Grace --> Down : Missed (>= grace, AlertDown, CloseSession)
    Offline --> Online : Observed (Connected, OpenSession)
    Down --> Online : Observed (Connected, OpenSession)
    Online --> Archived : User archives (CloseSession)
    Offline --> Archived : User archives
    Archived --> Archived : Any scan trigger (inert)
```

Every transition is persisted atomically in a single SQLite transaction (`ApplyPresenceTransition`) that never overwrites user-owned fields (`customName`, `owner`, `type`, `comments`, `isFavorite`, `isArchived`, `alertDown`, `alertEvents`) and never resurrects deleted or archived devices.

### Inventory, Tools & Notifications
- **Embedded Dark-Mode Web UI**: 100% offline (zero CDN assets), live SSE updates, KPI filters, manual device add, bulk triage (Acknowledge New / Favorite / Archive / Alert Down), 24h Presence chart, System Info, and Settings.
- **Backups & Migration**: Hot consistent SQLite snapshots (`GET /api/backup/db` via `VACUUM INTO`), RFC 4180 CSV export, and CSV import supporting both NetAlertX-Go and upstream NetAlertX column headers.
- **Interactive NetTools**: Ping (Darwin/Linux flags), fast concurrent TCP Port Scanner, DNS Lookup, and directed-broadcast Wake-on-LAN right from the device drawer.
- **Notifications**: Webhook (JSON POST), ntfy, optional macOS `osascript` notifications, and live in-app SSE toasts (rate/concurrency bounded, no redirects, status-only error reporting).

---

## Quick Start

```bash
# Build for current OS
make build
./bin/netalertx

# Cross-compile for macOS Apple Silicon (arm64)
make build-darwin-arm64
```

Open `http://127.0.0.1:20211`.

---

## macOS Apple Silicon Deployment (`launchd`)

System `LaunchDaemon`s are automatically exempt from macOS Local Network privacy prompts (Apple TN3179) and run unattended across reboots and logouts.

```bash
git clone git@github.com:Joshlovellsmith/netalertx-go.git
cd netalertx-go
make build-darwin-arm64
./packaging/macos/install-macos.sh ./bin/netalertx-darwin-arm64
```

The installer preflights Mach-O and `plutil -lint`, enforces `root:wheel` + `0700` data/log directories, verifies `/api/health`, and rolls back automatically if startup fails. See [docs/DEPLOYMENT_MACOS.md](docs/DEPLOYMENT_MACOS.md) for LAN/Tailscale exposure, password setup, upgrades, backups, and uninstall instructions.

---

## Agent & CLI Management

NetAlertX-Go ships with **both** a built-in CLI (same binary) and a **Streamable HTTP MCP server** (`POST /mcp`, JSON-RPC 2.0) exposing 13 tools (`list_devices`, `get_device`, `add_device`, `update_device`, `bulk_update_devices`, `list_events`, `get_stats`, `get_wan_status`, `trigger_scan`, `wake_on_lan`, `ping_host`, `port_scan`, `dns_lookup`).

```bash
# Built-in CLI (auto-discovers local config.json token; pass --json for agents/scripts)
netalertx status --json
netalertx devices --status online --json
netalertx device update 00:11:22:33:44:55 --name "Mac mini" --owner "Homelab"
netalertx scan
netalertx wan --check
netalertx backup ~/netalertx-backup.db
```

See [docs/AGENT_MCP.md](docs/AGENT_MCP.md) for MCP client setup and full CLI/tool reference.

---

## Security Defaults

- **Loopback by default**: Listens on `127.0.0.1:20211` until you explicitly configure `listenAddr: "0.0.0.0"` and a `password`.
- **Session & API auth**: Constant-time password login (`POST /api/login`, rate-limited at 10 failures/5m) issuing HMAC-signed `HttpOnly; SameSite=Strict` cookies, `Authorization: Bearer <apiToken>` for full API/MCP access, and optional `readOnlyToken` (or `NETALERTX_READONLY_TOKEN`) scoped strictly to `GET` endpoints (excluding `/api/backup/db`).
- **Browser & secret defenses**: `Origin`/`Sec-Fetch-Site` + `Content-Type: application/json` CSRF enforcement, CSP + `X-Frame-Options: DENY` + `nosniff`, write-only secrets in `/api/config` (auto-cleared if their target URL changes without a new secret), `0600` config & SQLite permissions, and system-only `LaunchDaemon` `PATH` with absolute Darwin system binary paths.

---

## Development & Verification

```bash
make verify-fast   # gofmt, go vet, darwin/arm64 vet, golangci-lint, go test -race, node --check
make verify        # verify-fast + deadcode + darwin/arm64 & linux/amd64 builds + Chromium UI smoke
make fuzz          # Go fuzzers on mDNS, NBNS, and Darwin/Linux neighbor parsers
make vuln          # govulncheck call-graph vulnerability scan
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the full verification suite on both `ubuntu-latest` and native `macos-15` (Apple Silicon).

## License & Attribution

Licensed under the [GNU General Public License v3.0](LICENSE).

`netalertx-go` is an independent Go rewrite inspired by [NetAlertX](https://github.com/jokob-sk/NetAlertX) (GPL-3.0). It is not affiliated with or endorsed by the upstream NetAlertX project. OUI vendor data is sourced from the public IEEE Registration Authority MA-L registry.
