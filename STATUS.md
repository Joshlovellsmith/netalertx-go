# NetAlertX-Go Status

## Current State
**Deployment-ready (v1.0)** — hardened, benchmarked, and equipped with native agent CLI + Streamable HTTP MCP server:
- **Zero-CGO single static binary** targeting `darwin/arm64` (Apple Silicon), `darwin/amd64`, and `linux/amd64`.
- **Performance & Scale**:
  - 8-connection read-only SQLite pool (`mode=ro` via `file:` URI) alongside the single WAL writer, plain ASCII `LIKE` search, composite `(timestamp DESC, id DESC)` and `(mac, started_at DESC, id DESC)` indexes, and single-marshal SSE frame broadcasting.
  - ~23.8 MB idle RSS, 17–32 ms cold start, 0 errors / 0 `SQLITE_BUSY` / 0 goroutine leaks under 50-SSE + 500-HTTP stress at 1k–5k devices.
- **High-ROI Features**:
  - **Discovery & Presence**: Unprivileged active LAN sweep + Darwin/Linux neighbor cache + optional root-verified `arp-scan`, DNS/mDNS/NBNS enrichment, embedded 38k-entry IEEE OUI table + online refresh (`POST /api/oui/refresh`), LAA Private Wi-Fi flagging, explicit `TransitionPresence` state machine with host sleep/wake guard, atomic `ApplyPresenceTransition` SQLite tx.
  - **Public WAN Monitor**: Tracks public IPv4 & internet connectivity (`GET /api/wan`, `POST /api/wan/check`, header WAN pill, alerts on WAN IP change/outage).
  - **Inventory & Maintenance**: Manual device add (`POST /api/devices`), bulk triage (`POST /api/devices/bulk`), RFC 4180 CSV export & NetAlertX-compatible CSV import, hot `VACUUM INTO` SQLite backup (`GET /api/backup/db`), IPv6 + DNS Lookup in the device drawer.
  - **Agent Management (CLI + MCP)**:
    - Built-in CLI subcommands (`netalertx status|devices|device|events|scan|wan|wol|ping|portscan|dns|backup|oui-refresh`, all supporting `--json` and auto token discovery).
    - Built-in Streamable HTTP MCP JSON-RPC 2.0 endpoint at `POST /mcp` exposing 13 tools (`list_devices`, `get_device`, `add_device`, `update_device`, `bulk_update_devices`, `list_events`, `get_stats`, `get_wan_status`, `trigger_scan`, `wake_on_lan`, `ping_host`, `port_scan`, `dns_lookup`).
  - **Native Integrations**: Pure-Go **AsusWRT / Merlin** (`login.cgi` + `get_clientlist()`), **AdGuard Home** (`/control/dhcp/status` + `/control/clients` hostname enrichment), and **Tailscale** (`tailscale status --json` with deterministic synthetic LAA MACs) — all failure-safe, write-only secrets in `/api/config` (auto-cleared on target URL change), and configurable in Settings UI.
  - **Scoped Auth**: Optional `readOnlyToken` (`NETALERTX_READONLY_TOKEN`) for `GET`-only API access (excluding `/api/backup/db`) alongside password login and full `apiToken`.
- **Verification & CI**: `make verify` (`gofmt`, `go vet`, `GOOS=darwin GOARCH=arm64 go vet`, `golangci-lint` v2 [0 issues], `go test -race ./...`, `secrets-check` via Gitleaks + PII/forbidden-file guard, `deadcode` [0 unreachable], `node --check`, cross-builds, headless Chromium `ui-smoke`) + `make fuzz` + `make install-hooks` (pre-commit secrets/PII hook) + Ubuntu, `secrets-pii`, & `macos-15` (arm64) CI + GitHub Secret Scanning & Push Protection.
- **Documentation**: `README.md` (benchmarks, architecture, Mermaid state machine, quick start), `docs/DEPLOYMENT_MACOS.md` (macOS LaunchDaemon install/LAN/rollback/migration runbook), `docs/AGENT_MCP.md` (CLI + 13-tool MCP server reference).

## Next Steps
- Deploy clean `bin/netalertx-darwin-arm64` to an Apple Silicon Mac via `./packaging/macos/install-macos.sh` and configure AsusWRT / AdGuard Home / Tailscale in Settings.
