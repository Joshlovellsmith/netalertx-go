# NetAlertX-Go Status

## Current State
Native Go v0.2 — hardened, fuzz-tested, and verified end-to-end:
- **Zero-CGO single static binary** targeting `darwin/arm64` (Apple Silicon, 12 MB), `darwin/amd64`, and `linux/amd64`.
- **Explicit Device Presence State Machine** (`internal/scanner/presence.go`): Pure deterministic `TransitionPresence` covering all 6 states (`unknown`, `online`, `grace`, `offline`, `down`, `archived`) × triggers (`observed`, `missed`) with explicit session open/close actions, macOS sleep/wake storm guard, 15 table-driven state tests, and session-balance invariant verification.
- **Network & System Safety Hardening**:
  - `SweepSubnets` strictly enforces RFC 1918 LAN-only targets, clamps `/8`–`/22` to `/24`, caps total hosts (1,024), workers (32), and wall time (10s).
  - `PortScan` caps ports (1,024) and duration (10s); `Ping` rejects flag injection.
  - 3 Go fuzzers (`FuzzParseDNSPTRResponse`, `FuzzParseNBNSResponse`, `FuzzParseNeighborOutputs`) verified across 1M+ executions with zero crashes/hangs.
  - Hardened atomic `0600` config persistence, constant-time auth check (non-empty token), redacted password in `/api/config`, clean SSE shutdown (`SSEBroker.Close()`), and 15s write deadline + 25s heartbeat to evict stuck SSE clients.
- **Automated Verification & CI**:
  - `make verify-fast` (`gofmt`, `go vet`, `GOOS=darwin GOARCH=arm64 go vet`, `golangci-lint` v2 with `gosec`/`exhaustive`/`noctx`/`bodyclose`/`sqlclosecheck`/`rowserrcheck`/`gocritic`/`revive`, `go test -race ./...`, `node --check`)
  - `make deadcode` (unreachable function check — zero dead code)
  - `make vuln` (`govulncheck ./...` call-graph vulnerability scanner — zero third-party CVEs)
  - `make fuzz` (smoke fuzz pass on packet/neighbor parsers)
  - `make ui-smoke` (zero-dep headless Chromium smoke test verifying dashboard + all tabs load with zero JS exceptions or console errors)
  - `make verify` (full local verification + `deadcode` + `darwin/arm64` and `linux/amd64` cross-builds + `ui-smoke`)
  - `.github/workflows/ci.yml` on push/PR to `main`.

## Next Steps
- Deploy `bin/netalertx-darwin-arm64` to the Mac mini (`joshuas-mac-mini-5`) and verify live `arp -an` / `ndp -an` / active sweep / optional `brew install arp-scan` + `launchd` startup.
- Optionally add write-only secret handling for `webhookAuth`/`ntfyToken`/`apiToken` in `GET /api/config`.
- Optionally add high-value router/controller scanners (UniFi, Tailscale, Pi-hole API, OpenWrt) as native Go modules.
