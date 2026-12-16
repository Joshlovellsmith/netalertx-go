# NetAlertX-Go Status

## Current State
**Deployment-ready (v1.0-rc1)** — all P0 and P1 findings from dual adversarial reviews (security/API/UI + macOS arm64 networking/state-machine/launchd) fixed and verified:
- **Zero-CGO single static binary** targeting `darwin/arm64` (Apple Silicon), `darwin/amd64`, and `linux/amd64`.
- **Security & Auth**:
  - Defaults to loopback (`127.0.0.1:20211`); setting `password` in `config.json` enables constant-time login (`POST /api/login`), HMAC-signed `HttpOnly; SameSite=Strict` session cookies (rate-limited at 10 failures / 5m), and a modal sign-in UI.
  - CSRF defense (`Origin` / `Sec-Fetch-Site` + `application/json` enforcement on writes), CSP + `X-Frame-Options: DENY` + `nosniff`, write-only secrets (`hasPassword`, `hasWebhookAuth`, `hasNtfyToken` + explicit clear flags).
  - SSRF/redirect hardening on notifications (no redirects, status-only errors, max 4 concurrent sends, respects `AlertEvents` & `!IsArchived`).
  - System-only `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`) + `Umask 0077` in `LaunchDaemon`, absolute Darwin binary paths (`/sbin/ping`, `/usr/sbin/arp`, `/usr/sbin/ndp`, `/usr/bin/osascript`), root-owned `arp-scan` verification, `0600` config & SQLite permissions.
- **Presence State Machine & SQLite Atomicity**:
  - Pure explicit `TransitionPresence` state machine (`internal/scanner/presence.go`) with 15 transition tests + session-balance invariant.
  - Atomic `ApplyPresenceTransition` SQLite transaction preserving user-owned columns (`custom_name`, `owner`, `comments`, `is_favorite`, `is_archived`, `alert_*`) and never resurrecting deleted/archived devices; archiving atomically closes open sessions.
  - Fixed `/16`→`/24` unmasked host CIDR clamping, per-interface bounded `arp-scan` fallback, active-over-stale observation merge, `wakeGap` slow-scan detection, directed-broadcast Wake-on-LAN, and clean shutdown ordering (`engineWG.Wait()` before `notifier.Wait()` and `st.Close()`).
- **Automated Verification & CI**:
  - `make verify` (`gofmt`, `go vet`, `GOOS=darwin GOARCH=arm64 go vet`, `golangci-lint` v2 [0 issues], `go test -race ./...`, `node --check`, `deadcode` [0 unreachable], cross-builds, headless Chromium `ui-smoke`).
  - `make fuzz` (3 Go fuzzers: mDNS, NBNS, Darwin/Linux neighbor parsers).
  - `.github/workflows/ci.yml` runs on both `ubuntu-latest` and native `macos-15` (arm64).

## Next Steps
- Deploy clean `bin/netalertx-darwin-arm64` to Mac mini (`joshuas-mac-mini-5`) via `./packaging/macos/install-macos.sh`.
- Optionally add router/controller scanners (UniFi, Tailscale, Pi-hole API, OpenWrt) as native Go modules.
