# NetAlertX-Go

A fast, native, single-binary Go rewrite of NetAlertX designed for **macOS Apple Silicon (arm64)** and Linux.

Zero Python, zero PHP, zero nginx, zero supercronic, zero CGO. One static binary with an embedded SQLite WAL store, embedded 38k-entry IEEE OUI database, concurrent in-process network scanners, SSE live updates, and an embedded dark-mode web UI.

## Key Features

- **Single Native Binary**: Cross-compiles cleanly with `CGO_ENABLED=0` to `darwin/arm64`, `darwin/amd64`, and `linux/amd64`.
- **High-ROI In-Process Scanners**:
  - **Darwin/Linux Interface Discovery**: Automatically skips `lo*`, `utun*`, `awdl*`, `llw*`, `ap*`, `p2p*`, `docker*`, `veth*`; identifies default interface and local host.
  - **Unprivileged Active Subnet Sweeper + OS Neighbor Cache**: Populates the kernel ARP/NDP table concurrently and parses macOS `arp -an` / `ndp -an` (or Linux `/proc/net/arp` / `ip neigh`) — works out of the box without root or `/dev/bpf*`.
  - **Optional `arp-scan` Acceleration**: Automatically uses Homebrew `arp-scan` when available and permitted, with seamless fallback.
  - **Concurrent Name Enrichment**: Pure-Go Reverse DNS (PTR), mDNS / Bonjour (`224.0.0.251:5353`), and NetBIOS (`UDP:137` NBSTAT).
  - **Embedded IEEE OUI Database**: 38,184 vendor prefixes compressed in-binary (~364 KB) + automatic Apple Private Wi-Fi / Locally Administered MAC (LAA) detection.
- **Presence Engine & macOS Sleep/Wake Guard**:
  - Tracks Online, Offline (with configurable grace scans), Down alerts, New Devices, IP Changes, Sessions, and Online History.
  - Detects system sleep/wake clock jumps and suppresses false "entire network offline" alert storms.
- **Notifications**: Webhook (JSON POST), ntfy, macOS native notifications, and real-time in-app SSE toasts.
- **Interactive NetTools**: Wake-on-LAN (pure-Go magic packet), Ping, fast concurrent TCP Port Scanner, and DNS Lookup right from the device drawer.

## Quick Start

```bash
# Build for current OS
make build
./bin/netalertx

# Cross-compile for macOS Apple Silicon (arm64)
make build-darwin-arm64
```

Open `http://localhost:20211`.

## Install on macOS (LaunchDaemon)

System `LaunchDaemon`s are automatically exempt from macOS Local Network privacy prompts (Apple TN3179) and survive reboot/logout:

```bash
./packaging/macos/install-macos.sh ./bin/netalertx-darwin-arm64
```

Optional faster L2 scanning on macOS:
```bash
brew install arp-scan
```

## Development

```bash
make test   # go test -race ./...
make vet    # go vet ./...
```
