# Agent CLI & MCP Server Guide

NetAlertX-Go is built to be operated cleanly by both humans and AI agents via two native interfaces: a **built-in CLI** and a **Streamable HTTP MCP endpoint**.

---

## 1. Built-in CLI

The same `netalertx` binary acts as a CLI client whenever invoked with a subcommand. It automatically reads `NETALERTX_URL` (default `http://127.0.0.1:20211`) and `NETALERTX_TOKEN` (falling back to the local `config.json` `apiToken` when readable). Pass `--json` for machine-readable output.

```bash
# Fleet summary & scan state
netalertx status
netalertx status --json

# List & search devices
netalertx devices --status online
netalertx devices --new --json
netalertx devices --q "apple" --json

# Inspect, add, update, or delete a device
netalertx device get 00:11:22:33:44:55
netalertx device add 00:11:22:33:44:55 --name "Living Room TV" --owner "Home" --type "TV"
netalertx device update 00:11:22:33:44:55 --name "Apple TV 4K"
netalertx device delete 00:11:22:33:44:55

# Events, scans, WAN status
netalertx events --limit 25 --json
netalertx scan
netalertx wan
netalertx wan --check

# Interactive NetTools
netalertx wol 00:11:22:33:44:55
netalertx ping 192.168.1.1
netalertx portscan 192.168.1.50
netalertx dns 192.168.1.50

# Maintenance
netalertx backup ~/netalertx-backup.db
netalertx oui-refresh
```

---

## 2. Streamable HTTP MCP Server (`POST /mcp`)

NetAlertX-Go exposes a standard **MCP JSON-RPC 2.0** endpoint at `POST /mcp` (protocol version `2025-03-26`).

- **Authentication**: When `password` is set in `config.json`, send `Authorization: Bearer <apiToken>` (find `apiToken` in your `config.json`) for full read/write access (including `POST /mcp`). For read-only monitoring scripts or nightly review agents, you can set an optional `readOnlyToken` in `config.json` (or `NETALERTX_READONLY_TOKEN`); `Authorization: Bearer <readOnlyToken>` is allowed only on `GET` endpoints (excluding `/api/backup/db`) and returns `403` on writes, `/api/backup/db`, and `/mcp`. When running on loopback without a password, no header is required.

### Example Client Configuration

```json
{
  "mcpServers": {
    "netalertx": {
      "url": "http://127.0.0.1:20211/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_API_TOKEN"
      }
    }
  }
}
```

### Quick `curl` Smoke Test

```bash
curl -sS -X POST http://127.0.0.1:20211/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Exposed MCP Tools (13)

| Tool | Description |
|---|---|
| `list_devices` | List/filter devices (`status`, `q`, `favorite`, `new`, `archived`, `random`) |
| `get_device` | Fetch a single device by `mac` |
| `add_device` | Manually register a device (`mac`, optional `customName`, `lastIP`, `owner`, `type`, `comments`, `isFavorite`, `alertDown`) |
| `update_device` | Update editable metadata and alert flags for a `mac` |
| `bulk_update_devices` | Apply a `DeviceUpdate` atomically across a list of `macs` |
| `list_events` | Fetch recent presence/IP-change events (`mac`, `type`, `limit`) |
| `get_stats` | Fetch aggregate online/offline/down/new/favorite/random-MAC counts & scan state |
| `get_wan_status` | Fetch current public WAN IP and internet connectivity status |
| `trigger_scan` | Run an immediate LAN discovery scan and return the `ScanSummary` |
| `wake_on_lan` | Send a directed-broadcast Wake-on-LAN magic packet to `mac` |
| `ping_host` | Ping an IP or hostname from the NetAlertX-Go host |
| `port_scan` | Run a bounded concurrent TCP port scan against a LAN `host` |
| `dns_lookup` | Run forward or reverse DNS lookup for a `host` |
