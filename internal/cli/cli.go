package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

// IsSubcommand reports whether arg is a known CLI subcommand (rather than a server flag).
func IsSubcommand(arg string) bool {
	switch arg {
	case "status", "devices", "device", "events", "scan", "wan",
		"wol", "ping", "portscan", "dns", "backup", "oui-refresh", "help":
		return true
	default:
		return false
	}
}

type client struct {
	baseURL string
	token   string
	http    *http.Client
}

func newClient(baseURL, token, configPath string) *client {
	if baseURL == "" {
		baseURL = os.Getenv("NETALERTX_URL")
	}
	if baseURL == "" {
		baseURL = "http://127.0.0.1:20211"
	}
	baseURL = strings.TrimRight(baseURL, "/")

	if token == "" {
		token = os.Getenv("NETALERTX_TOKEN")
	}
	if token == "" {
		// Best-effort read of local config.json so local agents/operators don't have to pass --token.
		if mgr, err := config.Load(configPath); err == nil {
			token = mgr.Get().APIToken
		}
	}
	return &client{
		baseURL: baseURL,
		token:   token,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *client) do(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return nil, 0, err
	}
	if body != nil || method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		return data, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, resp.StatusCode, nil
}

// Run executes a CLI subcommand against a running NetAlertX-Go daemon.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printUsage(stdout)
		return nil
	}

	cmd := args[0]
	fs := flag.NewFlagSet("netalertx "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		baseURL    = fs.String("url", "", "daemon URL (default $NETALERTX_URL or http://127.0.0.1:20211)")
		token      = fs.String("token", "", "API bearer token (default $NETALERTX_TOKEN or local config)")
		configPath = fs.String("config", "", "path to local config.json for auto token discovery")
		jsonOut    = fs.Bool("json", false, "output raw JSON")
		// command-specific flags
		statusF      = fs.String("status", "", "filter devices by status (online|offline|down)")
		queryF       = fs.String("q", "", "search query")
		newOnly      = fs.Bool("new", false, "filter new devices (devices) or set isNew (device update)")
		favOnly      = fs.Bool("favorite", false, "filter favorite devices (devices) or set isFavorite (device update)")
		alertDownF   = fs.Bool("alert-down", false, "alert when device goes down (device update)")
		alertEventsF = fs.Bool("alert-events", false, "alert on device events (device update)")
		archivedF    = fs.Bool("archived", false, "archive or unarchive device (device update)")
		staticIPF    = fs.Bool("static-ip", false, "mark device as having a static IP (device update)")
		limitF       = fs.Int("limit", 50, "max items to return")
		macF         = fs.String("mac", "", "device MAC address")
		nameF        = fs.String("name", "", "custom device name")
		ownerF       = fs.String("owner", "", "device owner")
		typeF        = fs.String("type", "", "device type")
		ipF          = fs.String("ip", "", "device IP address")
		commentF     = fs.String("comments", "", "device comments")
		checkF       = fs.Bool("check", false, "trigger an immediate WAN check")
	)

	rest, err := parseInterleaved(fs, args[1:])
	if err != nil {
		return err
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	c := newClient(*baseURL, *token, *configPath)

	switch cmd {
	case "status":
		data, _, err := c.do(ctx, http.MethodGet, "/api/stats", nil)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeRaw(stdout, data)
		}
		var st model.DashboardStats
		if err := json.Unmarshal(data, &st); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "Total: %d  Online: %d  Offline: %d  Down: %d  New: %d  Favorites: %d  RandomMAC: %d\n",
			st.Total, st.Online, st.Offline, st.Down, st.NewDevices, st.Favorites, st.RandomMACs)
		_, _ = fmt.Fprintf(stdout, "Scans: %d  Running: %v  LastScan: %s (%dms)\n",
			st.ScanCount, st.ScanRunning, st.LastScanAt.Format(time.RFC3339), st.LastScanMS)
		return nil

	case "devices":
		q := url.Values{}
		if *statusF != "" {
			q.Set("status", *statusF)
		}
		if *queryF != "" {
			q.Set("q", *queryF)
		}
		if *newOnly {
			q.Set("new", "true")
		}
		if *favOnly {
			q.Set("favorite", "true")
		}
		path := "/api/devices"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		data, _, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeRaw(stdout, data)
		}
		var devs []model.Device
		if err := json.Unmarshal(data, &devs); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "STATUS\tNAME\tIP\tMAC\tVENDOR")
		for _, d := range devs {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Status, d.DisplayName(), d.LastIP, d.MAC, d.Vendor)
		}
		return tw.Flush()

	case "device":
		if len(rest) < 1 {
			return fmt.Errorf("usage: netalertx device <get|add|update|delete> <mac> [flags]")
		}
		action := rest[0]
		targetMAC := *macF
		if len(rest) >= 2 && targetMAC == "" {
			targetMAC = rest[1]
		}
		switch action {
		case "get":
			if targetMAC == "" {
				return fmt.Errorf("mac required")
			}
			data, _, err := c.do(ctx, http.MethodGet, "/api/devices/"+url.PathEscape(targetMAC), nil)
			if err != nil {
				return err
			}
			return writeRaw(stdout, data)
		case "add":
			if targetMAC == "" {
				return fmt.Errorf("mac required")
			}
			body := map[string]any{
				"mac":        targetMAC,
				"customName": *nameF,
				"lastIP":     *ipF,
				"owner":      *ownerF,
				"type":       *typeF,
				"comments":   *commentF,
			}
			data, _, err := c.do(ctx, http.MethodPost, "/api/devices", body)
			if err != nil {
				return err
			}
			return writeRaw(stdout, data)
		case "update":
			if targetMAC == "" {
				return fmt.Errorf("mac required")
			}
			upd := model.DeviceUpdate{}
			if setFlags["name"] {
				upd.CustomName = nameF
			}
			if setFlags["owner"] {
				upd.Owner = ownerF
			}
			if setFlags["type"] {
				upd.Type = typeF
			}
			if setFlags["comments"] {
				upd.Comments = commentF
			}
			if setFlags["favorite"] {
				upd.IsFavorite = favOnly
			}
			if setFlags["alert-down"] {
				upd.AlertDown = alertDownF
			}
			if setFlags["alert-events"] {
				upd.AlertEvents = alertEventsF
			}
			if setFlags["archived"] {
				upd.IsArchived = archivedF
			}
			if setFlags["static-ip"] {
				upd.StaticIP = staticIPF
			}
			if setFlags["new"] {
				upd.IsNew = newOnly
			}
			data, _, err := c.do(ctx, http.MethodPatch, "/api/devices/"+url.PathEscape(targetMAC), upd)
			if err != nil {
				return err
			}
			return writeRaw(stdout, data)
		case "delete":
			if targetMAC == "" {
				return fmt.Errorf("mac required")
			}
			_, _, err := c.do(ctx, http.MethodDelete, "/api/devices/"+url.PathEscape(targetMAC), nil)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(stdout, "deleted %s\n", targetMAC)
			return nil
		default:
			return fmt.Errorf("unknown device action %q (use get|add|update|delete)", action)
		}

	case "events":
		q := url.Values{}
		q.Set("limit", fmt.Sprintf("%d", *limitF))
		if *macF != "" {
			q.Set("mac", *macF)
		}
		data, _, err := c.do(ctx, http.MethodGet, "/api/events?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeRaw(stdout, data)
		}
		var evs []model.Event
		if err := json.Unmarshal(data, &evs); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "TIME\tTYPE\tDEVICE\tIP\tDETAILS")
		for _, ev := range evs {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
				ev.Timestamp.Format(time.RFC3339), ev.Type, ev.DeviceName, ev.IP, ev.Details)
		}
		return tw.Flush()

	case "scan":
		data, _, err := c.do(ctx, http.MethodPost, "/api/scan", nil)
		if err != nil {
			return err
		}
		return writeRaw(stdout, data)

	case "wan":
		method, path := http.MethodGet, "/api/wan"
		if *checkF {
			method, path = http.MethodPost, "/api/wan/check"
		}
		data, _, err := c.do(ctx, method, path, nil)
		if err != nil {
			return err
		}
		return writeRaw(stdout, data)

	case "wol":
		if len(rest) < 1 {
			return fmt.Errorf("usage: netalertx wol <mac>")
		}
		data, _, err := c.do(ctx, http.MethodPost, "/api/tools/wol", map[string]string{"mac": rest[0]})
		if err != nil {
			return err
		}
		return writeRaw(stdout, data)

	case "ping":
		if len(rest) < 1 {
			return fmt.Errorf("usage: netalertx ping <host>")
		}
		data, _, err := c.do(ctx, http.MethodPost, "/api/tools/ping", map[string]string{"host": rest[0]})
		if err != nil {
			return err
		}
		return writeRaw(stdout, data)

	case "portscan":
		if len(rest) < 1 {
			return fmt.Errorf("usage: netalertx portscan <host>")
		}
		data, _, err := c.do(ctx, http.MethodPost, "/api/tools/portscan", map[string]string{"host": rest[0]})
		if err != nil {
			return err
		}
		return writeRaw(stdout, data)

	case "dns":
		if len(rest) < 1 {
			return fmt.Errorf("usage: netalertx dns <host>")
		}
		data, _, err := c.do(ctx, http.MethodPost, "/api/tools/dns", map[string]string{"host": rest[0]})
		if err != nil {
			return err
		}
		return writeRaw(stdout, data)

	case "backup":
		dst := "netalertx-backup.db"
		if len(rest) >= 1 {
			dst = rest[0]
		}
		data, _, err := c.do(ctx, http.MethodGet, "/api/backup/db", nil)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "saved backup to %s (%d bytes)\n", dst, len(data))
		return nil

	case "oui-refresh":
		data, _, err := c.do(ctx, http.MethodPost, "/api/oui/refresh", nil)
		if err != nil {
			return err
		}
		return writeRaw(stdout, data)

	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// parseInterleaved parses flags and positional arguments in any order,
// stopping flag parsing after a literal "--" terminator.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	rem := args
	for len(rem) > 0 {
		if err := fs.Parse(rem); err != nil {
			return nil, err
		}
		tail := fs.Args()
		if len(tail) == 0 {
			break
		}
		idx := len(rem) - len(tail)
		if idx > 0 && rem[idx-1] == "--" {
			pos = append(pos, tail...)
			break
		}
		pos = append(pos, tail[0])
		rem = tail[1:]
	}
	return pos, nil
}

func writeRaw(w io.Writer, data []byte) error {
	_, err := w.Write(data)
	if err == nil && (len(data) == 0 || data[len(data)-1] != '\n') {
		_, err = w.Write([]byte{'\n'})
	}
	return err
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `NetAlertX-Go CLI (talks to a running daemon; pass --json for machine output)

Usage:
  netalertx [server flags]             Start the NetAlertX-Go server daemon
  netalertx <command> [flags] [args]   Manage a running daemon

Commands:
  status                    Show fleet stats and scan status
  devices                   List devices (--status, --q, --new, --favorite, --json)
  device <get|add|update|delete> <mac>  Inspect or manage a single device
                            (update flags: --name, --owner, --type, --comments,
                             --favorite, --alert-down, --alert-events,
                             --archived, --static-ip, --new)
  events                    List recent events (--mac, --limit, --json)
  scan                      Trigger an immediate network scan
  wan                       Show WAN IP / connectivity status (--check to refresh)
  wol <mac>                 Send Wake-on-LAN magic packet
  ping <host>               Ping a host from the daemon
  portscan <host>           Run fast TCP port scan from the daemon
  dns <host>                Run DNS lookup from the daemon
  backup [file.db]          Download a consistent SQLite backup snapshot
  oui-refresh               Refresh the IEEE OUI vendor database from IEEE

Global CLI flags (after command):
  --url     Daemon base URL (default $NETALERTX_URL or http://127.0.0.1:20211)
  --token   API bearer token (default $NETALERTX_TOKEN or local config.json)
  --json    Output raw JSON
`)
}
