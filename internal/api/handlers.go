package api

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
	"github.com/Joshlovellsmith/netalertx-go/internal/scanner"
	"github.com/Joshlovellsmith/netalertx-go/internal/store"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"uptimeSec": int64(time.Since(s.startedAt).Seconds()),
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.GetDashboardStats(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.engine != nil {
		running, lastAt, lastMS, count := s.engine.Status()
		stats.ScanRunning = running
		if !lastAt.IsZero() {
			stats.LastScanAt = lastAt
		}
		stats.LastScanMS = lastMS
		if count > stats.ScanCount {
			stats.ScanCount = count
		}
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	hostname, _ := os.Hostname()
	cfg := s.cfgMgr.Get()
	ifaces, _ := scanner.DiscoverInterfaces(cfg.Interfaces)

	ouiCount := 0
	if s.ouiDB != nil {
		ouiCount = s.ouiDB.Count()
	}

	info := model.SystemInfo{
		Hostname:     hostname,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		NumCPU:       runtime.NumCPU(),
		GoVersion:    runtime.Version(),
		UptimeSec:    int64(time.Since(s.startedAt).Seconds()),
		MemoryMB:     float64(mem.Alloc) / (1024 * 1024),
		Goroutines:   runtime.NumGoroutine(),
		DBSizeBytes:  s.store.DBSizeBytes(),
		OUIEntries:   ouiCount,
		ArpScanAvail: scanner.ArpScanAvailable(),
		Interfaces:   ifaces,
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	hours := parseIntQuery(r, "hours", 24)
	if hours < 1 {
		hours = 24
	}
	if hours > 24*90 {
		hours = 24 * 90
	}
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour)
	pts, err := s.store.ListOnlineHistory(r.Context(), since, 2000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if pts == nil {
		pts = []model.OnlineHistoryPoint{}
	}
	writeJSON(w, http.StatusOK, pts)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := store.DeviceFilter{
		Status:        q.Get("status"),
		Query:         q.Get("q"),
		FavoritesOnly: q.Get("favorite") == "true" || q.Get("favorite") == "1",
		NewOnly:       q.Get("new") == "true" || q.Get("new") == "1",
		RandomMACOnly: q.Get("random") == "true" || q.Get("random") == "1",
	}
	switch q.Get("archived") {
	case "true", "1":
		t := true
		filter.Archived = &t
	case "false", "0":
		f := false
		filter.Archived = &f
	}
	devs, err := s.store.ListDevices(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if devs == nil {
		devs = []model.Device{}
	}
	writeJSON(w, http.StatusOK, devs)
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	mac := model.NormalizeMAC(r.PathValue("mac"))
	if mac == "" {
		writeError(w, http.StatusBadRequest, "invalid mac")
		return
	}
	dev, err := s.store.GetDevice(r.Context(), mac)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	mac := model.NormalizeMAC(r.PathValue("mac"))
	if mac == "" {
		writeError(w, http.StatusBadRequest, "invalid mac")
		return
	}
	var upd model.DeviceUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&upd); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	dev, err := s.store.UpdateDevice(r.Context(), mac, upd)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	mac := model.NormalizeMAC(r.PathValue("mac"))
	if mac == "" {
		writeError(w, http.StatusBadRequest, "invalid mac")
		return
	}
	err := s.store.DeleteDevice(r.Context(), mac)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeviceSessions(w http.ResponseWriter, r *http.Request) {
	mac := model.NormalizeMAC(r.PathValue("mac"))
	if mac == "" {
		writeError(w, http.StatusBadRequest, "invalid mac")
		return
	}
	limit := parseIntQuery(r, "limit", 50)
	sessions, err := s.store.ListSessions(r.Context(), mac, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sessions == nil {
		sessions = []model.Session{}
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) handleDeviceEvents(w http.ResponseWriter, r *http.Request) {
	mac := model.NormalizeMAC(r.PathValue("mac"))
	if mac == "" {
		writeError(w, http.StatusBadRequest, "invalid mac")
		return
	}
	limit := parseIntQuery(r, "limit", 50)
	events, err := s.store.ListEvents(r.Context(), mac, "", limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if events == nil {
		events = []model.Event{}
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	mac := q.Get("mac")
	if mac != "" {
		if norm := model.NormalizeMAC(mac); norm != "" {
			mac = norm
		}
	}
	limit := parseIntQuery(r, "limit", 200)
	events, err := s.store.ListEvents(r.Context(), mac, q.Get("type"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if events == nil {
		events = []model.Event{}
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleTriggerScan(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		writeError(w, http.StatusServiceUnavailable, "scanner engine unavailable")
		return
	}
	// Detach from the request so closing the tab never aborts a scan mid-reconcile.
	summary, err := s.engine.TriggerScan(context.WithoutCancel(r.Context()))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

// configView is the API shape of the config: secrets are write-only, shadowed by empty omitempty fields
// and replaced with has* indicators.
type configView struct {
	config.Config
	APIToken           string `json:"apiToken,omitempty"`
	ReadOnlyToken      string `json:"readOnlyToken,omitempty"`
	Password           string `json:"password,omitempty"`
	WebhookAuth        string `json:"webhookAuth,omitempty"`
	NtfyToken          string `json:"ntfyToken,omitempty"`
	AsusPassword       string `json:"asusPassword,omitempty"`
	AdGuardPassword    string `json:"adguardPassword,omitempty"`
	HasReadOnlyToken   bool   `json:"hasReadOnlyToken"`
	HasPassword        bool   `json:"hasPassword"`
	HasWebhookAuth     bool   `json:"hasWebhookAuth"`
	HasNtfyToken       bool   `json:"hasNtfyToken"`
	HasAsusPassword    bool   `json:"hasAsusPassword"`
	HasAdGuardPassword bool   `json:"hasAdGuardPassword"`
}

// publicConfig returns c with every secret redacted and replaced by a presence flag.
func publicConfig(c config.Config) configView {
	v := configView{
		HasReadOnlyToken: c.ReadOnlyToken != "",
		HasPassword:      c.Password != "",
		HasWebhookAuth:   c.WebhookAuth != "",
		HasNtfyToken:     c.NtfyToken != "",

		HasAsusPassword:    c.AsusPassword != "",
		HasAdGuardPassword: c.AdGuardPassword != "",
	}
	c.APIToken, c.ReadOnlyToken, c.Password, c.WebhookAuth, c.NtfyToken = "", "", "", "", ""
	c.AsusPassword, c.AdGuardPassword = "", ""
	v.Config = c
	return v
}

// configUpdate is the PUT /api/config body; empty secrets keep the stored value unless the clear flag is set.
type configUpdate struct {
	config.Config
	ClearWebhookAuth bool `json:"clearWebhookAuth"`
	ClearNtfyToken   bool `json:"clearNtfyToken"`

	ClearAsusPassword    bool `json:"clearAsusPassword,omitempty"`
	ClearAdGuardPassword bool `json:"clearAdGuardPassword,omitempty"`
}

// validateConfigUpdate trims and checks subnets and notification URLs, returning a client-facing error.
func validateConfigUpdate(u *configUpdate) error {
	if u.Subnets != nil {
		subnets := make([]string, 0, len(u.Subnets))
		for _, raw := range u.Subnets {
			sn := strings.TrimSpace(raw)
			if sn == "" {
				continue
			}
			if _, err := netip.ParsePrefix(sn); err != nil {
				return fmt.Errorf("invalid subnet %q: use CIDR notation such as 192.168.1.0/24", sn)
			}
			subnets = append(subnets, sn)
		}
		u.Subnets = subnets
	}
	u.WebhookURL = strings.TrimSpace(u.WebhookURL)
	u.NtfyURL = strings.TrimSpace(u.NtfyURL)
	if !validHTTPURL(u.WebhookURL) {
		return errors.New("webhookURL must be an http or https URL with a host")
	}
	if !validHTTPURL(u.NtfyURL) {
		return errors.New("ntfyURL must be an http or https URL with a host")
	}
	u.AsusURL = strings.TrimSpace(u.AsusURL)
	u.AdGuardURL = strings.TrimSpace(u.AdGuardURL)
	if !validHTTPURL(u.AsusURL) {
		return errors.New("asusURL must be an http or https URL with a host")
	}
	if !validHTTPURL(u.AdGuardURL) {
		return errors.New("adguardURL must be an http or https URL with a host")
	}
	return nil
}

// validHTTPURL reports whether s is empty or an absolute http/https URL with a host.
func validHTTPURL(s string) bool {
	if s == "" {
		return true
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// updatedSecret applies a write-only secret update: clear removes it, a non-empty incoming value replaces it,
// a changed target URL clears it when no new secret is supplied, and otherwise a blank input keeps the stored value.
func updatedSecret(stored, incoming string, clear, urlChanged bool) string {
	switch {
	case clear:
		return ""
	case incoming != "":
		return incoming
	case urlChanged:
		return ""
	default:
		return stored
	}
}

// handleGetConfig returns the current configuration with secrets redacted.
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, publicConfig(s.cfgMgr.Get()))
}

// handleUpdateConfig validates and applies the user-editable settings; server, storage and auth fields are never written.
func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var incoming configUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&incoming); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if err := validateConfigUpdate(&incoming); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err := s.cfgMgr.Update(func(c *config.Config) {
		if incoming.ScanIntervalSec >= 10 {
			c.ScanIntervalSec = incoming.ScanIntervalSec
		}
		if incoming.OfflineGraceScans >= 1 {
			c.OfflineGraceScans = incoming.OfflineGraceScans
		}
		c.ActiveSweep = incoming.ActiveSweep
		c.UseArpScan = incoming.UseArpScan
		c.EnableMDNS = incoming.EnableMDNS
		c.EnableNBNS = incoming.EnableNBNS
		c.EnableDNS = incoming.EnableDNS
		c.SleepWakeGuard = incoming.SleepWakeGuard
		if incoming.EventRetentionDays > 0 {
			c.EventRetentionDays = incoming.EventRetentionDays
		}
		if incoming.HistoryRetentionDay > 0 {
			c.HistoryRetentionDay = incoming.HistoryRetentionDay
		}
		if incoming.Subnets != nil {
			c.Subnets = incoming.Subnets
		}
		if incoming.Interfaces != nil {
			c.Interfaces = incoming.Interfaces
		}
		c.NotifyNewDevice = incoming.NotifyNewDevice
		c.NotifyDeviceDown = incoming.NotifyDeviceDown
		c.NotifyIPChange = incoming.NotifyIPChange
		webhookURLChanged := strings.TrimSpace(c.WebhookURL) != incoming.WebhookURL
		ntfyURLChanged := strings.TrimSpace(c.NtfyURL) != incoming.NtfyURL
		c.WebhookURL = incoming.WebhookURL
		c.NtfyURL = incoming.NtfyURL
		c.NtfyTopic = strings.TrimSpace(incoming.NtfyTopic)
		// Secrets are write-only: blank keeps the stored value unless the target URL changed or clear is set.
		c.WebhookAuth = updatedSecret(c.WebhookAuth, strings.TrimSpace(incoming.WebhookAuth), incoming.ClearWebhookAuth, webhookURLChanged)
		c.NtfyToken = updatedSecret(c.NtfyToken, strings.TrimSpace(incoming.NtfyToken), incoming.ClearNtfyToken, ntfyURLChanged)
		c.MacOSNotify = incoming.MacOSNotify
		c.AsusEnabled = incoming.AsusEnabled
		asusURLChanged := strings.TrimSpace(c.AsusURL) != incoming.AsusURL
		c.AsusURL = incoming.AsusURL
		c.AsusUsername = strings.TrimSpace(incoming.AsusUsername)
		c.AsusInsecureTLS = incoming.AsusInsecureTLS
		c.AsusPassword = updatedSecret(c.AsusPassword, incoming.AsusPassword, incoming.ClearAsusPassword, asusURLChanged)
		c.AdGuardEnabled = incoming.AdGuardEnabled
		adguardURLChanged := strings.TrimSpace(c.AdGuardURL) != incoming.AdGuardURL
		c.AdGuardURL = incoming.AdGuardURL
		c.AdGuardUsername = strings.TrimSpace(incoming.AdGuardUsername)
		c.AdGuardInsecureTLS = incoming.AdGuardInsecureTLS
		c.AdGuardPassword = updatedSecret(c.AdGuardPassword, incoming.AdGuardPassword, incoming.ClearAdGuardPassword, adguardURLChanged)
		c.TailscaleEnabled = incoming.TailscaleEnabled
		c.TailscaleCLIPath = strings.TrimSpace(incoming.TailscaleCLIPath)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, publicConfig(s.cfgMgr.Get()))
}

func (s *Server) handleTestNotify(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		writeError(w, http.StatusServiceUnavailable, "notifier unavailable")
		return
	}
	if err := s.notifier.SendTest(r.Context()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleToolWOL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MAC string `json:"mac"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := scanner.WakeOnLAN(req.MAC); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleToolPing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	res, err := scanner.Ping(r.Context(), req.Host)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host":      res.Host,
		"reachable": res.Reachable,
		"latencyMs": res.DurationMS,
		"output":    res.Output,
	})
}

func (s *Server) handleToolPortScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host  string `json:"host"`
		Ports []int  `json:"ports,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	open, err := scanner.PortScan(r.Context(), req.Host, req.Ports)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if open == nil {
		open = []scanner.PortResult{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host": req.Host,
		"open": open,
	})
}

func (s *Server) handleToolDNS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	res, err := scanner.DNSLookup(r.Context(), req.Host)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func parseIntQuery(r *http.Request, key string, fallback int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

type deviceInput struct {
	MAC    string  `json:"mac"`
	Name   *string `json:"name"`
	LastIP *string `json:"lastIP"`
	model.DeviceUpdate
}

func assign[T any](dst, src *T) {
	if src != nil {
		*dst = *src
	}
}

func (s *Server) saveDevice(ctx context.Context, in deviceInput, extra map[string]string) (*model.Device, error) {
	d, err := s.store.GetDevice(ctx, in.MAC)
	if errors.Is(err, sql.ErrNoRows) {
		now := time.Now().UTC().Truncate(time.Millisecond)
		d = &model.Device{MAC: in.MAC, FirstSeen: now, LastSeen: now, Source: "manual", Status: model.StatusOffline, IsRandomMAC: model.IsLocallyAdministeredMAC(in.MAC)}
		if s.ouiDB != nil {
			d.Vendor = s.ouiDB.Lookup(in.MAC)
		}
		if extra != nil {
			d.Source = "csv"
			if v, ok := extra["vendor"]; ok {
				d.Vendor = v
			}
			d.IPv6 = extra["ipv6"]
			switch status := model.DeviceStatus(extra["status"]); status {
			case model.StatusOnline, model.StatusDown:
				d.Status = status
			default:
				d.Status = model.StatusOffline
			}
			if t, e := time.Parse(time.RFC3339Nano, extra["firstseen"]); e == nil {
				d.FirstSeen = t
			}
			if t, e := time.Parse(time.RFC3339Nano, extra["lastseen"]); e == nil {
				d.LastSeen = t
			}
		}
	} else if err != nil {
		return nil, err
	}
	assign(&d.Name, in.Name)
	assign(&d.LastIP, in.LastIP)
	assign(&d.CustomName, in.CustomName)
	assign(&d.Owner, in.Owner)
	assign(&d.Type, in.Type)
	assign(&d.Comments, in.Comments)
	assign(&d.IsFavorite, in.IsFavorite)
	assign(&d.IsArchived, in.IsArchived)
	assign(&d.AlertDown, in.AlertDown)
	assign(&d.AlertEvents, in.AlertEvents)
	assign(&d.StaticIP, in.StaticIP)
	assign(&d.IsNew, in.IsNew)
	return d, s.store.UpsertDevice(ctx, *d)
}

func (s *Server) handleAddDevice(w http.ResponseWriter, r *http.Request) {
	var in deviceInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON")
		return
	}
	in.MAC = model.NormalizeMAC(in.MAC)
	if in.MAC == "" {
		writeError(w, 400, "invalid mac")
		return
	}
	d, err := s.saveDevice(r.Context(), in, nil)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) handleBulk(w http.ResponseWriter, r *http.Request) {
	var in struct {
		MACs   []string            `json:"macs"`
		Update *model.DeviceUpdate `json:"update"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil || len(in.MACs) == 0 || in.Update == nil {
		writeError(w, 400, "macs and update required")
		return
	}
	n, err := s.store.BulkUpdateDevices(r.Context(), in.MACs, *in.Update)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int64{"updated": n})
}

func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	devices, err := s.store.ListDevices(r.Context(), store.DeviceFilter{})
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="devices.csv"`)
	out := csv.NewWriter(w)
	out.UseCRLF = true
	defer out.Flush()
	if err := out.Write([]string{"mac", "name", "customName", "owner", "type", "vendor", "lastIP", "ipv6", "status", "isFavorite", "isArchived", "alertDown", "alertEvents", "comments", "firstSeen", "lastSeen"}); err != nil {
		return
	}
	for _, d := range devices {
		if err := out.Write([]string{d.MAC, d.Name, d.CustomName, d.Owner, d.Type, d.Vendor, d.LastIP, d.IPv6, string(d.Status), strconv.FormatBool(d.IsFavorite), strconv.FormatBool(d.IsArchived), strconv.FormatBool(d.AlertDown), strconv.FormatBool(d.AlertEvents), d.Comments, d.FirstSeen.Format(time.RFC3339Nano), d.LastSeen.Format(time.RFC3339Nano)}); err != nil {
			return
		}
	}
}

func isCSVImport(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return r.URL.Path == "/api/devices/import.csv" && r.Method == "POST" && err == nil && mt == "text/csv"
}

func csvHeader(key string) string {
	key = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(key, "\ufeff")))
	key = strings.TrimPrefix(key, "dev")
	switch key {
	case "favorite":
		return "isfavorite"
	case "archived":
		return "isarchived"
	}
	return key
}

func csvDevice(row map[string]string) deviceInput {
	str := func(key string) *string {
		v, ok := row[key]
		if !ok {
			return nil
		}
		return &v
	}
	flag := func(key string) *bool {
		v, ok := row[key]
		if !ok {
			return nil
		}
		v = strings.TrimSpace(v)
		b, err := strconv.ParseBool(v)
		if err != nil {
			switch strings.ToLower(v) {
			case "yes", "on":
				b = true
			case "no", "off", "":
				b = false
			default:
				return nil
			}
		}
		return &b
	}
	return deviceInput{MAC: model.NormalizeMAC(row["mac"]), Name: str("name"), LastIP: str("lastip"), DeviceUpdate: model.DeviceUpdate{
		CustomName: str("customname"), Owner: str("owner"), Type: str("type"), Comments: str("comments"),
		IsFavorite: flag("isfavorite"), IsArchived: flag("isarchived"), AlertDown: flag("alertdown"), AlertEvents: flag("alertevents"), StaticIP: flag("staticip"),
	}}
}

func (s *Server) handleImportCSV(w http.ResponseWriter, r *http.Request) {
	var body io.Reader = http.MaxBytesReader(w, r.Body, 16<<20)
	if isJSONContent(r) {
		var in struct {
			CSV string `json:"csv"`
		}
		if err := json.NewDecoder(body).Decode(&in); err != nil {
			writeError(w, 400, "invalid JSON")
			return
		}
		body = strings.NewReader(in.CSV)
	} else if !isCSVImport(r) {
		writeError(w, 415, "expected text/csv or application/json")
		return
	}
	reader := csv.NewReader(body)
	header, err := reader.Read()
	hasMAC := false
	for i, k := range header {
		header[i] = csvHeader(k)
		hasMAC = hasMAC || header[i] == "mac"
	}
	if err != nil || !hasMAC {
		writeError(w, 400, "CSV requires a mac or devMAC column")
		return
	}
	imported, skipped := 0, 0
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, csv.ErrFieldCount) {
			skipped++
			continue
		}
		if err != nil {
			writeError(w, 400, "invalid CSV")
			return
		}
		row := make(map[string]string, len(header))
		for i, k := range header {
			row[k] = record[i]
		}
		in := csvDevice(row)
		if in.MAC == "" {
			skipped++
			continue
		}
		if _, err := s.saveDevice(r.Context(), in, row); err != nil {
			writeError(w, 500, err.Error())
			return
		}
		imported++
	}
	writeJSON(w, 200, map[string]int{"imported": imported, "skipped": skipped})
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	dir, err := os.MkdirTemp("", "netalertx-backup-*")
	if err != nil {
		writeError(w, 500, "cannot create temporary directory")
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "netalertx-backup.db")
	if err := s.store.BackupTo(r.Context(), path); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Disposition", `attachment; filename="netalertx-backup.db"`)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, path)
}

func (s *Server) handleWAN(w http.ResponseWriter, r *http.Request) {
	if s.wan == nil {
		writeError(w, 503, "WAN monitor unavailable")
		return
	}
	if r.Method == "POST" {
		writeJSON(w, 200, s.wan.CheckNow(r.Context()))
		return
	}
	writeJSON(w, 200, s.wan.Status())
}

func (s *Server) handleOUIRefresh(w http.ResponseWriter, r *http.Request) {
	if s.ouiDB == nil {
		writeError(w, 503, "OUI database unavailable")
		return
	}
	n, err := s.ouiDB.Refresh(r.Context(), filepath.Join(s.cfgMgr.Get().DataDir, "oui.tsv.gz"))
	if err != nil {
		writeError(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int{"entries": n})
}
