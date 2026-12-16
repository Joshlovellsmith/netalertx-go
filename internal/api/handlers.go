package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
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
	summary, err := s.engine.TriggerScan(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

// publicConfig returns c with the UI password removed; PUT never writes Password, so the UI round-trip is unaffected.
func publicConfig(c config.Config) config.Config {
	c.Password = ""
	return c
}

// handleGetConfig returns the current configuration without the UI password.
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, publicConfig(s.cfgMgr.Get()))
}

func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var incoming config.Config
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&incoming); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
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
		c.WebhookURL = strings.TrimSpace(incoming.WebhookURL)
		c.WebhookAuth = strings.TrimSpace(incoming.WebhookAuth)
		c.NtfyURL = strings.TrimSpace(incoming.NtfyURL)
		c.NtfyTopic = strings.TrimSpace(incoming.NtfyTopic)
		c.NtfyToken = strings.TrimSpace(incoming.NtfyToken)
		c.MacOSNotify = incoming.MacOSNotify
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
