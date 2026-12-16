package scanner

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

type Store interface {
	ListAllDevicesMap(ctx context.Context) (map[string]model.Device, error)
	UpsertDevice(ctx context.Context, d model.Device) error
	InsertEvent(ctx context.Context, ev model.Event) (int64, error)
	OpenSession(ctx context.Context, mac, ip string, startedAt time.Time) error
	CloseOpenSession(ctx context.Context, mac string, endedAt time.Time) error
	RecordOnlineHistory(ctx context.Context, pt model.OnlineHistoryPoint) error
	GetDashboardStats(ctx context.Context) (model.DashboardStats, error)
	PruneOldData(ctx context.Context, eventDays, historyDays int) error
}
type VendorLookup interface{ Lookup(mac string) string }
type EventNotifier interface {
	Dispatch(ctx context.Context, ev model.Event, dev model.Device)
}

type ScanSummary struct {
	At          time.Time `json:"at"`
	DurationMS  int64     `json:"durationMs"`
	Observed    int       `json:"observed"`
	Events      int       `json:"events"`
	Guarded     bool      `json:"guarded"`
	PassiveOnly bool      `json:"passiveOnly"`
}

type scanRun struct {
	done    chan struct{}
	summary ScanSummary
	err     error
}

type Engine struct {
	cfgMgr                *config.Manager
	store                 Store
	oui                   VendorLookup
	notifier              EventNotifier
	onBroadcast           func(model.SSEMessage)
	active                atomic.Pointer[scanRun]
	mu                    sync.RWMutex
	lastScanAt            time.Time
	lastScanMS, scanCount int64
}

func NewEngine(cfgMgr *config.Manager, store Store, oui VendorLookup, notifier EventNotifier, onBroadcast func(model.SSEMessage)) *Engine {
	return &Engine{cfgMgr: cfgMgr, store: store, oui: oui, notifier: notifier, onBroadcast: onBroadcast}
}

func (e *Engine) Status() (bool, time.Time, int64, int64) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.active.Load() != nil, e.lastScanAt, e.lastScanMS, e.scanCount
}

// Start runs the scheduler until cancellation. Call it in a goroutine.
func (e *Engine) Start(ctx context.Context) {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	prune := time.NewTicker(30 * time.Minute)
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if _, err := e.TriggerScan(ctx); err != nil && ctx.Err() == nil {
				log.Printf("passive scan: %v", err)
			}
			timer.Reset(time.Duration(max(1, e.cfgMgr.Get().ScanIntervalSec)) * time.Second)
		case <-prune.C:
			c := e.cfgMgr.Get()
			if err := e.store.PruneOldData(ctx, c.EventRetentionDays, c.HistoryRetentionDay); err != nil {
				log.Printf("retention: %v", err)
			}
		}
	}
}

func (e *Engine) TriggerScan(ctx context.Context) (ScanSummary, error) {
	if err := ctx.Err(); err != nil {
		return ScanSummary{}, err
	}
	r := &scanRun{done: make(chan struct{})}
	for !e.active.CompareAndSwap(nil, r) {
		if current := e.active.Load(); current != nil {
			select {
			case <-ctx.Done():
				return ScanSummary{}, ctx.Err()
			case <-current.done:
				return current.summary, current.err
			}
		}
	}
	defer func() { close(r.done); e.active.Store(nil) }()
	r.summary, r.err = e.scan(ctx)
	return r.summary, r.err
}

func wakeGap(previous, now time.Time, interval time.Duration) bool {
	if previous.IsZero() {
		return false
	}
	wall := now.Round(0).Sub(previous.Round(0))
	return wall-now.Sub(previous) > 5*time.Second || wall > 3*interval
}

func (e *Engine) scan(ctx context.Context) (ScanSummary, error) {
	start := time.Now()
	summary := ScanSummary{PassiveOnly: true}
	if e.onBroadcast != nil {
		e.onBroadcast(model.SSEMessage{Event: "scan_start", Data: map[string]any{"at": start}})
	}
	cfg := e.cfgMgr.Get()
	ifs, err := DiscoverInterfaces(cfg.Interfaces)
	if err != nil {
		return summary, err
	}
	scope := map[string]bool{}
	var sweepCIDRs []string
	for _, i := range ifs {
		if !i.Skipped {
			scope[i.Name] = true
			sweepCIDRs = append(sweepCIDRs, i.CIDRs...)
		}
	}
	if len(scope) == 0 {
		return summary, fmt.Errorf("no eligible interfaces")
	}
	if len(cfg.Subnets) > 0 {
		sweepCIDRs = cfg.Subnets
	}
	var prefixes []netip.Prefix
	for _, s := range cfg.Subnets {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return summary, err
		}
		prefixes = append(prefixes, p)
	}

	var arpScanObs []model.Observation
	if cfg.UseArpScan && ArpScanAvailable() {
		if obs, err := RunArpScan(ctx, ifs, cfg.Subnets); err == nil && len(obs) > 0 {
			arpScanObs = obs
			summary.PassiveOnly = false
		}
	}
	if cfg.ActiveSweep && len(arpScanObs) == 0 && len(sweepCIDRs) > 0 {
		if err := SweepSubnets(ctx, sweepCIDRs); err == nil {
			summary.PassiveOnly = false
		}
	}

	neighbors, err := ReadOSNeighbors(ctx)
	if err != nil && len(arpScanObs) == 0 {
		return summary, err
	}
	allObs := make([]model.Observation, 0, len(arpScanObs)+len(neighbors)+len(ifs))
	allObs = append(allObs, arpScanObs...)
	allObs = append(allObs, neighbors...)
	allObs = append(allObs, OwnDeviceObservations(ifs, start)...)

	seen := map[string]model.Observation{}
	var ips []string
	for _, o := range allObs {
		if !scope[o.Interface] || !inScope(prefixes, o.IP, o.IPv6) {
			continue
		}
		old := seen[o.MAC]
		if o.IP == "" {
			o.IP = old.IP
		}
		if o.IPv6 == "" {
			o.IPv6 = old.IPv6
		}
		if o.Vendor == "" {
			o.Vendor = old.Vendor
		}
		if o.Hostname == "" {
			o.Hostname = old.Hostname
		}
		seen[o.MAC] = o
	}
	for _, o := range seen {
		if o.IP != "" {
			ips = append(ips, o.IP)
		}
	}

	var dnsNames, mdnsNames, nbnsNames map[string]string
	var enrichWG sync.WaitGroup
	if cfg.EnableDNS {
		enrichWG.Add(1)
		go func() {
			defer enrichWG.Done()
			dnsNames = ResolvePTRBatch(ctx, ips)
		}()
	}
	if cfg.EnableMDNS {
		enrichWG.Add(1)
		go func() {
			defer enrichWG.Done()
			mdnsNames = QueryMDNS(ctx, ips, 400*time.Millisecond)
		}()
	}
	if cfg.EnableNBNS {
		enrichWG.Add(1)
		go func() {
			defer enrichWG.Done()
			nbnsNames = ResolveNBNSBatch(ctx, ips)
		}()
	}
	enrichWG.Wait()

	if err := ctx.Err(); err != nil {
		return summary, err
	}
	now := time.Now()
	_, prev, _, _ := e.Status()
	interval := time.Duration(cfg.ScanIntervalSec) * time.Second
	summary.Guarded = cfg.SleepWakeGuard && (wakeGap(prev, now, interval) || wakeGap(start, now, interval))
	summary.Observed = len(seen)
	summary.Events, err = e.reconcile(ctx, cfg, now, seen, dnsNames, mdnsNames, nbnsNames, scope, prefixes, summary.Guarded)
	if err != nil {
		return summary, err
	}
	stats, err := e.store.GetDashboardStats(ctx)
	if err != nil {
		return summary, err
	}
	summary.At = time.Now()
	point := model.OnlineHistoryPoint{Timestamp: summary.At, Online: stats.Online, Offline: stats.Offline, Down: stats.Down, Archived: stats.Archived, Total: stats.Total}
	if err := e.store.RecordOnlineHistory(ctx, point); err != nil {
		return summary, err
	}
	summary.DurationMS = time.Since(start).Milliseconds()
	e.mu.Lock()
	e.scanCount++
	e.lastScanAt, e.lastScanMS = summary.At, summary.DurationMS
	stats.ScanCount, stats.LastScanAt, stats.LastScanMS, stats.ScanRunning = e.scanCount, summary.At, summary.DurationMS, false
	e.mu.Unlock()
	if e.onBroadcast != nil {
		e.onBroadcast(model.SSEMessage{Event: "scan_complete", Data: summary})
		e.onBroadcast(model.SSEMessage{Event: "stats", Data: stats})
	}
	return summary, nil
}

func inScope(prefixes []netip.Prefix, ips ...string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, s := range ips {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		for _, p := range prefixes {
			if p.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) reconcile(ctx context.Context, cfg config.Config, now time.Time, seen map[string]model.Observation, dnsNames, mdnsNames, nbnsNames map[string]string, scope map[string]bool, prefixes []netip.Prefix, guard bool) (int, error) {
	devices, err := e.store.ListAllDevicesMap(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	save := func(d model.Device, events []model.EventType, oldIP string) error {
		if err := e.store.UpsertDevice(ctx, d); err != nil {
			return err
		}
		for _, kind := range events {
			ev := model.Event{MAC: d.MAC, IP: d.LastIP, DeviceName: d.DisplayName(), Timestamp: now, Type: kind}
			switch kind {
			case model.EventNewDevice, model.EventConnected:
				if err := e.store.OpenSession(ctx, d.MAC, d.LastIP, now); err != nil {
					return err
				}
			case model.EventDisconnected:
				if err := e.store.CloseOpenSession(ctx, d.MAC, now); err != nil {
					return err
				}
			case model.EventIPChanged:
				ev.Details = oldIP + " -> " + d.LastIP
			}
			id, err := e.store.InsertEvent(ctx, ev)
			if err != nil {
				return err
			}
			ev.ID = id
			count++
			if e.notifier != nil {
				e.notifier.Dispatch(ctx, ev, d)
			}
		}
		return nil
	}
	for mac, o := range seen {
		d, exists := devices[mac]
		if d.IsArchived {
			continue
		}
		oldIP := d.LastIP
		var events []model.EventType
		if !exists {
			d = model.Device{MAC: mac, FirstSeen: now, IsNew: true, IsRandomMAC: model.IsLocallyAdministeredMAC(mac), AlertEvents: true}
			events = append(events, model.EventNewDevice)
		} else if d.Status != model.StatusOnline {
			events = append(events, model.EventConnected)
		}
		if o.IP != "" {
			if oldIP != "" && oldIP != o.IP {
				events = append(events, model.EventIPChanged)
				d.HostnameDNS = ""
			}
			d.LastIP = o.IP
			if name := dnsNames[o.IP]; name != "" {
				d.HostnameDNS = name
			}
			if name := mdnsNames[o.IP]; name != "" {
				d.HostnameMDNS = name
			}
			if name := nbnsNames[o.IP]; name != "" {
				d.HostnameNBNS = name
			}
		}
		if o.IPv6 != "" {
			d.IPv6 = o.IPv6
		}
		if o.Hostname != "" {
			d.Name = o.Hostname
		}
		if o.Vendor != "" {
			d.Vendor = o.Vendor
		}
		if d.Vendor == "" && e.oui != nil {
			d.Vendor = e.oui.Lookup(mac)
		}
		d.Interface, d.Source = o.Interface, o.Source
		d.LastSeen, d.Status, d.MissedScans = now, model.StatusOnline, 0
		if err := save(d, events, oldIP); err != nil {
			return count, err
		}
	}
	if guard {
		return count, nil
	}
	for mac, d := range devices {
		if _, ok := seen[mac]; ok || d.IsArchived || d.Status != model.StatusOnline {
			continue
		}
		if (d.Interface != "" && !scope[d.Interface]) || !inScope(prefixes, d.LastIP, d.IPv6) {
			continue
		}
		d.MissedScans++
		var events []model.EventType
		if d.MissedScans >= cfg.OfflineGraceScans {
			d.Status = model.StatusOffline
			events = append(events, model.EventDisconnected)
			if d.AlertDown {
				d.Status = model.StatusDown
				events = append(events, model.EventDeviceDown)
			}
		}
		if err := save(d, events, ""); err != nil {
			return count, err
		}
	}
	return count, nil
}
