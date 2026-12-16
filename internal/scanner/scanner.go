package scanner

import (
	"context"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

type Store interface {
	ListAllDevicesMap(ctx context.Context) (map[string]model.Device, error)
	ApplyPresenceTransition(ctx context.Context, mac string, d model.Device, sessionAction string, events []model.Event, isObserved bool, now time.Time) ([]model.Event, error)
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

func wakeGap(previous, start, now time.Time, interval time.Duration) bool {
	// During a scan, only clock divergence indicates sleep. A long scan alone is normal.
	if now.Round(0).Sub(start.Round(0))-now.Sub(start) > 5*time.Second {
		return true
	}
	if previous.IsZero() {
		return false
	}
	wall := start.Round(0).Sub(previous.Round(0))
	return wall-start.Sub(previous) > 5*time.Second || wall > 3*interval
}

func pluginInterface(name string) bool {
	return name == "asuswrt" || name == "adguard" || name == "tailscale"
}

func pluginEnabled(cfg config.Config, name string) bool {
	switch name {
	case "asuswrt":
		return cfg.AsusEnabled
	case "adguard":
		return cfg.AdGuardEnabled
	case "tailscale":
		return cfg.TailscaleEnabled
	default:
		return false
	}
}

func runPlugins(ctx context.Context, cfg config.Config, scope map[string]bool) ([]model.Observation, map[string]string) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	type result struct {
		name string
		obs  []model.Observation
		err  error
	}
	var asus, adguard, tailscale result
	var names map[string]string
	var wg sync.WaitGroup
	if cfg.AsusEnabled {
		asus.name = "asuswrt"
		wg.Go(func() { asus.obs, asus.err = FetchAsusClients(ctx, cfg) })
	}
	if cfg.AdGuardEnabled {
		adguard.name = "adguard"
		wg.Go(func() { adguard.obs, names, adguard.err = FetchAdGuardClients(ctx, cfg) })
	}
	if cfg.TailscaleEnabled {
		tailscale.name = "tailscale"
		wg.Go(func() { tailscale.obs, tailscale.err = FetchTailscalePeers(ctx, cfg) })
	}
	wg.Wait()
	var obs []model.Observation
	// Merge in a fixed order so network timing never decides the device name.
	for _, r := range []result{adguard, asus, tailscale} {
		if r.name == "" {
			continue
		}
		if r.err != nil {
			log.Printf("%s scan: %v", r.name, r.err)
			continue
		}
		scope[r.name] = true
		obs = append(obs, r.obs...)
	}
	return obs, names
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
	for _, i := range ifs {
		if !i.Skipped && !pluginInterface(i.Name) {
			scope[i.Name] = true
		}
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
	var covered map[string]bool
	if cfg.UseArpScan {
		arpScanObs, covered, _ = RunArpScan(ctx, ifs, cfg.Subnets)
		summary.PassiveOnly = len(covered) == 0
	}
	if cfg.ActiveSweep {
		var sweepCIDRs []string
		for _, iface := range ifs {
			if !iface.Skipped && !covered[iface.Name] {
				sweepCIDRs = append(sweepCIDRs, interfaceTargets(iface, cfg.Subnets)...)
			}
		}
		if len(sweepCIDRs) > 0 && SweepSubnets(ctx, sweepCIDRs) == nil {
			summary.PassiveOnly = false
		}
	}

	var neighbors []model.Observation
	if len(scope) > 0 {
		neighbors, err = ReadOSNeighbors(ctx)
		if err != nil && len(arpScanObs) == 0 {
			clear(scope)
		}
	}
	pluginObs, ipNames := runPlugins(ctx, cfg, scope)
	if len(scope) == 0 {
		if err != nil {
			return summary, err
		}
		return summary, fmt.Errorf("no eligible interfaces")
	}
	allObs := make([]model.Observation, 0, len(arpScanObs)+len(neighbors)+len(ifs))
	allObs = append(allObs, neighbors...)
	allObs = append(allObs, arpScanObs...)
	allObs = append(allObs, OwnDeviceObservations(ifs, start)...)
	allObs = append(allObs, pluginObs...)

	seen := map[string]model.Observation{}
	var ips []string
	for _, o := range allObs {
		if !scope[o.Interface] || (!pluginInterface(o.Interface) && !inScope(prefixes, o.IP, o.IPv6)) {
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
	if dnsNames == nil {
		dnsNames = ipNames
	} else {
		maps.Copy(dnsNames, ipNames)
	}

	if err := ctx.Err(); err != nil {
		return summary, err
	}
	now := time.Now()
	_, prev, _, _ := e.Status()
	interval := time.Duration(cfg.ScanIntervalSec) * time.Second
	summary.Guarded = cfg.SleepWakeGuard && wakeGap(prev, start, now, interval)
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

func eligibleForMisses(d model.Device, cfg config.Config, scope map[string]bool, prefixes []netip.Prefix) bool {
	if pluginInterface(d.Interface) {
		return scope[d.Interface] || !pluginEnabled(cfg, d.Interface)
	}
	if d.Interface != "" && !scope[d.Interface] {
		return false
	}
	return inScope(prefixes, d.LastIP, d.IPv6)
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
	var vendorLookup func(string) string
	if e.oui != nil {
		vendorLookup = e.oui.Lookup
	}

	apply := func(tr PresenceTransition, observed bool) error {
		if !tr.Changed {
			return nil
		}
		d := tr.Device
		events := make([]model.Event, 0, len(tr.Events))
		for _, kind := range tr.Events {
			ev := model.Event{MAC: d.MAC, IP: d.LastIP, DeviceName: d.DisplayName(), Timestamp: now, Type: kind}
			if kind == model.EventIPChanged {
				ev.Details = tr.OldIP + " -> " + d.LastIP
			}
			events = append(events, ev)
		}
		committed, err := e.store.ApplyPresenceTransition(ctx, d.MAC, d, string(tr.SessionAction), events, observed, now)
		if err != nil {
			return err
		}
		for _, ev := range committed {
			count++
			if e.notifier != nil {
				e.notifier.Dispatch(ctx, ev, d)
			}
		}
		return nil
	}

	for mac, o := range seen {
		d, exists := devices[mac]
		tr := TransitionPresence(d, exists, PresenceInput{
			Trigger:           TriggerObserved,
			Now:               now,
			Observation:       o,
			HostnameDNS:       dnsNames[o.IP],
			HostnameMDNS:      mdnsNames[o.IP],
			HostnameNBNS:      nbnsNames[o.IP],
			LookupVendor:      vendorLookup,
			OfflineGraceScans: cfg.OfflineGraceScans,
			SleepWakeGuarded:  guard,
		})
		if err := apply(tr, true); err != nil {
			return count, err
		}
	}

	for mac, d := range devices {
		if _, ok := seen[mac]; ok {
			continue
		}
		if !eligibleForMisses(d, cfg, scope, prefixes) {
			continue
		}
		tr := TransitionPresence(d, true, PresenceInput{
			Trigger:           TriggerMissed,
			Now:               now,
			OfflineGraceScans: cfg.OfflineGraceScans,
			SleepWakeGuarded:  guard,
		})
		if err := apply(tr, false); err != nil {
			return count, err
		}
	}
	return count, nil
}
