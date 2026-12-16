package scanner

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

const mac = "00:1a:2b:03:04:05"

func TestNeighborParsers(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		fn                   func(string) []model.Observation
		input, iface, vendor string
	}{
		{"darwin", ParseDarwinARP, "? (192.0.2.1) at 0:1a:2b:3:4:5 on en0 ifscope [ethernet]\n? (192.0.2.2) at (incomplete) on en0\n? (bad) at " + mac + " on en0", "en0", ""},
		{"linux", ParseLinuxProcARP, "IP address HW type Flags HW address Mask Device\n192.0.2.1 0x1 0x2 " + mac + " * eth0\n192.0.2.2 0x1 0x0 " + mac + " * eth0\n192.0.2.3 0x1 0x2 00:00:00:00:00:00 * eth0", "eth0", ""},
		{"saved", ParseArpScanOutput, "Interface: eth0\n192.0.2.1\t00:1A:2B:03:04:05\tExample Inc.\n192.0.2.2 ff:ff:ff:ff:ff:ff invalid\nEnding arp-scan", "", "Example Inc."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.fn(tc.input)
			if len(got) != 1 || got[0].MAC != mac || got[0].IP != "192.0.2.1" || got[0].Interface != tc.iface || got[0].Vendor != tc.vendor {
				t.Fatal(got)
			}
		})
	}
	v6 := parseRows("fe80::1%en0 0:1a:2b:3:4:5 en0 20s S", "ndp")
	if len(v6) != 1 || v6[0].IPv6 != "fe80::1" {
		t.Fatal(v6)
	}
}

func TestNBNS(t *testing.T) {
	b := []byte{0, 1, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 37, 2}
	b = append(b, []byte("WORKGROUP      \x00\x80\x00DESKTOP        \x00\x00\x00")...)
	if got := ParseNBNSResponse(b); got != "DESKTOP" {
		t.Fatal(got)
	}
	for i := range b {
		if ParseNBNSResponse(b[:i]) != "" {
			t.Fatalf("accepted truncated response at %d", i)
		}
	}
}

func TestInterfaceFilter(t *testing.T) {
	for _, name := range []string{"lo0", "utun3", "tun0", "tap0", "awdl0", "llw0", "ap1", "p2p0", "docker0", "veth123", "br-test", "bridge0", "virbr0", "anpi0"} {
		i := net.Interface{Name: name, Flags: net.FlagUp}
		if skipReason(i, nil) == "" || skipReason(i, []string{name}) != "" {
			t.Fatal(name)
		}
	}
	i := net.Interface{Name: "en0", Flags: net.FlagUp}
	if skipReason(i, nil) != "" || skipReason(i, []string{"en1"}) == "" {
		t.Fatal(i)
	}
	obs := OwnDeviceObservations([]model.NetInterface{{Name: "en0", MAC: mac, IsUp: true, IPv4: []string{"192.0.2.1"}}, {Name: "en1", MAC: mac, IsUp: true, Skipped: true}}, time.Now())
	if len(obs) != 1 || obs[0].IP != "192.0.2.1" {
		t.Fatal(obs)
	}
}

func TestMagicPacket(t *testing.T) {
	p, err := magicPacket(mac)
	want := append(bytes.Repeat([]byte{255}, 6), bytes.Repeat([]byte{0, 26, 43, 3, 4, 5}, 16)...)
	if err != nil || !bytes.Equal(p[:], want) {
		t.Fatal(p, err)
	}
	for _, bad := range []string{"bad", "ff:ff:ff:ff:ff:ff", "01:00:00:00:00:01"} {
		if _, err := magicPacket(bad); err == nil {
			t.Fatal(bad)
		}
	}
}

type memoryStore struct {
	devices       map[string]model.Device
	events        []model.EventType
	opens, closes int
	history       []model.OnlineHistoryPoint
}

func (s *memoryStore) ListAllDevicesMap(context.Context) (map[string]model.Device, error) {
	return s.devices, nil
}
func (s *memoryStore) ApplyPresenceTransition(_ context.Context, mac string, d model.Device, action string, events []model.Event, observed bool, _ time.Time) ([]model.Event, error) {
	if old, ok := s.devices[mac]; old.IsArchived || (!observed && !ok) {
		return nil, nil
	}
	s.devices[mac] = d
	switch action {
	case "open":
		s.opens++
	case "close":
		s.closes++
	}
	for i, ev := range events {
		s.events = append(s.events, ev.Type)
		events[i].ID = int64(len(s.events))
	}
	return events, nil
}
func (s *memoryStore) RecordOnlineHistory(_ context.Context, p model.OnlineHistoryPoint) error {
	s.history = append(s.history, p)
	return nil
}
func (s *memoryStore) GetDashboardStats(context.Context) (model.DashboardStats, error) {
	return model.DashboardStats{}, nil
}
func (s *memoryStore) PruneOldData(context.Context, int, int) error { return nil }

func TestPresence(t *testing.T) {
	for _, down := range []bool{false, true} {
		s := &memoryStore{devices: map[string]model.Device{}}
		e := NewEngine(nil, s, nil, nil, nil)
		cfg := config.DefaultConfig()
		now := time.Now()
		step := func(ip string, guard bool, status model.DeviceStatus, misses int, events ...model.EventType) {
			t.Helper()
			now = now.Add(time.Minute)
			seen := map[string]model.Observation{}
			if ip != "" {
				seen[mac] = model.Observation{MAC: mac, IP: ip, Interface: "en0"}
			}
			s.events = nil
			n, err := e.reconcile(t.Context(), cfg, now, seen, nil, nil, nil, map[string]bool{"en0": true}, nil, guard)
			d := s.devices[mac]
			if err != nil || n != len(events) || !slices.Equal(s.events, events) || d.Status != status || d.MissedScans != misses {
				t.Fatal(err, s.events, d)
			}
		}
		step("192.0.2.1", false, model.StatusOnline, 0, model.EventNewDevice)
		d := s.devices[mac]
		d.AlertDown = down
		d.CustomName = "Laptop"
		s.devices[mac] = d
		step("192.0.2.2", false, model.StatusOnline, 0, model.EventIPChanged)
		step("", false, model.StatusOnline, 1)
		step("", true, model.StatusOnline, 1)
		if down {
			step("", false, model.StatusDown, 2, model.EventDisconnected, model.EventDeviceDown)
			step("", false, model.StatusDown, 2)
		} else {
			step("", false, model.StatusOffline, 2, model.EventDisconnected)
		}
		step("192.0.2.2", false, model.StatusOnline, 0, model.EventConnected)
		if s.opens != 2 || s.closes != 1 || s.devices[mac].CustomName != "Laptop" {
			t.Fatal(s)
		}
	}
}

func TestWakeGap(t *testing.T) {
	now := time.Now()
	start := now.Add(time.Minute)
	end := start.Add(time.Hour)
	if wakeGap(time.Time{}, start, end, time.Minute) || wakeGap(now, start, end, time.Minute) || !wakeGap(now, end, end, time.Minute) {
		t.Fatal("unexpected wake detection")
	}
}

func TestConcurrentScanWaiter(t *testing.T) {
	mgr, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(mgr, nil, nil, nil, nil)
	r := &scanRun{done: make(chan struct{}), summary: ScanSummary{Observed: 42}}
	e.active.Store(r)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := e.TriggerScan(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	close(r.done)
	if got, err := e.TriggerScan(t.Context()); err != nil || got != r.summary {
		t.Fatal(got, err)
	}
}

func TestInterfaceTargetsAndCoverage(t *testing.T) {
	i := model.NetInterface{Name: "en0", IsUp: true, IPv4: []string{"192.168.42.17"}, CIDRs: []string{"192.168.42.17/16"}}
	for _, subnets := range [][]string{nil, {"192.168.0.0/16"}} {
		if got := interfaceTargets(i, subnets); !slices.Equal(got, []string{"192.168.42.0/24"}) {
			t.Fatal(got)
		}
	}
	if got := collectSweepTargets(i.CIDRs); len(got) != 254 || got[0].String() != "192.168.42.1" || got[253].String() != "192.168.42.254" {
		t.Fatal(got)
	}
	if got := interfaceTargets(i, []string{"10.0.0.0/8", "8.8.8.8/24"}); len(got) != 0 {
		t.Fatal(got)
	}
	dir := t.TempDir()
	script := `#!/bin/sh
[ "$1" = "--interface=en0" ] && [ "$4" = "192.168.42.0/24" ] && [ "$#" = 4 ]
`
	if err := os.WriteFile(filepath.Join(dir, "arp-scan"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	j := i
	j.Name = "en1"
	_, covered, err := RunArpScan(t.Context(), []model.NetInterface{i, j}, nil)
	if err != nil || !covered["en0"] || covered["en1"] {
		t.Fatal(covered, err)
	}
}

func TestRefreshObservedNamesAndVendor(t *testing.T) {
	d := model.Device{MAC: mac, LastIP: "192.168.1.1", HostnameDNS: "old", HostnameMDNS: "old", HostnameNBNS: "old", Vendor: "(Unknown)"}
	o := ParseArpScanOutput("192.168.1.2 " + mac + " (Unknown: locally administered)")[0]
	if o.Vendor != "" {
		t.Fatal(o)
	}
	got := TransitionPresence(d, true, PresenceInput{Trigger: TriggerObserved, Observation: o, LookupVendor: func(string) string { return "Acme" }}).Device
	if got.Vendor != "Acme" || got.HostnameDNS != "" || got.HostnameMDNS != "" || got.HostnameNBNS != "" {
		t.Fatal(got)
	}
}

func TestDirectedBroadcast(t *testing.T) {
	for raw, want := range map[string]string{
		"192.168.42.17/16": "192.168.255.255",
		"192.168.42.17/23": "192.168.43.255",
		"10.1.2.133/26":    "10.1.2.191",
	} {
		ip, broadcast := directedBroadcast(raw)
		if broadcast.String() != want || ip.Equal(broadcast) {
			t.Fatal(raw, ip, broadcast)
		}
	}
	for _, raw := range []string{"10.0.0.1/31", "10.0.0.1/32", "fe80::1/64", "bad"} {
		if _, broadcast := directedBroadcast(raw); broadcast != nil {
			t.Fatal(raw, broadcast)
		}
	}
}

func TestEligibleForMissesDisabledPlugin(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	lanScope := map[string]bool{"en0": true}

	for _, tc := range []struct {
		name   string
		iface  string
		ip     string
		cfg    config.Config
		scope  map[string]bool
		wantOK bool
	}{
		{"disabled_asus_misses", "asuswrt", "10.0.0.5", config.Config{AsusEnabled: false}, lanScope, true},
		{"disabled_adguard_misses", "adguard", "10.0.0.6", config.Config{AdGuardEnabled: false}, lanScope, true},
		{"disabled_tailscale_misses", "tailscale", "100.64.0.10", config.Config{TailscaleEnabled: false}, lanScope, true},
		{"enabled_failed_asus_protected", "asuswrt", "10.0.0.5", config.Config{AsusEnabled: true}, lanScope, false},
		{"enabled_failed_adguard_protected", "adguard", "10.0.0.6", config.Config{AdGuardEnabled: true}, lanScope, false},
		{"enabled_failed_tailscale_protected", "tailscale", "100.64.0.10", config.Config{TailscaleEnabled: true}, lanScope, false},
		{"enabled_succeeded_tailscale_misses", "tailscale", "100.64.0.10", config.Config{TailscaleEnabled: true}, map[string]bool{"en0": true, "tailscale": true}, true},
		{"unscoped_physical_iface_protected", "en1", "192.168.1.20", config.Config{}, lanScope, false},
		{"scoped_physical_in_subnet_misses", "en0", "192.168.1.20", config.Config{}, lanScope, true},
		{"scoped_physical_out_of_subnet_protected", "en0", "10.0.0.20", config.Config{}, lanScope, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := model.Device{MAC: mac, Interface: tc.iface, LastIP: tc.ip, Status: model.StatusOnline}
			if got := eligibleForMisses(d, tc.cfg, tc.scope, prefixes); got != tc.wantOK {
				t.Fatalf("eligibleForMisses(%+v) = %v, want %v", d, got, tc.wantOK)
			}
		})
	}

	// End-to-end reconcile: a Tailscale device stuck online transitions to offline once Tailscale is disabled.
	s := &memoryStore{devices: map[string]model.Device{
		mac: {MAC: mac, LastIP: "100.64.0.10", Interface: "tailscale", Status: model.StatusOnline},
	}}
	e := NewEngine(nil, s, nil, nil, nil)
	cfg := config.DefaultConfig()
	cfg.OfflineGraceScans = 1
	cfg.TailscaleEnabled = false
	n, err := e.reconcile(t.Context(), cfg, time.Now(), map[string]model.Observation{}, nil, nil, nil, lanScope, prefixes, false)
	if err != nil || n != 1 || s.devices[mac].Status != model.StatusOffline || s.closes != 1 {
		t.Fatalf("reconcile disabled plugin: n=%d err=%v dev=%+v closes=%d", n, err, s.devices[mac], s.closes)
	}
}
