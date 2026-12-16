package scanner

import (
	"bytes"
	"context"
	"errors"
	"net"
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
	for _, name := range []string{"lo0", "utun3", "tun0", "tap0", "awdl0", "llw0", "ap1", "p2p0", "docker0", "veth123", "br-test", "virbr0", "anpi0"} {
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
func (s *memoryStore) UpsertDevice(_ context.Context, d model.Device) error {
	s.devices[d.MAC] = d
	return nil
}
func (s *memoryStore) InsertEvent(_ context.Context, ev model.Event) (int64, error) {
	s.events = append(s.events, ev.Type)
	return int64(len(s.events)), nil
}
func (s *memoryStore) OpenSession(context.Context, string, string, time.Time) error {
	s.opens++
	return nil
}
func (s *memoryStore) CloseOpenSession(context.Context, string, time.Time) error {
	s.closes++
	return nil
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
	if wakeGap(time.Time{}, now, time.Minute) || wakeGap(now, now.Add(time.Minute), time.Minute) || !wakeGap(now, now.Add(time.Hour), time.Minute) {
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
