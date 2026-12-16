package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

// openTest opens a fresh store in a temp dir and closes it at test end.
func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "sub", "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// ptr returns a pointer to v.
func ptr[T any](v T) *T { return &v }

// baseTime is a fixed millisecond-aligned UTC time used across tests.
var baseTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func sampleDevice(mac string) model.Device {
	return model.Device{
		MAC: mac, Name: "host-" + mac[len(mac)-2:], Vendor: "Acme", LastIP: "192.168.1.10",
		IPv6: "fe80::1", Interface: "en0", FirstSeen: baseTime, LastSeen: baseTime.Add(time.Hour),
		Status: model.StatusOnline, IsNew: true, AlertEvents: true, AlertDown: true,
		Source: "arp", HostnameDNS: "dns.lan", HostnameMDNS: "mdns.local", HostnameNBNS: "NB",
		OpenPorts: "22,80", MissedScans: 3, Comments: "c", Owner: "o", Type: "laptop",
		CustomName: "Custom", IsRandomMAC: true, StaticIP: true,
	}
}

func TestOpenPragmasAndSchema(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	info, err := os.Stat(s.path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	// Force database/sql to replace the connection used for migration.
	s.db.SetMaxIdleConns(0)
	s.db.SetMaxIdleConns(1)
	for name, want := range map[string]int{"synchronous": 1, "temp_store": 2} {
		var got int
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+name).Scan(&got); err != nil || got != want {
			t.Fatal(name, got, err)
		}
	}
	var mode string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v", mode, err)
	}
	var fk, bt int
	_ = s.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk)
	_ = s.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&bt)
	if fk != 1 || bt != 5000 {
		t.Fatalf("foreign_keys=%d busy_timeout=%d", fk, bt)
	}
	for _, tbl := range []string{"devices", "events", "sessions", "online_history"} {
		var n int
		if err := s.db.QueryRowContext(ctx,
			"SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", tbl).Scan(&n); err != nil || n != 1 {
			t.Fatalf("table %s missing", tbl)
		}
	}
	if s.DBSizeBytes() <= 0 {
		t.Fatal("DBSizeBytes should be positive")
	}
}

func TestOpenIdempotentMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertDevice(context.Background(), sampleDevice("aa:bb:cc:dd:ee:01")); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if _, err := s2.GetDevice(context.Background(), "aa:bb:cc:dd:ee:01"); err != nil {
		t.Fatalf("device lost after reopen: %v", err)
	}
	if _, err := Open(""); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestDeviceRoundTripAllFields(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	want := sampleDevice("aa:bb:cc:dd:ee:01")
	if err := s.UpsertDevice(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDevice(ctx, want.MAC)
	if err != nil {
		t.Fatal(err)
	}
	if *got != want {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", *got, want)
	}
}

func TestGetDeviceNotFound(t *testing.T) {
	s := openTest(t)
	if _, err := s.GetDevice(context.Background(), "00:11:22:33:44:55"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("err = %v, want sql.ErrNoRows", err)
	}
}

func TestUpsertKeepsEarliestFirstSeen(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	d := sampleDevice("aa:bb:cc:dd:ee:01")
	if err := s.UpsertDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	d.FirstSeen = baseTime.Add(48 * time.Hour)
	d.LastIP = "192.168.1.99"
	d.Status = model.StatusOffline
	if err := s.UpsertDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetDevice(ctx, d.MAC)
	if !got.FirstSeen.Equal(baseTime) || got.LastIP != "192.168.1.99" || got.Status != model.StatusOffline {
		t.Fatalf("unexpected after upsert: %+v", got)
	}
	if err := s.UpsertDevice(ctx, model.Device{}); err == nil {
		t.Fatal("expected error for empty MAC")
	}
}

func TestUpdateDevice(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	d := sampleDevice("aa:bb:cc:dd:ee:01")
	_ = s.UpsertDevice(ctx, d)

	got, err := s.UpdateDevice(ctx, d.MAC, model.DeviceUpdate{
		CustomName: ptr("Renamed"), IsFavorite: ptr(true), IsNew: ptr(false), AlertDown: ptr(false),
		Comments: ptr(""),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.CustomName != "Renamed" || !got.IsFavorite || got.IsNew || got.AlertDown || got.Comments != "" {
		t.Fatalf("update not applied: %+v", got)
	}
	if got.Owner != d.Owner || got.Vendor != d.Vendor {
		t.Fatal("untouched fields changed")
	}
	// Empty update returns current state.
	if got2, err := s.UpdateDevice(ctx, d.MAC, model.DeviceUpdate{}); err != nil || got2.CustomName != "Renamed" {
		t.Fatalf("empty update: %+v %v", got2, err)
	}
	if _, err := s.UpdateDevice(ctx, "00:11:22:33:44:55", model.DeviceUpdate{Owner: ptr("x")}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing device err = %v", err)
	}
	if _, err := s.UpdateDevice(ctx, "00:11:22:33:44:55", model.DeviceUpdate{}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing device empty update err = %v", err)
	}
}

func TestDeleteDeviceCascadesHistory(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mac := "aa:bb:cc:dd:ee:01"
	_ = s.UpsertDevice(ctx, sampleDevice(mac))
	_ = s.UpsertDevice(ctx, sampleDevice("aa:bb:cc:dd:ee:02"))
	_, _ = s.InsertEvent(ctx, model.Event{MAC: mac, Type: model.EventConnected})
	_, _ = s.InsertEvent(ctx, model.Event{MAC: "aa:bb:cc:dd:ee:02", Type: model.EventConnected})
	_ = s.OpenSession(ctx, mac, "1.2.3.4", baseTime)

	if err := s.DeleteDevice(ctx, mac); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDevice(ctx, mac); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("device still present")
	}
	if evs, _ := s.ListEvents(ctx, mac, "", 0); len(evs) != 0 {
		t.Fatal("events not deleted")
	}
	if ss, _ := s.ListSessions(ctx, mac, 0); len(ss) != 0 {
		t.Fatal("sessions not deleted")
	}
	if evs, _ := s.ListEvents(ctx, "", "", 0); len(evs) != 1 {
		t.Fatal("other device's events affected")
	}
	if err := s.DeleteDevice(ctx, mac); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("second delete err = %v", err)
	}
}

func TestListDevicesFilters(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mk := func(mac string, f func(*model.Device)) {
		d := model.Device{MAC: mac, Status: model.StatusOnline, LastSeen: baseTime}
		f(&d)
		if err := s.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	mk("aa:00:00:00:00:01", func(d *model.Device) {
		d.Name = "Kitchen_Speaker"
		d.IsFavorite = true
		d.LastSeen = baseTime.Add(time.Minute)
	})
	mk("aa:00:00:00:00:02", func(d *model.Device) { d.Status = model.StatusOffline; d.IsNew = true; d.Vendor = "Apple" })
	mk("aa:00:00:00:00:03", func(d *model.Device) { d.Status = model.StatusDown; d.IsArchived = true; d.LastIP = "10.0.0.50" })
	mk("02:00:00:00:00:04", func(d *model.Device) { d.IsRandomMAC = true; d.CustomName = "Phone 100%" })

	cases := []struct {
		name string
		f    DeviceFilter
		want []string
	}{
		{"all", DeviceFilter{}, []string{"aa:00:00:00:00:01", "02:00:00:00:00:04", "aa:00:00:00:00:02", "aa:00:00:00:00:03"}},
		{"status all", DeviceFilter{Status: "all"}, nil},
		{"online", DeviceFilter{Status: "ONLINE"}, []string{"aa:00:00:00:00:01", "02:00:00:00:00:04"}},
		{"down", DeviceFilter{Status: "down"}, []string{"aa:00:00:00:00:03"}},
		{"query name case-insensitive", DeviceFilter{Query: "kitchen"}, []string{"aa:00:00:00:00:01"}},
		{"query vendor", DeviceFilter{Query: "apple"}, []string{"aa:00:00:00:00:02"}},
		{"query ip", DeviceFilter{Query: "10.0.0.5"}, []string{"aa:00:00:00:00:03"}},
		{"query underscore literal", DeviceFilter{Query: "itche_"}, []string{}},
		{"query percent literal", DeviceFilter{Query: "100%"}, []string{"02:00:00:00:00:04"}},
		{"favorites", DeviceFilter{FavoritesOnly: true}, []string{"aa:00:00:00:00:01"}},
		{"new", DeviceFilter{NewOnly: true}, []string{"aa:00:00:00:00:02"}},
		{"archived", DeviceFilter{Archived: ptr(true)}, []string{"aa:00:00:00:00:03"}},
		{"not archived", DeviceFilter{Archived: ptr(false)}, []string{"aa:00:00:00:00:01", "02:00:00:00:00:04", "aa:00:00:00:00:02"}},
		{"random", DeviceFilter{RandomMACOnly: true}, []string{"02:00:00:00:00:04"}},
		{"combined", DeviceFilter{Status: "online", FavoritesOnly: true, Query: "speaker"}, []string{"aa:00:00:00:00:01"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.ListDevices(ctx, tc.f)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == nil {
				if len(got) != 4 {
					t.Fatalf("got %d devices, want 4", len(got))
				}
				return
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d devices %v, want %v", len(got), macs(got), tc.want)
			}
			for i, d := range got {
				if d.MAC != tc.want[i] {
					t.Fatalf("order/content mismatch: got %v want %v", macs(got), tc.want)
				}
			}
		})
	}
}

func macs(ds []model.Device) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = d.MAC
	}
	return out
}

func TestListAllDevicesMap(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	m, err := s.ListAllDevicesMap(ctx)
	if err != nil || len(m) != 0 {
		t.Fatalf("empty map: %v %v", m, err)
	}
	_ = s.UpsertDevice(ctx, sampleDevice("aa:bb:cc:dd:ee:01"))
	_ = s.UpsertDevice(ctx, sampleDevice("aa:bb:cc:dd:ee:02"))
	m, err = s.ListAllDevicesMap(ctx)
	if err != nil || len(m) != 2 || m["aa:bb:cc:dd:ee:02"].Vendor != "Acme" {
		t.Fatalf("map = %v, %v", m, err)
	}
}

func TestEvents(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id1, err := s.InsertEvent(ctx, model.Event{MAC: "aa:bb:cc:dd:ee:01", DeviceName: "A", IP: "1.1.1.1",
		Type: model.EventNewDevice, Details: "first", Timestamp: baseTime, Pending: true})
	if err != nil || id1 <= 0 {
		t.Fatalf("insert: %d %v", id1, err)
	}
	_, _ = s.InsertEvent(ctx, model.Event{MAC: "aa:bb:cc:dd:ee:01", Type: model.EventDisconnected, Timestamp: baseTime.Add(time.Minute)})
	_, _ = s.InsertEvent(ctx, model.Event{MAC: "aa:bb:cc:dd:ee:02", Type: model.EventNewDevice, Timestamp: baseTime.Add(2 * time.Minute)})
	// Zero timestamp defaults to now.
	_, _ = s.InsertEvent(ctx, model.Event{MAC: "aa:bb:cc:dd:ee:03", Type: model.EventConnected})

	all, _ := s.ListEvents(ctx, "", "", 0)
	if len(all) != 4 || all[0].MAC != "aa:bb:cc:dd:ee:03" || all[0].Timestamp.IsZero() {
		t.Fatalf("all events wrong: %+v", all)
	}
	byMac, _ := s.ListEvents(ctx, "aa:bb:cc:dd:ee:01", "", 10)
	if len(byMac) != 2 || byMac[0].Type != model.EventDisconnected {
		t.Fatalf("by mac: %+v", byMac)
	}
	byType, _ := s.ListEvents(ctx, "", string(model.EventNewDevice), 10)
	if len(byType) != 2 {
		t.Fatalf("by type: %+v", byType)
	}
	both, _ := s.ListEvents(ctx, "aa:bb:cc:dd:ee:01", string(model.EventNewDevice), 10)
	want := model.Event{ID: id1, MAC: "aa:bb:cc:dd:ee:01", DeviceName: "A", IP: "1.1.1.1",
		Type: model.EventNewDevice, Details: "first", Timestamp: baseTime, Pending: true}
	if len(both) != 1 || both[0] != want {
		t.Fatalf("round trip: %+v", both)
	}
	limited, _ := s.ListEvents(ctx, "", "", 2)
	if len(limited) != 2 {
		t.Fatalf("limit: %d", len(limited))
	}
}

func TestSessions(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mac := "aa:bb:cc:dd:ee:01"
	if err := s.OpenSession(ctx, mac, "1.1.1.1", baseTime); err != nil {
		t.Fatal(err)
	}
	// Second open while one is active is a no-op.
	_ = s.OpenSession(ctx, mac, "1.1.1.2", baseTime.Add(time.Minute))
	ss, _ := s.ListSessions(ctx, mac, 0)
	if len(ss) != 1 || ss[0].EndedAt != nil || ss[0].IP != "1.1.1.1" || ss[0].DurationS <= 0 {
		t.Fatalf("open session: %+v", ss)
	}
	if err := s.CloseOpenSession(ctx, mac, baseTime.Add(90*time.Second)); err != nil {
		t.Fatal(err)
	}
	ss, _ = s.ListSessions(ctx, mac, 0)
	if len(ss) != 1 || ss[0].EndedAt == nil || !ss[0].EndedAt.Equal(baseTime.Add(90*time.Second)) || ss[0].DurationS != 90 {
		t.Fatalf("closed session: %+v", ss)
	}
	// Closing with nothing open is a no-op.
	if err := s.CloseOpenSession(ctx, mac, baseTime.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ss, _ = s.ListSessions(ctx, mac, 0)
	if ss[0].DurationS != 90 {
		t.Fatal("closed session modified")
	}
	// A new session can open after close; newest first.
	_ = s.OpenSession(ctx, mac, "1.1.1.3", baseTime.Add(2*time.Hour))
	_ = s.OpenSession(ctx, "aa:bb:cc:dd:ee:02", "2.2.2.2", baseTime.Add(3*time.Hour))
	ss, _ = s.ListSessions(ctx, mac, 0)
	if len(ss) != 2 || ss[0].IP != "1.1.1.3" {
		t.Fatalf("reopen: %+v", ss)
	}
	all, _ := s.ListSessions(ctx, "", 0)
	if len(all) != 3 || all[0].MAC != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("all sessions: %+v", all)
	}
	// End before start clamps to zero duration.
	_ = s.CloseOpenSession(ctx, "aa:bb:cc:dd:ee:02", baseTime)
	all, _ = s.ListSessions(ctx, "aa:bb:cc:dd:ee:02", 1)
	if all[0].DurationS != 0 || all[0].EndedAt.Before(all[0].StartedAt) {
		t.Fatalf("clamp: %+v", all[0])
	}
}

func TestOnlineHistory(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := s.RecordOnlineHistory(ctx, model.OnlineHistoryPoint{
			Timestamp: baseTime.Add(time.Duration(i) * time.Minute), Online: i, Offline: 1, Down: 2, Archived: 3, Total: i + 6,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Same timestamp replaces.
	_ = s.RecordOnlineHistory(ctx, model.OnlineHistoryPoint{Timestamp: baseTime, Online: 42})
	pts, err := s.ListOnlineHistory(ctx, time.Time{}, 0)
	if err != nil || len(pts) != 5 || pts[0].Online != 42 || !pts[0].Timestamp.Equal(baseTime) {
		t.Fatalf("history: %+v %v", pts, err)
	}
	pts, _ = s.ListOnlineHistory(ctx, baseTime.Add(2*time.Minute), 0)
	if len(pts) != 3 || pts[0].Online != 2 || pts[2].Online != 4 {
		t.Fatalf("since: %+v", pts)
	}
	pts, _ = s.ListOnlineHistory(ctx, time.Time{}, 2)
	if len(pts) != 2 || pts[0].Online != 3 || pts[1].Online != 4 || pts[1].Total != 10 {
		t.Fatalf("limit keeps newest ascending: %+v", pts)
	}
}

func TestDashboardStats(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	st, err := s.GetDashboardStats(ctx)
	if err != nil || st.Total != 0 || !st.LastScanAt.IsZero() {
		t.Fatalf("empty stats: %+v %v", st, err)
	}
	devs := []model.Device{
		{MAC: "aa:00:00:00:00:01", Status: model.StatusOnline, IsNew: true, IsFavorite: true},
		{MAC: "aa:00:00:00:00:02", Status: model.StatusOnline, IsRandomMAC: true},
		{MAC: "aa:00:00:00:00:03", Status: model.StatusOffline},
		{MAC: "aa:00:00:00:00:04", Status: model.StatusDown},
		{MAC: "aa:00:00:00:00:05", Status: model.StatusOnline, IsArchived: true, IsNew: true},
	}
	for _, d := range devs {
		_ = s.UpsertDevice(ctx, d)
	}
	_ = s.RecordOnlineHistory(ctx, model.OnlineHistoryPoint{Timestamp: baseTime})
	_ = s.RecordOnlineHistory(ctx, model.OnlineHistoryPoint{Timestamp: baseTime.Add(time.Minute)})
	st, err = s.GetDashboardStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := model.DashboardStats{Total: 4, Online: 2, Offline: 1, Down: 1, NewDevices: 1, Favorites: 1,
		Archived: 1, RandomMACs: 1, LastScanAt: baseTime.Add(time.Minute), ScanCount: 2}
	if st != want {
		t.Fatalf("stats:\n got %+v\nwant %+v", st, want)
	}
}

func TestPruneOldData(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -40)
	recent := now.AddDate(0, 0, -1)
	_, _ = s.InsertEvent(ctx, model.Event{MAC: "aa:bb:cc:dd:ee:01", Type: model.EventConnected, Timestamp: old})
	_, _ = s.InsertEvent(ctx, model.Event{MAC: "aa:bb:cc:dd:ee:01", Type: model.EventConnected, Timestamp: recent})
	_ = s.OpenSession(ctx, "aa:bb:cc:dd:ee:01", "", old)
	_ = s.CloseOpenSession(ctx, "aa:bb:cc:dd:ee:01", old.Add(time.Hour))
	_ = s.OpenSession(ctx, "aa:bb:cc:dd:ee:02", "", old) // still open: must survive
	_ = s.RecordOnlineHistory(ctx, model.OnlineHistoryPoint{Timestamp: old})
	_ = s.RecordOnlineHistory(ctx, model.OnlineHistoryPoint{Timestamp: recent})

	// Disabled prune leaves everything.
	if err := s.PruneOldData(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
	if evs, _ := s.ListEvents(ctx, "", "", 0); len(evs) != 2 {
		t.Fatal("zero-day prune deleted events")
	}
	if err := s.PruneOldData(ctx, 30, 30); err != nil {
		t.Fatal(err)
	}
	if evs, _ := s.ListEvents(ctx, "", "", 0); len(evs) != 1 {
		t.Fatalf("events after prune: %d", len(evs))
	}
	ss, _ := s.ListSessions(ctx, "", 0)
	if len(ss) != 1 || ss[0].MAC != "aa:bb:cc:dd:ee:02" || ss[0].EndedAt != nil {
		t.Fatalf("sessions after prune: %+v", ss)
	}
	if pts, _ := s.ListOnlineHistory(ctx, time.Time{}, 0); len(pts) != 1 {
		t.Fatalf("history after prune: %d", len(pts))
	}
}

func TestConcurrentAccess(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	done := make(chan error, 20)
	for i := 0; i < 20; i++ {
		go func(i int) {
			d := model.Device{MAC: "aa:bb:cc:dd:ee:" + string(rune('a'+i%6)) + string(rune('0'+i%10)), Status: model.StatusOnline}
			if err := s.UpsertDevice(ctx, d); err != nil {
				done <- err
				return
			}
			_, err := s.InsertEvent(ctx, model.Event{MAC: d.MAC, Type: model.EventConnected})
			if err == nil {
				_, err = s.ListDevices(ctx, DeviceFilter{})
			}
			done <- err
		}(i)
	}
	for i := 0; i < 20; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if evs, _ := s.ListEvents(ctx, "", "", 0); len(evs) != 20 {
		t.Fatalf("events = %d", len(evs))
	}
}

func TestPresenceProtectsUserEditsAndArchive(t *testing.T) {
	s, ctx := openTest(t), t.Context()
	d := sampleDevice("00:11:22:33:44:55")
	events := []model.Event{{Type: model.EventNewDevice}}
	got, err := s.ApplyPresenceTransition(ctx, d.MAC, d, "open", events, true, baseTime)
	if err != nil || len(got) != 1 || got[0].ID == 0 {
		t.Fatal(got, err)
	}
	edited, err := s.UpdateDevice(ctx, d.MAC, model.DeviceUpdate{
		CustomName: ptr("edited"), Owner: ptr("owner"), Type: ptr("phone"), Comments: ptr("notes"),
		IsFavorite: ptr(true), IsNew: ptr(false), AlertEvents: ptr(false), AlertDown: ptr(false), StaticIP: ptr(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	d.LastIP = "192.168.1.11"
	edited.LastIP = d.LastIP
	if _, err := s.ApplyPresenceTransition(ctx, d.MAC, d, "open", nil, true, baseTime); err != nil {
		t.Fatal(err)
	}
	if row, err := s.GetDevice(ctx, d.MAC); err != nil || *row != *edited {
		t.Fatal(row, err)
	}
	archived, err := s.UpdateDevice(ctx, d.MAC, model.DeviceUpdate{IsArchived: ptr(true)})
	if err != nil || !archived.IsArchived || archived.Status != model.StatusOffline || archived.MissedScans != 0 {
		t.Fatal(archived, err)
	}
	for _, observed := range []bool{true, false} {
		if out, err := s.ApplyPresenceTransition(ctx, d.MAC, d, "open", events, observed, baseTime); err != nil || out != nil {
			t.Fatal(out, err)
		}
	}
	if sessions, err := s.ListSessions(ctx, d.MAC, 10); err != nil || len(sessions) != 1 || sessions[0].EndedAt == nil {
		t.Fatal(sessions, err)
	}
	if rows, err := s.ListEvents(ctx, d.MAC, "", 10); err != nil || len(rows) != 1 || rows[0].ID != got[0].ID {
		t.Fatal(rows, err)
	}
	if err := s.DeleteDevice(ctx, d.MAC); err != nil {
		t.Fatal(err)
	}
	if out, err := s.ApplyPresenceTransition(ctx, d.MAC, d, "close", events, false, baseTime); err != nil || out != nil {
		t.Fatal(out, err)
	}
	if _, err := s.GetDevice(ctx, d.MAC); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
}

func TestPresenceRollsBackWholeEventBatch(t *testing.T) {
	s, ctx := openTest(t), t.Context()
	d := sampleDevice("00:11:22:33:44:55")
	_, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_event BEFORE INSERT ON events WHEN NEW.details='fail'
	BEGIN SELECT RAISE(ABORT,'forced failure'); END`)
	if err != nil {
		t.Fatal(err)
	}
	events := []model.Event{{Type: model.EventConnected}, {Type: model.EventIPChanged, Details: "fail"}}
	if out, err := s.ApplyPresenceTransition(ctx, d.MAC, d, "open", events, true, baseTime); err == nil || out != nil {
		t.Fatal(out, err)
	}
	for _, table := range []string{"devices", "sessions", "events"} {
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != 0 {
			t.Fatal(table, n, err)
		}
	}
}
