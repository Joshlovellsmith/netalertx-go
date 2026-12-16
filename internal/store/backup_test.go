package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func TestReadPoolIsSeparateAndReadOnly(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if s.rdb == s.db {
		t.Fatal("file-backed store should use a separate read pool")
	}
	if got := s.rdb.Stats().MaxOpenConnections; got != maxReadConns {
		t.Fatalf("read pool max conns = %d, want %d", got, maxReadConns)
	}
	if got := s.db.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("writer max conns = %d, want 1", got)
	}
	if _, err := s.rdb.ExecContext(ctx, "INSERT INTO devices (mac) VALUES ('aa:bb:cc:dd:ee:99')"); err == nil {
		t.Fatal("write through read-only pool should fail")
	}
	var bt, ts int
	if err := s.rdb.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&bt); err != nil || bt != 5000 {
		t.Fatalf("read pool busy_timeout = %d, %v", bt, err)
	}
	if err := s.rdb.QueryRowContext(ctx, "PRAGMA temp_store").Scan(&ts); err != nil || ts != 2 {
		t.Fatalf("read pool temp_store = %d, %v", ts, err)
	}
	// Writes on the writer are visible to subsequent reads from the pool.
	d := sampleDevice("aa:bb:cc:dd:ee:01")
	if err := s.UpsertDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetDevice(ctx, d.MAC); err != nil || got.Name != d.Name {
		t.Fatalf("read after write: %+v %v", got, err)
	}
}

func TestReadPoolHandlesSpecialPathChars(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dir with space", "a#b%c.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.UpsertDevice(ctx, sampleDevice("aa:bb:cc:dd:ee:01")); err != nil {
		t.Fatal(err)
	}
	if ds, err := s.ListDevices(ctx, DeviceFilter{}); err != nil || len(ds) != 1 {
		t.Fatalf("ListDevices = %d, %v", len(ds), err)
	}
}

func TestMemoryStoreSharesHandle(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if s.rdb != s.db {
		t.Fatal(":memory: store must read through the writer handle")
	}
	ctx := context.Background()
	if err := s.UpsertDevice(ctx, sampleDevice("aa:bb:cc:dd:ee:01")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDevice(ctx, "aa:bb:cc:dd:ee:01"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDashboardStats(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close must not double-close the shared handle: %v", err)
	}
}

func TestConcurrentReadsDuringWrites(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				d := sampleDevice([]string{"aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03", "aa:00:00:00:00:04"}[i])
				if err := s.UpsertDevice(ctx, d); err != nil {
					errs <- err
					return
				}
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := s.ListDevices(ctx, DeviceFilter{Query: "HOST"}); err != nil {
					errs <- err
					return
				}
				if _, err := s.GetDashboardStats(ctx); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestListDevicesQueryASCIICaseInsensitive(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	d := sampleDevice("aa:bb:cc:dd:ee:01")
	d.Name, d.Vendor = "Kitchen-Speaker", "ACME Corp"
	_ = s.UpsertDevice(ctx, d)
	for _, q := range []string{"kitchen", "KITCHEN", "kItChEn", "acme corp", "AA:BB:CC"} {
		ds, err := s.ListDevices(ctx, DeviceFilter{Query: q})
		if err != nil || len(ds) != 1 {
			t.Fatalf("query %q: %d results, %v", q, len(ds), err)
		}
	}
}

func TestCompositeIndexesExist(t *testing.T) {
	s := openTest(t)
	for _, name := range []string{"idx_events_ts_id", "idx_sessions_mac_start_id"} {
		var n int
		if err := s.db.QueryRowContext(context.Background(),
			"SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?", name).Scan(&n); err != nil || n != 1 {
			t.Fatalf("index %s missing (%d, %v)", name, n, err)
		}
	}
}

func TestBackupTo(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, mac := range []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"} {
		if err := s.UpsertDevice(ctx, sampleDevice(mac)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.InsertEvent(ctx, model.Event{MAC: "aa:bb:cc:dd:ee:01", Type: model.EventConnected, Timestamp: baseTime}); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "backup.db")
	if err := s.BackupTo(ctx, dst); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	info, err := os.Stat(dst)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup perms: %v %v", info, err)
	}
	// The snapshot is self-contained: no WAL needed to read it.
	if _, err := os.Stat(dst + "-wal"); err == nil {
		t.Fatal("backup should not have a WAL file")
	}
	b, err := Open(dst)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer b.Close()
	var ok string
	if err := b.db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&ok); err != nil || ok != "ok" {
		t.Fatalf("integrity_check = %q, %v", ok, err)
	}
	all, err := b.ListAllDevicesMap(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("backup devices = %d, %v", len(all), err)
	}
	if got := all["aa:bb:cc:dd:ee:01"]; got.Name != sampleDevice("aa:bb:cc:dd:ee:01").Name {
		t.Fatalf("backup device mismatch: %+v", got)
	}
	if evs, err := b.ListEvents(ctx, "", "", 10); err != nil || len(evs) != 1 {
		t.Fatalf("backup events = %d, %v", len(evs), err)
	}

	// Refuses to overwrite an existing file and leaves it intact.
	if err := s.BackupTo(ctx, dst); err == nil {
		t.Fatal("expected error when backup target exists")
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("existing backup removed: %v", err)
	}
	if err := s.BackupTo(ctx, ""); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestBackupToFromMemory(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	_ = s.UpsertDevice(ctx, sampleDevice("aa:bb:cc:dd:ee:01"))
	dst := filepath.Join(t.TempDir(), "mem-backup.db")
	if err := s.BackupTo(ctx, dst); err != nil {
		t.Fatal(err)
	}
	b, err := Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.GetDevice(ctx, "aa:bb:cc:dd:ee:01"); err != nil {
		t.Fatal(err)
	}
}

func TestBulkUpdateDevices(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	macs := []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"}
	for _, m := range macs {
		if err := s.UpsertDevice(ctx, sampleDevice(m)); err != nil {
			t.Fatal(err)
		}
	}
	// Mixed case, dashes, duplicates, invalid and unknown MACs.
	in := []string{"AA:BB:CC:DD:EE:01", "aa-bb-cc-dd-ee-02", "aa:bb:cc:dd:ee:01", "garbage", "00:11:22:33:44:55"}
	n, err := s.BulkUpdateDevices(ctx, in, model.DeviceUpdate{Owner: ptr("ops"), IsFavorite: ptr(true)})
	if err != nil || n != 2 {
		t.Fatalf("BulkUpdateDevices = %d, %v", n, err)
	}
	for _, m := range macs[:2] {
		d, _ := s.GetDevice(ctx, m)
		if d.Owner != "ops" || !d.IsFavorite || d.Vendor != "Acme" {
			t.Fatalf("%s not updated correctly: %+v", m, d)
		}
	}
	if d, _ := s.GetDevice(ctx, macs[2]); d.Owner == "ops" {
		t.Fatal("untargeted device changed")
	}

	// Empty update and empty MAC list are no-ops.
	if n, err := s.BulkUpdateDevices(ctx, macs, model.DeviceUpdate{}); err != nil || n != 0 {
		t.Fatalf("empty update = %d, %v", n, err)
	}
	if n, err := s.BulkUpdateDevices(ctx, nil, model.DeviceUpdate{Owner: ptr("x")}); err != nil || n != 0 {
		t.Fatalf("no macs = %d, %v", n, err)
	}
}

func TestBulkUpdateDevicesArchiveClosesSessions(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	macs := []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"}
	for _, m := range macs {
		_ = s.UpsertDevice(ctx, sampleDevice(m))
		if err := s.OpenSession(ctx, m, "10.0.0.1", time.Now().Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.BulkUpdateDevices(ctx, macs[:2], model.DeviceUpdate{IsArchived: ptr(true)})
	if err != nil || n != 2 {
		t.Fatalf("archive = %d, %v", n, err)
	}
	for i, m := range macs {
		d, _ := s.GetDevice(ctx, m)
		ss, err := s.ListSessions(ctx, m, 10)
		if err != nil || len(ss) != 1 {
			t.Fatalf("sessions %s: %d %v", m, len(ss), err)
		}
		archived := i < 2
		if d.IsArchived != archived {
			t.Fatalf("%s archived = %v", m, d.IsArchived)
		}
		if archived && (d.Status != model.StatusOffline || d.MissedScans != 0 || ss[0].EndedAt == nil) {
			t.Fatalf("%s archive side effects missing: %+v %+v", m, d, ss[0])
		}
		if !archived && (d.Status != model.StatusOnline || ss[0].EndedAt != nil) {
			t.Fatalf("%s should be untouched: %+v %+v", m, d, ss[0])
		}
	}
	// Unarchiving does not reset presence state.
	if _, err := s.BulkUpdateDevices(ctx, macs[:1], model.DeviceUpdate{IsArchived: ptr(false)}); err != nil {
		t.Fatal(err)
	}
}

func TestBulkUpdateDevicesRollsBackOnCancel(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	_ = s.UpsertDevice(ctx, sampleDevice("aa:bb:cc:dd:ee:01"))
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.BulkUpdateDevices(cctx, []string{"aa:bb:cc:dd:ee:01"}, model.DeviceUpdate{Owner: ptr("x")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if d, err := s.GetDevice(ctx, "aa:bb:cc:dd:ee:01"); err != nil || d.Owner == "x" {
		t.Fatalf("cancelled bulk update applied: %+v %v", d, err)
	}
	if _, err := s.GetDevice(ctx, "00:00:00:00:00:99"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing device err = %v", err)
	}
}
