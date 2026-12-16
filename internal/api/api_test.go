package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
	"github.com/Joshlovellsmith/netalertx-go/internal/notify"
	"github.com/Joshlovellsmith/netalertx-go/internal/oui"
	"github.com/Joshlovellsmith/netalertx-go/internal/scanner"
	"github.com/Joshlovellsmith/netalertx-go/internal/store"
)

func newTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	cfgMgr, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ouiDB, err := oui.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	broker := NewSSEBroker()
	not := notify.NewDispatcher(cfgMgr, broker.Broadcast)
	eng := scanner.NewEngine(cfgMgr, st, ouiDB, not, broker.Broadcast)
	srv := NewServer(cfgMgr, st, eng, not, ouiDB, broker, nil)
	return srv, st
}

func TestAPIHealthStatsAndDeviceCRUD(t *testing.T) {
	srv, st := newTestServer(t)

	now := time.Now().UTC()
	err := st.UpsertDevice(context.Background(), model.Device{
		MAC:       "aa:bb:cc:11:22:33",
		Name:      "mac-mini",
		LastIP:    "192.168.1.50",
		Status:    model.StatusOnline,
		FirstSeen: now,
		LastSeen:  now,
		IsNew:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Health
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health expected 200, got %d", rec.Code)
	}

	// List devices
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/devices", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list devices expected 200, got %d", rec.Code)
	}
	var devs []model.Device
	if err := json.NewDecoder(rec.Body).Decode(&devs); err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].MAC != "aa:bb:cc:11:22:33" {
		t.Fatalf("unexpected devices: %+v", devs)
	}

	// Patch device
	body := bytes.NewBufferString(`{"customName":"Joshua Mac Mini","isFavorite":true,"isNew":false}`)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("PATCH", "/api/devices/aa:bb:cc:11:22:33", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("patch expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var updated model.Device
	if err := json.NewDecoder(rec.Body).Decode(&updated); err != nil {
		t.Fatal(err)
	}
	if updated.CustomName != "Joshua Mac Mini" || !updated.IsFavorite || updated.IsNew {
		t.Fatalf("unexpected updated device: %+v", updated)
	}

	// System info
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/system", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("system expected 200, got %d", rec.Code)
	}

	// Delete device
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/devices/aa:bb:cc:11:22:33", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete expected 204, got %d", rec.Code)
	}
}
