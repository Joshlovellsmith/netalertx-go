package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func TestCLISubcommands(t *testing.T) {
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/stats":
			_ = json.NewEncoder(w).Encode(model.DashboardStats{Total: 3, Online: 2, Offline: 1, LastScanAt: time.Now().UTC()})
		case r.Method == http.MethodGet && r.URL.Path == "/api/devices":
			_ = json.NewEncoder(w).Encode([]model.Device{{MAC: "00:11:22:33:44:55", Name: "mac-mini", LastIP: "192.168.1.5", Status: model.StatusOnline}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/backup/db":
			_, _ = w.Write([]byte("SQLite format 3\x00"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	var out, errBuf bytes.Buffer
	if err := Run(context.Background(), []string{"status", "--url", ts.URL, "--token", "secret-tok"}, &out, &errBuf); err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if gotAuth != "Bearer secret-tok" {
		t.Fatalf("expected Bearer auth, got %q", gotAuth)
	}
	if !strings.Contains(out.String(), "Total: 3") {
		t.Fatalf("unexpected status output: %s", out.String())
	}

	out.Reset()
	if err := Run(context.Background(), []string{"devices", "--url", ts.URL, "--token", "secret-tok", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("devices failed: %v", err)
	}
	if !strings.Contains(out.String(), "mac-mini") {
		t.Fatalf("unexpected devices output: %s", out.String())
	}

	out.Reset()
	dst := filepath.Join(t.TempDir(), "snap.db")
	if err := Run(context.Background(), []string{"backup", "--url", ts.URL, "--token", "secret-tok", dst}, &out, &errBuf); err != nil {
		t.Fatalf("backup failed: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || !strings.HasPrefix(string(b), "SQLite format 3") {
		t.Fatalf("unexpected backup content: %q err=%v", string(b), err)
	}
}

func TestCLIDeviceUpdateInterleavedAndBoolFlags(t *testing.T) {
	var gotPath string
	var gotBody model.DeviceUpdate
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		gotPath = r.URL.Path
		gotBody = model.DeviceUpdate{}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(model.Device{MAC: "00:11:22:33:44:55"})
	}))
	defer ts.Close()

	// Flags after positional args (matches README examples).
	var out, errBuf bytes.Buffer
	err := Run(context.Background(), []string{
		"device", "update", "00:11:22:33:44:55",
		"--name", "Mac mini",
		"--favorite",
		"--alert-down",
		"--alert-events=false",
		"--new=false",
		"--url", ts.URL,
		"--token", "tok",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("device update (flags after args) failed: %v", err)
	}
	if gotPath != "/api/devices/00:11:22:33:44:55" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	if gotBody.CustomName == nil || *gotBody.CustomName != "Mac mini" {
		t.Fatalf("expected customName='Mac mini', got %v", gotBody.CustomName)
	}
	if gotBody.IsFavorite == nil || !*gotBody.IsFavorite {
		t.Fatalf("expected isFavorite=true, got %v", gotBody.IsFavorite)
	}
	if gotBody.AlertDown == nil || !*gotBody.AlertDown {
		t.Fatalf("expected alertDown=true, got %v", gotBody.AlertDown)
	}
	if gotBody.AlertEvents == nil || *gotBody.AlertEvents {
		t.Fatalf("expected alertEvents=false, got %v", gotBody.AlertEvents)
	}
	if gotBody.IsNew == nil || *gotBody.IsNew {
		t.Fatalf("expected isNew=false, got %v", gotBody.IsNew)
	}
	if gotBody.IsArchived != nil || gotBody.StaticIP != nil || gotBody.Owner != nil {
		t.Fatalf("expected unset fields to remain nil, got %+v", gotBody)
	}

	// Flags before positional args + explicit false & empty string clearing.
	out.Reset()
	err = Run(context.Background(), []string{
		"device", "--url", ts.URL, "--token", "tok",
		"--favorite=false", "--alert-down=false", "--comments=",
		"update", "00:11:22:33:44:55",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("device update (flags before args) failed: %v", err)
	}
	if gotBody.IsFavorite == nil || *gotBody.IsFavorite {
		t.Fatalf("expected isFavorite=false, got %v", gotBody.IsFavorite)
	}
	if gotBody.AlertDown == nil || *gotBody.AlertDown {
		t.Fatalf("expected alertDown=false, got %v", gotBody.AlertDown)
	}
	if gotBody.Comments == nil || *gotBody.Comments != "" {
		t.Fatalf("expected explicit empty comments, got %v", gotBody.Comments)
	}
	if gotBody.CustomName != nil {
		t.Fatalf("expected unset customName to be nil, got %v", gotBody.CustomName)
	}
}
