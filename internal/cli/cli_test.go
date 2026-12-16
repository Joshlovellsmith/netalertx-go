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
