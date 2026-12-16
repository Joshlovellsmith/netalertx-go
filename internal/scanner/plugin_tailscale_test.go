package scanner

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func TestParseTailscaleStatus(t *testing.T) {
	const raw = `{"Self":{"ID":"self","HostName":"local","Online":false,"TailscaleIPs":["100.64.1.1"]},
 "Peer":{"a":{"ID":"peer","DNSName":"node.example.ts.net.","OS":"linux","Online":true,"TailscaleIPs":["fd00::1","100.64.1.2","100.64.1.3","fd00::2"]},"b":{"ID":"gone","Online":false}}}`
	now := time.Now()
	obs, err := ParseTailscaleStatus([]byte(raw), now)
	if err != nil || len(obs) != 2 {
		t.Fatal(obs, err)
	}
	if obs[0].Hostname != "local" || obs[0].Vendor != "Tailscale" || obs[0].MAC == obs[1].MAC {
		t.Fatal(obs)
	}
	want := model.Observation{MAC: "02:73:2f:fc:1d:06", IP: "100.64.1.2", IPv6: "fd00::1", Vendor: "Tailscale (linux)", Hostname: "node.example.ts.net", Interface: "tailscale", Source: "tailscale", SeenAt: now}
	if obs[1] != want || !model.IsLocallyAdministeredMAC(obs[1].MAC) {
		t.Fatal(obs)
	}
	changed, err := ParseTailscaleStatus([]byte(strings.ReplaceAll(raw, "100.64.1.2", "100.64.2.1")), now.Add(time.Hour))
	if err != nil || len(changed) != 2 || changed[1].MAC != want.MAC {
		t.Fatal(changed, err)
	}
	for _, bad := range []string{`{}`, `{"Self":{}}`, `{"BackendState":"Stopped","Peer":{}}`} {
		if _, err := ParseTailscaleStatus([]byte(bad), now); err == nil {
			t.Fatal(bad)
		}
	}
	// Non-JSON output (e.g. macOS Tailscale.app GUI fallback) must include output snippet in error.
	const guiMsg = "The Tailscale GUI failed to start: Cannot run Tailscale GUI. Another instance is already running."
	_, err = ParseTailscaleStatus([]byte(guiMsg), now)
	if err == nil || !strings.Contains(err.Error(), "The Tailscale GUI failed to start") {
		t.Fatalf("expected error containing CLI output snippet, got %v", err)
	}
}

func TestTailscaleEnv_SetsBeCLIAndDarwinHome(t *testing.T) {
	fakeUsers := t.TempDir()
	adminHome := filepath.Join(fakeUsers, "admin")
	if err := os.MkdirAll(filepath.Join(adminHome, tailscaleDarwinGroupContainer), 0o750); err != nil {
		t.Fatal(err)
	}

	env := tailscaleEnv("darwin", []string{"PATH=/usr/bin:/bin"}, fakeUsers)
	if !slices.Contains(env, "TAILSCALE_BE_CLI=1") {
		t.Fatalf("expected TAILSCALE_BE_CLI=1 in env, got %v", env)
	}
	if !slices.Contains(env, "HOME="+adminHome) {
		t.Fatalf("expected HOME=%s in env, got %v", adminHome, env)
	}

	// Existing non-empty HOME must be preserved, and TAILSCALE_BE_CLI=0 overridden to 1.
	env2 := tailscaleEnv("darwin", []string{"HOME=/Users/custom", "TAILSCALE_BE_CLI=0"}, fakeUsers)
	if !slices.Contains(env2, "HOME=/Users/custom") || !slices.Contains(env2, "TAILSCALE_BE_CLI=1") {
		t.Fatalf("unexpected env2: %v", env2)
	}
	if slices.Contains(env2, "TAILSCALE_BE_CLI=0") {
		t.Fatalf("TAILSCALE_BE_CLI=0 should be overridden: %v", env2)
	}
}
