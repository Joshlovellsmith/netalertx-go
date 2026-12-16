package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// isolateEnv clears every NETALERTX_* override and points HOME at a temp dir so tests never touch real user data.
func isolateEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"NETALERTX_PORT", "NETALERTX_LISTEN", "NETALERTX_DATA", "NETALERTX_DB", "NETALERTX_TOKEN", "NETALERTX_READONLY_TOKEN"} {
		t.Setenv(k, "")
	}
	t.Setenv("HOME", t.TempDir())
}

// readDisk decodes the config file at path.
func readDisk(t *testing.T, path string) Config {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return c
}

func TestLoadCreatesDefaultFileWhenMissing(t *testing.T) {
	isolateEnv(t)
	path := filepath.Join(t.TempDir(), "nested", "dir", "config.json")
	m, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	c := m.Get()
	if c.Port != 20211 || c.ListenAddr != "127.0.0.1" || c.ScanIntervalSec != 60 || c.OfflineGraceScans != 2 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if len(c.APIToken) != 48 {
		t.Fatalf("expected 48-hex-char generated token, got %q", c.APIToken)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("default config not written: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config perm = %o, want 600", perm)
	}
	if disk := readDisk(t, path); disk.APIToken != c.APIToken {
		t.Fatalf("persisted token %q != in-memory %q", disk.APIToken, c.APIToken)
	}

	// Reloading must keep the same token rather than regenerating it.
	m2, err := Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if m2.Get().APIToken != c.APIToken {
		t.Fatal("token changed across reload")
	}
}

func TestLoadExistingFileAndClampsMinimums(t *testing.T) {
	isolateEnv(t)
	path := filepath.Join(t.TempDir(), "config.json")
	raw := `{"port": 9999, "listenAddr": "127.0.0.1", "apiToken": "tok", "scanIntervalSec": 1,
		"offlineGraceScans": 0, "subnets": ["10.0.0.0/24"], "dataDir": "/x"}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	c := m.Get()
	if c.Port != 9999 || c.ListenAddr != "127.0.0.1" || c.APIToken != "tok" {
		t.Fatalf("file values not applied: %+v", c)
	}
	if c.ScanIntervalSec != 10 || c.OfflineGraceScans != 1 {
		t.Fatalf("minimums not enforced: interval=%d grace=%d", c.ScanIntervalSec, c.OfflineGraceScans)
	}
	if len(c.Subnets) != 1 || c.Subnets[0] != "10.0.0.0/24" {
		t.Fatalf("subnets = %v", c.Subnets)
	}
	// Defaults survive for keys the file omits.
	if !c.EnableMDNS || c.EventRetentionDays != 90 {
		t.Fatalf("defaults lost for omitted keys: %+v", c)
	}
}

func TestLoadEmptyTokenInFileIsRegenerated(t *testing.T) {
	isolateEnv(t)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"apiToken": ""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Get().APIToken == "" {
		t.Fatal("empty token must be regenerated so auth can never compare against \"\"")
	}
}

func TestLoadRejectsCorruptJSON(t *testing.T) {
	isolateEnv(t)
	for name, body := range map[string]string{
		"truncated":  `{"port": 1`,
		"garbage":    "\x00\x01not json",
		"wrong type": `{"port": "abc"}`,
		"array":      `[1,2,3]`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			m, err := Load(path)
			if err == nil || m != nil {
				t.Fatalf("expected error and nil manager, got m=%v err=%v", m, err)
			}
			// A corrupt file must never be overwritten with defaults.
			got, _ := os.ReadFile(path)
			if string(got) != body {
				t.Fatalf("corrupt config was rewritten: %q", got)
			}
		})
	}
}

func TestLoadUnreadablePathErrors(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir() // a directory, not a file: ReadFile fails with a non-ENOENT error
	if _, err := Load(dir); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected non-ENOENT read error, got %v", err)
	}
}

func TestEnvOverrides(t *testing.T) {
	isolateEnv(t)
	dataDir := t.TempDir()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"port": 1234, "listenAddr": "1.2.3.4", "apiToken": "file-token"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETALERTX_PORT", "8080")
	t.Setenv("NETALERTX_LISTEN", "127.0.0.1")
	t.Setenv("NETALERTX_DATA", dataDir)
	t.Setenv("NETALERTX_TOKEN", "env-token")
	t.Setenv("NETALERTX_READONLY_TOKEN", "env-ro-token")

	m, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c := m.Get()
	if c.Port != 8080 || c.ListenAddr != "127.0.0.1" || c.APIToken != "env-token" || c.ReadOnlyToken != "env-ro-token" {
		t.Fatalf("env overrides not applied: %+v", c)
	}
	if c.DataDir != dataDir || c.DBPath != filepath.Join(dataDir, "netalertx.db") || c.LogDir != filepath.Join(dataDir, "logs") {
		t.Fatalf("data dir override: %+v", c)
	}
}

func TestEnvOverrideInvalidPortIgnored(t *testing.T) {
	for _, bad := range []string{"abc", "-1", "0", "8080x"} {
		t.Run(bad, func(t *testing.T) {
			isolateEnv(t)
			t.Setenv("NETALERTX_PORT", bad)
			m, err := Load(filepath.Join(t.TempDir(), "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			if p := m.Get().Port; p != 20211 {
				t.Fatalf("invalid NETALERTX_PORT=%q produced port %d", bad, p)
			}
		})
	}
}

func TestEmptyPathUsesDataDir(t *testing.T) {
	isolateEnv(t)
	dataDir := t.TempDir()
	t.Setenv("NETALERTX_DATA", dataDir)
	m, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "config.json")); err != nil {
		t.Fatalf("expected config under NETALERTX_DATA: %v", err)
	}
	if m.Get().DataDir != dataDir {
		t.Fatalf("DataDir = %q", m.Get().DataDir)
	}
}

func TestUpdateEnforcesMinimumsAndPersists(t *testing.T) {
	isolateEnv(t)
	path := filepath.Join(t.TempDir(), "config.json")
	m, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Update(func(c *Config) {
		c.ScanIntervalSec = 3
		c.OfflineGraceScans = -5
		c.WebhookURL = "https://example.invalid/hook"
	}); err != nil {
		t.Fatal(err)
	}
	c := m.Get()
	if c.ScanIntervalSec != 10 || c.OfflineGraceScans != 1 {
		t.Fatalf("minimums not enforced: %+v", c)
	}
	if err := m.Update(func(c *Config) {
		c.ScanIntervalSec, c.OfflineGraceScans = 1_000_000, 500
		c.EventRetentionDays, c.HistoryRetentionDay = 99_999, 0
	}); err != nil {
		t.Fatal(err)
	}
	if c := m.Get(); c.ScanIntervalSec != 86400 || c.OfflineGraceScans != 100 ||
		c.EventRetentionDays != 3650 || c.HistoryRetentionDay != 1 {
		t.Fatalf("bounds not enforced: %+v", c)
	}
	if err := m.Update(func(c *Config) { c.ScanIntervalSec, c.OfflineGraceScans = 3, -5 }); err != nil {
		t.Fatal(err)
	}
	disk := readDisk(t, path)
	if disk.ScanIntervalSec != 10 || disk.OfflineGraceScans != 1 || disk.WebhookURL != "https://example.invalid/hook" {
		t.Fatalf("disk not updated: %+v", disk)
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp file left behind: %v", err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %o", st.Mode().Perm())
	}
}

// A leftover world-readable temp file (e.g. from a crash or an older version) must not leak its
// permissions onto the config, which holds the API token and notification secrets.
func TestUpdateWritesPrivateFileEvenWithStaleTemp(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	m, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".tmp", []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path+".tmp", 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Update(func(c *Config) { c.NtfyToken = "secret" }); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config perm = %o after stale temp, want 600", perm)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "config.json" && e.Name() != "config.json.tmp" {
			t.Fatalf("unexpected leftover file %q", e.Name())
		}
	}
}

func TestUpdateFailureReturnsError(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	m, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the target with a non-empty directory so the rename cannot succeed.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "block"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := m.Update(func(c *Config) { c.Port = 1 }); err == nil {
		t.Fatal("expected Update to report the persist failure")
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(leftovers) != 0 {
		t.Fatalf("failed save left temp files: %v", leftovers)
	}
}

func TestGetReturnsIndependentCopy(t *testing.T) {
	isolateEnv(t)
	m, err := Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Update(func(c *Config) { c.Subnets = []string{"10.0.0.0/8"}; c.Interfaces = []string{"eth0"} }); err != nil {
		t.Fatal(err)
	}
	c := m.Get()
	c.Subnets[0] = "mutated"
	c.Interfaces[0] = "mutated"
	again := m.Get()
	if again.Subnets[0] != "10.0.0.0/8" || again.Interfaces[0] != "eth0" {
		t.Fatalf("Get leaked internal slices: %+v", again)
	}
}

func TestConcurrentGetUpdate(t *testing.T) {
	isolateEnv(t)
	path := filepath.Join(t.TempDir(), "config.json")
	m, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for i := range 10 {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			for j := range 20 {
				if err := m.Update(func(c *Config) {
					c.ScanIntervalSec = 10 + i + j
					c.Subnets = append(c.Subnets[:0:0], "10.0.0.0/24")
				}); err != nil {
					errs <- err
					return
				}
			}
		}(i)
		go func() {
			defer wg.Done()
			for range 200 {
				c := m.Get()
				if c.ScanIntervalSec < 10 {
					errs <- errors.New("observed interval below minimum")
					return
				}
				_ = len(c.Subnets)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	// The file on disk must be valid JSON matching the final in-memory state.
	if disk := readDisk(t, path); disk.ScanIntervalSec != m.Get().ScanIntervalSec {
		t.Fatalf("disk interval %d != memory %d", disk.ScanIntervalSec, m.Get().ScanIntervalSec)
	}
}
