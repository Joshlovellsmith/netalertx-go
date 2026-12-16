package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
)

// Config holds all runtime settings for NetAlertX-Go.
type Config struct {
	// Server
	ListenAddr    string `json:"listenAddr"`
	Port          int    `json:"port"`
	APIToken      string `json:"apiToken"`
	ReadOnlyToken string `json:"readOnlyToken,omitempty"`
	Password      string `json:"password,omitempty"`

	// Storage paths
	DataDir string `json:"dataDir"`
	DBPath  string `json:"dbPath"`
	LogDir  string `json:"logDir"`

	// Scanning
	ScanIntervalSec     int      `json:"scanIntervalSec"`
	OfflineGraceScans   int      `json:"offlineGraceScans"`
	ActiveSweep         bool     `json:"activeSweep"`
	UseArpScan          bool     `json:"useArpScan"`
	EnableMDNS          bool     `json:"enableMDNS"`
	EnableNBNS          bool     `json:"enableNBNS"`
	EnableDNS           bool     `json:"enableDNS"`
	Subnets             []string `json:"subnets"`
	Interfaces          []string `json:"interfaces"`
	SleepWakeGuard      bool     `json:"sleepWakeGuard"`
	EventRetentionDays  int      `json:"eventRetentionDays"`
	HistoryRetentionDay int      `json:"historyRetentionDays"`

	// Notifications
	NotifyNewDevice  bool   `json:"notifyNewDevice"`
	NotifyDeviceDown bool   `json:"notifyDeviceDown"`
	NotifyIPChange   bool   `json:"notifyIPChange"`
	WebhookURL       string `json:"webhookURL,omitempty"`
	WebhookAuth      string `json:"webhookAuth,omitempty"`
	NtfyURL          string `json:"ntfyURL,omitempty"`
	NtfyTopic        string `json:"ntfyTopic,omitempty"`
	NtfyToken        string `json:"ntfyToken,omitempty"`
	MacOSNotify      bool   `json:"macOSNotify"`

	// Integrations / Plugins
	AsusEnabled        bool   `json:"asusEnabled"`
	AsusURL            string `json:"asusURL,omitempty"`
	AsusUsername       string `json:"asusUsername,omitempty"`
	AsusPassword       string `json:"asusPassword,omitempty"`
	AsusInsecureTLS    bool   `json:"asusInsecureTLS"`
	AdGuardEnabled     bool   `json:"adguardEnabled"`
	AdGuardURL         string `json:"adguardURL,omitempty"`
	AdGuardUsername    string `json:"adguardUsername,omitempty"`
	AdGuardPassword    string `json:"adguardPassword,omitempty"`
	AdGuardInsecureTLS bool   `json:"adguardInsecureTLS"`
	TailscaleEnabled   bool   `json:"tailscaleEnabled"`
	TailscaleCLIPath   string `json:"tailscaleCLIPath,omitempty"`
}

// Manager provides thread-safe access and persistence for Config.
type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

// DefaultDataDir returns the idiomatic data directory for the current OS.
func DefaultDataDir() string {
	if v := os.Getenv("NETALERTX_DATA"); v != "" {
		return v
	}
	if runtime.GOOS == "darwin" {
		if os.Geteuid() == 0 {
			return "/Library/Application Support/NetAlertX"
		}
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, "Library", "Application Support", "NetAlertX")
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "share", "netalertx")
	}
	return "./data"
}

// DefaultConfig returns sensible, fast defaults for macOS arm64 and Linux.
func DefaultConfig() Config {
	dataDir := DefaultDataDir()
	return Config{
		ListenAddr:          "127.0.0.1",
		Port:                20211,
		APIToken:            generateToken(),
		DataDir:             dataDir,
		DBPath:              filepath.Join(dataDir, "netalertx.db"),
		LogDir:              filepath.Join(dataDir, "logs"),
		ScanIntervalSec:     60,
		OfflineGraceScans:   2,
		ActiveSweep:         true,
		UseArpScan:          true,
		EnableMDNS:          true,
		EnableNBNS:          true,
		EnableDNS:           true,
		Subnets:             []string{},
		Interfaces:          []string{},
		SleepWakeGuard:      true,
		EventRetentionDays:  90,
		HistoryRetentionDay: 30,
		NotifyNewDevice:     true,
		NotifyDeviceDown:    true,
		NotifyIPChange:      false,
		MacOSNotify:         false,
	}
}

// Load reads config from path (creating defaults if missing) and applies env overrides.
func Load(path string) (*Manager, error) {
	cfg := DefaultConfig()
	if path == "" {
		path = filepath.Join(cfg.DataDir, "config.json")
	}

	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	applyEnvOverrides(&cfg)
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(cfg.DataDir, "netalertx.db")
	}
	if cfg.LogDir == "" {
		cfg.LogDir = filepath.Join(cfg.DataDir, "logs")
	}
	if cfg.APIToken == "" {
		cfg.APIToken = generateToken()
	}
	clampBounds(&cfg)

	m := &Manager{path: path, cfg: cfg}
	if errors.Is(err, os.ErrNotExist) {
		_ = m.Save()
	}
	return m, nil
}

// Get returns a snapshot copy of the current configuration.
func (m *Manager) Get() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c := m.cfg
	c.Subnets = append([]string(nil), m.cfg.Subnets...)
	c.Interfaces = append([]string(nil), m.cfg.Interfaces...)
	return c
}

// Update replaces the configuration and persists it atomically.
func (m *Manager) Update(fn func(*Config)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(&m.cfg)
	clampBounds(&m.cfg)
	return m.saveLocked()
}

// Save writes the current config to disk atomically.
func (m *Manager) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveLocked()
}

// saveLocked writes the config to a fresh 0600 temp file in the same directory, fsyncs it and renames it over the target; the caller holds mu.
func (m *Manager) saveLocked() error {
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	//nolint:gosec // G117: config.json intentionally persists local tokens with 0600 permissions.
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	// CreateTemp always creates a new 0600 file, so a stale world-readable temp can never leak its mode onto the config.
	f, err := os.CreateTemp(dir, filepath.Base(m.path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, m.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Bounds for numeric settings; Load and Update clamp every value into these ranges.
const (
	MinScanIntervalSec   = 10
	MaxScanIntervalSec   = 86400
	MinOfflineGraceScans = 1
	MaxOfflineGraceScans = 100
	MinRetentionDays     = 1
	MaxRetentionDays     = 3650
)

// clampBounds forces the scan interval, offline grace and retention settings into their supported ranges.
func clampBounds(cfg *Config) {
	cfg.ScanIntervalSec = min(max(cfg.ScanIntervalSec, MinScanIntervalSec), MaxScanIntervalSec)
	cfg.OfflineGraceScans = min(max(cfg.OfflineGraceScans, MinOfflineGraceScans), MaxOfflineGraceScans)
	cfg.EventRetentionDays = min(max(cfg.EventRetentionDays, MinRetentionDays), MaxRetentionDays)
	cfg.HistoryRetentionDay = min(max(cfg.HistoryRetentionDay, MinRetentionDays), MaxRetentionDays)
}

// applyEnvOverrides applies NETALERTX_* environment variables on top of cfg.
func applyEnvOverrides(cfg *Config) {
	if v := os.Getenv("NETALERTX_LISTEN"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("NETALERTX_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			cfg.Port = p
		}
	}
	if v := os.Getenv("NETALERTX_DATA"); v != "" {
		cfg.DataDir = v
		cfg.DBPath = filepath.Join(v, "netalertx.db")
		cfg.LogDir = filepath.Join(v, "logs")
	}
	if v := os.Getenv("NETALERTX_DB"); v != "" {
		cfg.DBPath = v
	}
	if v := os.Getenv("NETALERTX_TOKEN"); v != "" {
		cfg.APIToken = v
	}
	if v := os.Getenv("NETALERTX_READONLY_TOKEN"); v != "" {
		cfg.ReadOnlyToken = v
	}
}

func generateToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "netalertx-local-token"
	}
	return hex.EncodeToString(b)
}
