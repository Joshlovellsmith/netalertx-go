// Package oui maps MAC address prefixes to IEEE-registered vendor names.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

//go:embed oui.tsv.gz
var embeddedOUIGz []byte

// DefaultURL is the IEEE MA-L registry in text form.
const DefaultURL = "https://standards-oui.ieee.org/oui/oui.txt"

const (
	// minEntries is the smallest table accepted from a download or cache file.
	minEntries = 1000
	// fetchTimeout bounds a whole registry download.
	fetchTimeout = 20 * time.Second
	// maxRedirects caps HTTP redirects followed during a download.
	maxRedirects = 3
	// maxDownloadBytes caps the registry body read into memory (the real file is ~6 MB).
	maxDownloadBytes = 64 << 20
)

// hexLine matches registry lines such as "00-03-93   (hex)		Apple, Inc.".
var hexLine = regexp.MustCompile(`^\s*([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.*\S)\s*$`)

// Database provides fast O(1) IEEE OUI vendor lookups from MAC addresses.
type Database struct {
	mu      sync.RWMutex
	entries map[string]string
}

// LoadEmbedded decompresses the embedded IEEE OUI table into memory.
func LoadEmbedded() (*Database, error) {
	entries, err := readGzipTSV(bytes.NewReader(embeddedOUIGz))
	if err != nil {
		return nil, err
	}
	return &Database{entries: entries}, nil
}

// Load reads the gzipped TSV cache at cachePath, falling back to the embedded table
// when cachePath is empty, missing, unreadable or holds fewer than minEntries prefixes.
func Load(cachePath string) (*Database, error) {
	if cachePath != "" {
		if entries, err := loadCache(cachePath); err == nil {
			return &Database{entries: entries}, nil
		}
	}
	return LoadEmbedded()
}

// loadCache parses and validates the gzipped TSV cache file at path.
func loadCache(path string) (map[string]string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: operator-configured cache path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	entries, err := readGzipTSV(f)
	if err != nil {
		return nil, err
	}
	if len(entries) < minEntries {
		return nil, fmt.Errorf("oui: cache has only %d entries", len(entries))
	}
	return entries, nil
}

// readGzipTSV parses gzipped "PREFIX\tVendor" lines into a prefix map.
func readGzipTSV(r io.Reader) (map[string]string, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()

	entries := make(map[string]string, 40000)
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		prefix, vendor, ok := strings.Cut(sc.Text(), "\t")
		if ok && len(prefix) == 6 {
			entries[prefix] = vendor
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// Refresh downloads the IEEE registry from DefaultURL; see RefreshFromURL.
func (d *Database) Refresh(ctx context.Context, cachePath string) (int, error) {
	return d.RefreshFromURL(ctx, DefaultURL, cachePath)
}

// RefreshFromURL downloads an IEEE oui.txt registry from url, writes it atomically to
// cachePath as gzipped TSV (mode 0600) and swaps it into d. It returns the entry count and
// leaves both the cache and d unchanged when the download yields fewer than minEntries.
func (d *Database) RefreshFromURL(ctx context.Context, url, cachePath string) (int, error) {
	if cachePath == "" {
		return 0, errors.New("oui: empty cache path")
	}
	entries, err := fetchRegistry(ctx, url)
	if err != nil {
		return 0, err
	}
	if len(entries) < minEntries {
		return 0, fmt.Errorf("oui: refusing update with only %d entries", len(entries))
	}
	if err := writeCache(cachePath, entries); err != nil {
		return 0, err
	}
	d.mu.Lock()
	d.entries = entries
	d.mu.Unlock()
	return len(entries), nil
}

// fetchRegistry downloads and parses the registry text at url.
func fetchRegistry(ctx context.Context, url string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("oui: build request: %w", err)
	}
	client := &http.Client{
		Timeout: fetchTimeout,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("oui: stopped after %d redirects", maxRedirects)
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oui: download: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oui: download: unexpected status %s", resp.Status)
	}
	return parseRegistry(io.LimitReader(resp.Body, maxDownloadBytes))
}

// parseRegistry extracts "XX-XX-XX (hex) Vendor" lines from an IEEE oui.txt stream.
func parseRegistry(r io.Reader) (map[string]string, error) {
	entries := make(map[string]string, 40000)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		m := hexLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		vendor := strings.Join(strings.Fields(m[4]), " ")
		if vendor == "" {
			continue
		}
		entries[strings.ToUpper(m[1]+m[2]+m[3])] = vendor
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("oui: parse: %w", err)
	}
	return entries, nil
}

// writeCache atomically replaces path with entries as sorted, gzipped TSV (mode 0600).
func writeCache(path string, entries map[string]string) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("oui: create cache dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".oui-*.tmp")
	if err != nil {
		return fmt.Errorf("oui: create temp cache: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("oui: restrict cache permissions: %w", err)
	}
	prefixes := make([]string, 0, len(entries))
	for p := range entries {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	zw := gzip.NewWriter(tmp)
	bw := bufio.NewWriter(zw)
	for _, p := range prefixes {
		if _, err := bw.WriteString(p + "\t" + entries[p] + "\n"); err != nil {
			return fmt.Errorf("oui: write cache: %w", err)
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("oui: write cache: %w", err)
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("oui: write cache: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("oui: sync cache: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("oui: close cache: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("oui: replace cache: %w", err)
	}
	return nil
}

// Lookup returns the manufacturer name for a MAC address, or "" if unknown.
func (d *Database) Lookup(mac string) string {
	norm := model.NormalizeMAC(mac)
	if norm == "" {
		return ""
	}
	if model.IsLocallyAdministeredMAC(norm) {
		return "Private / Randomized MAC"
	}
	prefix := strings.ToUpper(strings.ReplaceAll(norm[:8], ":", ""))
	d.mu.RLock()
	v := d.entries[prefix]
	d.mu.RUnlock()
	return v
}

// Count returns the number of loaded OUI prefixes.
func (d *Database) Count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.entries)
}
