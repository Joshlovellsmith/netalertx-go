package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
	"sync"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

//go:embed oui.tsv.gz
var embeddedOUIGz []byte

// Database provides fast O(1) IEEE OUI vendor lookups from MAC addresses.
type Database struct {
	mu      sync.RWMutex
	entries map[string]string
}

// LoadEmbedded decompresses the embedded IEEE OUI table into memory.
func LoadEmbedded() (*Database, error) {
	zr, err := gzip.NewReader(bytes.NewReader(embeddedOUIGz))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()

	entries := make(map[string]string, 40000)
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		line := sc.Text()
		prefix, vendor, ok := strings.Cut(line, "\t")
		if ok && len(prefix) == 6 {
			entries[prefix] = vendor
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return &Database{entries: entries}, nil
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
