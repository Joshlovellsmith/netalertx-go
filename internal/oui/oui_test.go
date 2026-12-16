package oui

import "testing"

func TestLoadEmbeddedAndLookup(t *testing.T) {
	db, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded failed: %v", err)
	}
	if db.Count() < 30000 {
		t.Fatalf("expected >30000 OUI entries, got %d", db.Count())
	}
	// Apple OUI 00:03:93
	if v := db.Lookup("00:03:93:11:22:33"); v == "" {
		t.Errorf("expected Apple vendor for 00:03:93, got empty")
	}
	// Locally administered MAC (02:xx:...)
	if v := db.Lookup("02:aa:bb:cc:dd:ee"); v != "Private / Randomized MAC" {
		t.Errorf("expected Private / Randomized MAC, got %q", v)
	}
	// Invalid MAC
	if v := db.Lookup("not-a-mac"); v != "" {
		t.Errorf("expected empty for invalid MAC, got %q", v)
	}
}
