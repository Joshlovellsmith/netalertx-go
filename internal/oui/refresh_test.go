package oui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeRegistry renders an IEEE oui.txt-style body with n synthetic prefixes starting at FC0000,
// plus a real-looking Apple entry and some noise lines.
func fakeRegistry(n int) string {
	var b strings.Builder
	b.WriteString("OUI/MA-L                                                    Organization\n")
	b.WriteString("company_id                                                  Organization\n\n")
	b.WriteString("00-03-93   (hex)\t\tTest Apple, Inc.\n")
	b.WriteString("000393     (base 16)\t\tTest Apple, Inc.\n")
	b.WriteString("\t\t\t\t1 Infinite Loop\n\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "FC-%02X-%02X   (hex)\t\tVendor   %d\tLtd\r\n", (i>>8)&0xff, i&0xff, i)
	}
	return b.String()
}

func serve(t *testing.T, body string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRefreshFromURLAndLoadCache(t *testing.T) {
	srv := serve(t, fakeRegistry(1500), http.StatusOK)
	cache := filepath.Join(t.TempDir(), "sub", "oui.tsv.gz")
	db, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	n, err := db.RefreshFromURL(context.Background(), srv.URL, cache)
	if err != nil {
		t.Fatalf("RefreshFromURL: %v", err)
	}
	if n != 1501 || db.Count() != 1501 {
		t.Fatalf("n=%d count=%d, want 1501", n, db.Count())
	}
	if v := db.Lookup("00:03:93:11:22:33"); v != "Test Apple, Inc." {
		t.Fatalf("Apple lookup = %q", v)
	}
	if v := db.Lookup("fc:00:05:00:00:01"); v != "Vendor 5 Ltd" {
		t.Fatalf("synthetic lookup = %q (whitespace should be collapsed)", v)
	}
	info, err := os.Stat(cache)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache perms: %v %v", info, err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(cache), ".oui-*")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}

	loaded, err := Load(cache)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Count() != 1501 || loaded.Lookup("fc:00:05:00:00:01") != "Vendor 5 Ltd" {
		t.Fatalf("Load(cache) count=%d", loaded.Count())
	}
}

func TestRefreshRejectsSmallOrFailedDownloads(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "oui.tsv.gz")
	good := serve(t, fakeRegistry(1200), http.StatusOK)
	db, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RefreshFromURL(context.Background(), good.URL, cache); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cache)

	for name, srv := range map[string]*httptest.Server{
		"too few":    serve(t, fakeRegistry(10), http.StatusOK),
		"bad status": serve(t, fakeRegistry(1500), http.StatusInternalServerError),
		"garbage":    serve(t, "<html>nope</html>", http.StatusOK),
	} {
		if _, err := db.RefreshFromURL(context.Background(), srv.URL, cache); err == nil {
			t.Fatalf("%s: expected error", name)
		}
		if db.Count() != 1201 {
			t.Fatalf("%s: entries replaced (count=%d)", name, db.Count())
		}
		if after, _ := os.ReadFile(cache); string(after) != string(before) {
			t.Fatalf("%s: cache overwritten", name)
		}
	}
	if _, err := db.RefreshFromURL(context.Background(), good.URL, ""); err == nil {
		t.Fatal("expected error for empty cache path")
	}
}

func TestRefreshRedirectCap(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+r.URL.Path+"x", http.StatusFound)
	}))
	defer srv.Close()
	db := &Database{entries: map[string]string{}}
	_, err := db.RefreshFromURL(context.Background(), srv.URL+"/", filepath.Join(t.TempDir(), "c.gz"))
	if err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Fatalf("err = %v, want redirect cap", err)
	}
}

func TestRefreshHonorsContext(t *testing.T) {
	srv := serve(t, fakeRegistry(1500), http.StatusOK)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	db := &Database{entries: map[string]string{}}
	if _, err := db.RefreshFromURL(ctx, srv.URL, filepath.Join(t.TempDir(), "c.gz")); err == nil {
		t.Fatal("expected error from cancelled context")
	}
}

func TestLoadFallsBackToEmbedded(t *testing.T) {
	emb, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "corrupt.gz")
	if err := os.WriteFile(corrupt, []byte("not gzip at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	small := filepath.Join(dir, "small.gz")
	if err := writeCache(small, map[string]string{"AABBCC": "Tiny"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", filepath.Join(dir, "missing.gz"), corrupt, small} {
		db, err := Load(p)
		if err != nil {
			t.Fatalf("Load(%q): %v", p, err)
		}
		if db.Count() != emb.Count() {
			t.Fatalf("Load(%q) count=%d, want embedded %d", p, db.Count(), emb.Count())
		}
	}
}

func TestConcurrentLookupDuringRefresh(t *testing.T) {
	srv := serve(t, fakeRegistry(1500), http.StatusOK)
	db, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(t.TempDir(), "oui.tsv.gz")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = db.Lookup("00:03:93:11:22:33")
				_ = db.Count()
			}
		}()
	}
	if _, err := db.RefreshFromURL(context.Background(), srv.URL, cache); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}
