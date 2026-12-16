package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
	"github.com/Joshlovellsmith/netalertx-go/internal/notify"
	"github.com/Joshlovellsmith/netalertx-go/internal/oui"
	"github.com/Joshlovellsmith/netalertx-go/internal/scanner"
	"github.com/Joshlovellsmith/netalertx-go/internal/store"
	"github.com/Joshlovellsmith/netalertx-go/internal/web"
)

// testEnv bundles a fully wired API server with its dependencies.
type testEnv struct {
	srv    *Server
	st     *store.Store
	cfg    *config.Manager
	broker *SSEBroker
}

// newTestEnv builds a Server backed by a temp-dir config and real SQLite WAL store.
func newTestEnv(t *testing.T, static fs.FS) *testEnv {
	t.Helper()
	t.Setenv("NETALERTX_TOKEN", "")
	t.Setenv("NETALERTX_READONLY_TOKEN", "")
	t.Setenv("NETALERTX_DATA", t.TempDir())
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
	srv := NewServer(cfgMgr, st, eng, not, ouiDB, broker, static)
	return &testEnv{srv: srv, st: st, cfg: cfgMgr, broker: broker}
}

// newTestServer keeps the original two-value helper for simple handler tests.
func newTestServer(t *testing.T) (*Server, *store.Store) {
	env := newTestEnv(t, nil)
	return env.srv, env.st
}

// startHTTP serves env over a real loopback listener; the broker is closed before the server so SSE streams end.
func startHTTP(t *testing.T, env *testEnv) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(env.srv)
	t.Cleanup(ts.Close)
	t.Cleanup(env.broker.Close)
	return ts
}

// do runs a request through the handler and returns the recorder.
func (e *testEnv) do(t *testing.T, method, target, body string, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if isMutating(method) {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

// decode unmarshals a recorder body into v, failing the test on error.
func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %T: %v (body %q)", v, err, rec.Body.String())
	}
	return v
}

// macs returns the sorted MACs of devs.
func macs(devs []model.Device) []string {
	out := make([]string, len(devs))
	for i, d := range devs {
		out[i] = d.MAC
	}
	sort.Strings(out)
	return out
}

// brokerClients returns the number of registered SSE clients.
func brokerClients(b *SSEBroker) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.clients)
}

// waitFor polls cond until it is true or the timeout elapses.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

const (
	macA = "aa:bb:cc:11:22:33" // online, new, favorite
	macB = "00:11:22:33:44:55" // offline, archived, vendor Acme
	macC = "da:a1:19:00:00:01" // online, random MAC
	macD = "00:11:22:33:44:66" // down, name contains LIKE metacharacters
)

// seedDevices inserts four devices covering every list filter.
func seedDevices(t *testing.T, st *store.Store) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	devs := []model.Device{
		{MAC: macA, Name: "mac-mini", LastIP: "192.168.1.50", Status: model.StatusOnline, IsNew: true, IsFavorite: true, FirstSeen: now, LastSeen: now},
		{MAC: macB, Name: "nas", Vendor: "Acme", LastIP: "192.168.1.60", Status: model.StatusOffline, IsArchived: true, FirstSeen: now, LastSeen: now.Add(-time.Hour)},
		{MAC: macC, Name: "iphone", LastIP: "192.168.1.70", Status: model.StatusOnline, IsRandomMAC: true, FirstSeen: now, LastSeen: now.Add(-time.Minute)},
		{MAC: macD, Name: "printer_100%", LastIP: "192.168.1.80", Status: model.StatusDown, FirstSeen: now, LastSeen: now.Add(-2 * time.Hour)},
	}
	for _, d := range devs {
		if err := st.UpsertDevice(context.Background(), d); err != nil {
			t.Fatal(err)
		}
	}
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

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health expected 200, got %d", rec.Code)
	}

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

	body := bytes.NewBufferString(`{"customName":"Joshua Mac Mini","isFavorite":true,"isNew":false}`)
	rec = httptest.NewRecorder()
	patch := httptest.NewRequest("PATCH", "/api/devices/aa:bb:cc:11:22:33", body)
	patch.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(rec, patch)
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

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/system", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("system expected 200, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/devices/aa:bb:cc:11:22:33", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete expected 204, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/devices/aa:bb:cc:11:22:33", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get after delete expected 404, got %d", rec.Code)
	}
}

func TestStaticUIServedFullStack(t *testing.T) {
	env := newTestEnv(t, web.StaticFS())
	ts := startHTTP(t, env)

	cases := []struct {
		path, ctype, contains string
		code                  int
	}{
		{"/", "text/html", "<", 200},
		{"/app.css", "text/css", "", 200},
		{"/app.js", "javascript", "", 200},
		{"/does-not-exist.js", "", "", 404},
	}
	for _, c := range cases {
		resp, err := http.Get(ts.URL + c.path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != c.code {
			t.Fatalf("%s: status %d, want %d", c.path, resp.StatusCode, c.code)
		}
		if c.code != 200 {
			continue
		}
		if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, c.ctype) {
			t.Fatalf("%s: content-type %q, want %q", c.path, ct, c.ctype)
		}
		if len(body) == 0 || !strings.Contains(string(body), c.contains) {
			t.Fatalf("%s: empty or unexpected body", c.path)
		}
	}

	// API routes still win over the catch-all file server.
	resp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("/api/health via full stack: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}

func TestAuthEnforcement(t *testing.T) {
	env := newTestEnv(t, web.StaticFS())
	seedDevices(t, env.st)

	// Open mode: no password means no token is required.
	if rec := env.do(t, "GET", "/api/devices", ""); rec.Code != 200 {
		t.Fatalf("open mode devices: %d", rec.Code)
	}

	if err := env.cfg.Update(func(c *config.Config) { c.Password = "hunter2" }); err != nil {
		t.Fatal(err)
	}
	token := env.cfg.Get().APIToken

	cases := []struct {
		name, target string
		hdr          []string
		want         int
	}{
		{"no token", "/api/devices", nil, 401},
		{"wrong bearer", "/api/devices", []string{"Authorization", "Bearer nope"}, 401},
		{"token without Bearer prefix", "/api/devices", []string{"Authorization", token}, 401},
		{"password as bearer", "/api/devices", []string{"Authorization", "Bearer hunter2"}, 401},
		{"bearer", "/api/devices", []string{"Authorization", "Bearer " + token}, 200},
		{"query token no longer accepted", "/api/devices?token=" + token, nil, 401},
		{"wrong query token", "/api/devices?token=nope", nil, 401},
		{"empty query token", "/api/devices?token=", nil, 401},
		{"device detail", "/api/devices/" + macA, nil, 401},
		{"config", "/api/config", nil, 401},
		{"events", "/api/events", nil, 401},
		{"stats", "/api/stats", nil, 401},
		{"sse", "/api/sse", nil, 401},
		{"health stays open", "/api/health", nil, 200},
		{"ui stays open", "/", nil, 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := env.do(t, "GET", c.target, "", c.hdr...)
			if rec.Code != c.want {
				t.Fatalf("GET %s: %d, want %d (%s)", c.target, rec.Code, c.want, rec.Body.String())
			}
		})
	}

	// Mutating routes are protected too.
	for _, r := range []struct{ method, target, body string }{
		{"PATCH", "/api/devices/" + macA, `{"isFavorite":false}`},
		{"DELETE", "/api/devices/" + macA, ""},
		{"PUT", "/api/config", `{}`},
		{"POST", "/api/scan", ""},
		{"POST", "/api/tools/wol", `{"mac":"` + macA + `"}`},
	} {
		if rec := env.do(t, r.method, r.target, r.body); rec.Code != 401 {
			t.Fatalf("%s %s without token: %d", r.method, r.target, rec.Code)
		}
	}
	if rec := env.do(t, "GET", "/api/devices/"+macA, ""); rec.Code != 401 {
		t.Fatal("device must survive unauthenticated DELETE")
	}

	// Non-canonical paths must never reach a protected handler without auth.
	for _, p := range []string{"//api/devices", "/api/./devices", "/x/../api/devices", "/api//devices"} {
		rec := env.do(t, "GET", p, "")
		if rec.Code == 200 || strings.Contains(rec.Body.String(), macA) {
			t.Fatalf("path %q bypassed auth: %d %s", p, rec.Code, rec.Body.String())
		}
	}
}

func TestAuthEmptyTokenNeverMatches(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.cfg.Update(func(c *config.Config) { c.Password = "pw"; c.APIToken = "" }); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/api/devices", "/api/devices?token="} {
		if rec := env.do(t, "GET", target, ""); rec.Code != 401 {
			t.Fatalf("GET %s with empty APIToken: %d, want 401", target, rec.Code)
		}
	}
	if rec := env.do(t, "GET", "/api/devices", "", "Authorization", "Bearer "); rec.Code != 401 {
		t.Fatalf("empty bearer with empty APIToken: %d, want 401", rec.Code)
	}
}

func TestDeviceListFilters(t *testing.T) {
	env := newTestEnv(t, nil)
	seedDevices(t, env.st)

	cases := []struct {
		query string
		want  []string
	}{
		{"", []string{macB, macD, macC, macA}},
		{"status=all", []string{macB, macD, macC, macA}},
		{"status=online", []string{macC, macA}},
		{"status=ONLINE", []string{macC, macA}},
		{"status=offline", []string{macB}},
		{"status=down", []string{macD}},
		{"status=bogus", nil},
		{"q=mac-mini", []string{macA}},
		{"q=ACME", []string{macB}},
		{"q=192.168.1.7", []string{macC}},
		{"q=" + macC, []string{macC}},
		{"q=100%25", []string{macD}},
		{"q=_", []string{macD}},
		{"q=%25", []string{macD}},
		{"q=%27%20OR%201%3D1%20--", nil},
		{"favorite=true", []string{macA}},
		{"favorite=1", []string{macA}},
		{"favorite=false", []string{macB, macD, macC, macA}},
		{"new=1", []string{macA}},
		{"new=true", []string{macA}},
		{"archived=true", []string{macB}},
		{"archived=1", []string{macB}},
		{"archived=false", []string{macD, macC, macA}},
		{"archived=0", []string{macD, macC, macA}},
		{"archived=maybe", []string{macB, macD, macC, macA}},
		{"random=true", []string{macC}},
		{"random=1", []string{macC}},
		{"status=online&favorite=1", []string{macA}},
		{"status=online&random=1&q=iphone", []string{macC}},
		{"status=offline&archived=false", nil},
	}
	for _, c := range cases {
		t.Run(c.query, func(t *testing.T) {
			rec := env.do(t, "GET", "/api/devices?"+c.query, "")
			if rec.Code != 200 {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			if strings.TrimSpace(rec.Body.String()) == "null" {
				t.Fatal("empty result must be [] not null")
			}
			got := macs(decode[[]model.Device](t, rec))
			want := append([]string(nil), c.want...)
			sort.Strings(want)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}

	// Default ordering is most recently seen first.
	all := decode[[]model.Device](t, env.do(t, "GET", "/api/devices", ""))
	order := []string{all[0].MAC, all[1].MAC, all[2].MAC, all[3].MAC}
	if strings.Join(order, ",") != strings.Join([]string{macA, macC, macB, macD}, ",") {
		t.Fatalf("order = %v", order)
	}
}

func TestDeviceMACValidationAndNotFound(t *testing.T) {
	env := newTestEnv(t, nil)
	seedDevices(t, env.st)

	invalid := []string{"nothex", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:00:5e:00:00:01", "aa:bb:cc"}
	for _, mac := range invalid {
		for _, r := range []struct{ method, suffix, body string }{
			{"GET", "", ""},
			{"PATCH", "", `{"isFavorite":true}`},
			{"DELETE", "", ""},
			{"GET", "/sessions", ""},
			{"GET", "/events", ""},
		} {
			rec := env.do(t, r.method, "/api/devices/"+mac+r.suffix, r.body)
			if rec.Code != 400 {
				t.Fatalf("%s %s%s: %d, want 400", r.method, mac, r.suffix, rec.Code)
			}
			if !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("error response must be JSON, got %q", rec.Header().Get("Content-Type"))
			}
		}
	}

	missing := "00:11:22:33:44:77"
	for _, r := range []struct{ method, body string }{
		{"GET", ""}, {"PATCH", `{"isFavorite":true}`}, {"DELETE", ""},
	} {
		if rec := env.do(t, r.method, "/api/devices/"+missing, r.body); rec.Code != 404 {
			t.Fatalf("%s missing device: %d, want 404", r.method, rec.Code)
		}
	}
	for _, suffix := range []string{"/sessions", "/events"} {
		rec := env.do(t, "GET", "/api/devices/"+missing+suffix, "")
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
			t.Fatalf("%s for unknown device: %d %q, want 200 []", suffix, rec.Code, rec.Body.String())
		}
	}

	// Non-canonical spellings resolve to the stored device.
	for _, alias := range []string{"AA:BB:CC:11:22:33", "AA-BB-CC-11-22-33", "aabb.cc11.2233"} {
		rec := env.do(t, "GET", "/api/devices/"+alias, "")
		if rec.Code != 200 || decode[model.Device](t, rec).MAC != macA {
			t.Fatalf("alias %s: %d", alias, rec.Code)
		}
	}
}

func TestPatchDeviceBodies(t *testing.T) {
	env := newTestEnv(t, nil)
	seedDevices(t, env.st)
	target := "/api/devices/" + macA

	for _, bad := range []string{"{not json", "", "[1,2]", `{"isFavorite":"yes"}`, `{"customName":`} {
		if rec := env.do(t, "PATCH", target, bad); rec.Code != 400 {
			t.Fatalf("PATCH body %q: %d, want 400", bad, rec.Code)
		}
	}

	huge := `{"comments":"` + strings.Repeat("a", 2<<20) + `"}`
	if rec := env.do(t, "PATCH", target, huge); rec.Code != 400 {
		t.Fatalf("oversized PATCH: %d, want 400", rec.Code)
	}
	dev := decode[model.Device](t, env.do(t, "GET", target, ""))
	if dev.Comments != "" {
		t.Fatal("oversized PATCH partially applied")
	}

	// Unknown and read-only fields are ignored; only DeviceUpdate fields change.
	rec := env.do(t, "PATCH", target, `{"mac":"00:00:00:00:00:01","status":"down","lastIP":"1.1.1.1","owner":"me","isArchived":true}`)
	if rec.Code != 200 {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body.String())
	}
	dev = decode[model.Device](t, rec)
	// Status is read-only via PATCH (archiving may reset it to offline, but never to the posted "down").
	if dev.MAC != macA || dev.Status == model.StatusDown || dev.LastIP != "192.168.1.50" || dev.Owner != "me" || !dev.IsArchived {
		t.Fatalf("unexpected patch result: %+v", dev)
	}

	// An empty object is a valid no-op.
	if rec := env.do(t, "PATCH", target, `{}`); rec.Code != 200 {
		t.Fatalf("empty patch: %d %s", rec.Code, rec.Body.String())
	}
}

func TestEventsSessionsHistoryStats(t *testing.T) {
	env := newTestEnv(t, nil)
	seedDevices(t, env.st)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	for _, ev := range []model.Event{
		{MAC: macA, IP: "192.168.1.50", Type: model.EventConnected, Timestamp: now.Add(-3 * time.Minute)},
		{MAC: macA, IP: "192.168.1.51", Type: model.EventIPChanged, Timestamp: now.Add(-2 * time.Minute)},
		{MAC: macB, IP: "192.168.1.60", Type: model.EventNewDevice, Timestamp: now.Add(-1 * time.Minute)},
	} {
		if _, err := env.st.InsertEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	evCases := []struct {
		query string
		n     int
	}{
		{"", 3},
		{"?mac=AA:BB:CC:11:22:33", 2},
		{"?mac=" + macB, 1},
		{"?type=new_device", 1},
		{"?type=nope", 0},
		{"?mac=" + macA + "&type=ip_changed", 1},
		{"?limit=1", 1},
		{"?limit=-5", 3},
		{"?limit=abc", 3},
		{"?limit=999999999", 3},
		{"?mac=garbage", 0},
	}
	for _, c := range evCases {
		rec := env.do(t, "GET", "/api/events"+c.query, "")
		if rec.Code != 200 {
			t.Fatalf("events%s: %d", c.query, rec.Code)
		}
		if got := decode[[]model.Event](t, rec); len(got) != c.n {
			t.Fatalf("events%s: %d results, want %d", c.query, len(got), c.n)
		}
	}
	evs := decode[[]model.Event](t, env.do(t, "GET", "/api/events", ""))
	if evs[0].Type != model.EventNewDevice || evs[2].Type != model.EventConnected {
		t.Fatalf("events not newest-first: %+v", evs)
	}
	devEvs := decode[[]model.Event](t, env.do(t, "GET", "/api/devices/"+macA+"/events?limit=1", ""))
	if len(devEvs) != 1 || devEvs[0].Type != model.EventIPChanged {
		t.Fatalf("device events: %+v", devEvs)
	}

	// Sessions: one closed hour-long session, one still open.
	if err := env.st.OpenSession(ctx, macA, "192.168.1.50", now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := env.st.CloseOpenSession(ctx, macA, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := env.st.OpenSession(ctx, macA, "192.168.1.51", now.Add(-10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	sess := decode[[]model.Session](t, env.do(t, "GET", "/api/devices/AA-BB-CC-11-22-33/sessions", ""))
	if len(sess) != 2 {
		t.Fatalf("sessions: %+v", sess)
	}
	if sess[0].EndedAt != nil || sess[0].DurationS < 590 || sess[0].DurationS > 700 {
		t.Fatalf("open session: %+v", sess[0])
	}
	if sess[1].EndedAt == nil || sess[1].DurationS != 3600 {
		t.Fatalf("closed session: %+v", sess[1])
	}
	if got := decode[[]model.Session](t, env.do(t, "GET", "/api/devices/"+macA+"/sessions?limit=1", "")); len(got) != 1 {
		t.Fatalf("session limit: %d", len(got))
	}

	// History window clamps.
	for _, ts := range []time.Time{now.Add(-time.Hour), now.Add(-30 * time.Hour), now.Add(-100 * 24 * time.Hour)} {
		if err := env.st.RecordOnlineHistory(ctx, model.OnlineHistoryPoint{Timestamp: ts, Online: 2, Total: 4}); err != nil {
			t.Fatal(err)
		}
	}
	histCases := []struct {
		query string
		n     int
	}{
		{"", 1}, {"?hours=0", 1}, {"?hours=-3", 1}, {"?hours=abc", 1}, {"?hours=48", 2}, {"?hours=99999999", 2},
	}
	for _, c := range histCases {
		rec := env.do(t, "GET", "/api/history"+c.query, "")
		if rec.Code != 200 {
			t.Fatalf("history%s: %d", c.query, rec.Code)
		}
		if got := decode[[]model.OnlineHistoryPoint](t, rec); len(got) != c.n {
			t.Fatalf("history%s: %d points, want %d", c.query, len(got), c.n)
		}
	}

	stats := decode[model.DashboardStats](t, env.do(t, "GET", "/api/stats", ""))
	// Total and the presence buckets exclude archived devices (macB).
	if stats.Total != 3 || stats.Online != 2 || stats.Offline != 0 || stats.Down != 1 ||
		stats.Favorites != 1 || stats.Archived != 1 || stats.RandomMACs != 1 {
		t.Fatalf("stats: %+v", stats)
	}
}

func TestEmptyCollectionsAreArrays(t *testing.T) {
	env := newTestEnv(t, nil)
	for _, p := range []string{"/api/devices", "/api/events", "/api/history", "/api/devices/" + macA + "/sessions"} {
		rec := env.do(t, "GET", p, "")
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
			t.Fatalf("%s: %d %q, want []", p, rec.Code, rec.Body.String())
		}
	}
}

func TestConfigGetAndPut(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.cfg.Update(func(c *config.Config) { c.Password = "s3cret-pass" }); err != nil {
		t.Fatal(err)
	}
	before := env.cfg.Get()
	auth := []string{"Authorization", "Bearer " + before.APIToken}

	rec := env.do(t, "GET", "/api/config", "", auth...)
	if rec.Code != 200 {
		t.Fatalf("GET config: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "s3cret-pass") {
		t.Fatal("GET /api/config leaks the UI password")
	}
	got := decode[config.Config](t, rec)
	if got.ScanIntervalSec != before.ScanIntervalSec || got.Port != before.Port {
		t.Fatalf("GET config mismatch: %+v", got)
	}

	// Attempts to wipe the token, change the password, or go below minimums are ignored.
	put := `{"apiToken":"","password":"hacked","port":1,"listenAddr":"9.9.9.9","dbPath":"/etc/passwd",
		"scanIntervalSec":5,"offlineGraceScans":0,"eventRetentionDays":-1,"historyRetentionDays":0,
		"subnets":["10.0.0.0/24"],"webhookURL":"  https://example.invalid/hook  ","notifyIPChange":true}`
	rec = env.do(t, "PUT", "/api/config", put, auth...)
	if rec.Code != 200 {
		t.Fatalf("PUT config: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "s3cret-pass") {
		t.Fatal("PUT /api/config response leaks the UI password")
	}
	after := env.cfg.Get()
	if after.APIToken != before.APIToken || after.APIToken == "" {
		t.Fatal("PUT wiped or changed APIToken")
	}
	if after.Password != "s3cret-pass" {
		t.Fatalf("PUT changed password to %q", after.Password)
	}
	if after.Port != before.Port || after.ListenAddr != before.ListenAddr || after.DBPath != before.DBPath {
		t.Fatalf("PUT changed server/storage settings: %+v", after)
	}
	if after.ScanIntervalSec != before.ScanIntervalSec || after.OfflineGraceScans != before.OfflineGraceScans {
		t.Fatalf("PUT applied below-minimum values: %+v", after)
	}
	if after.EventRetentionDays != before.EventRetentionDays || after.HistoryRetentionDay != before.HistoryRetentionDay {
		t.Fatalf("PUT applied non-positive retention: %+v", after)
	}
	if len(after.Subnets) != 1 || after.WebhookURL != "https://example.invalid/hook" || !after.NotifyIPChange {
		t.Fatalf("PUT did not apply valid fields: %+v", after)
	}

	// A valid interval is accepted.
	if rec := env.do(t, "PUT", "/api/config", `{"scanIntervalSec":30,"offlineGraceScans":4}`, auth...); rec.Code != 200 {
		t.Fatalf("PUT valid: %d", rec.Code)
	}
	if c := env.cfg.Get(); c.ScanIntervalSec != 30 || c.OfflineGraceScans != 4 {
		t.Fatalf("valid values not applied: %+v", c)
	}

	// Malformed and oversized bodies are rejected without changing anything.
	for _, bad := range []string{"[", "", `{"scanIntervalSec":"fast"}`, `{"subnets":` + `"` + strings.Repeat("x", 2<<20) + `"}`} {
		if rec := env.do(t, "PUT", "/api/config", bad, auth...); rec.Code != 400 {
			t.Fatalf("PUT bad body (%d bytes): %d, want 400", len(bad), rec.Code)
		}
	}
	if c := env.cfg.Get(); c.ScanIntervalSec != 30 {
		t.Fatal("rejected PUT mutated config")
	}
}

func TestToolsRejectMalformedJSON(t *testing.T) {
	env := newTestEnv(t, nil)
	for _, p := range []string{"/api/tools/wol", "/api/tools/ping", "/api/tools/portscan", "/api/tools/dns"} {
		if rec := env.do(t, "POST", p, "{"); rec.Code != 400 {
			t.Fatalf("%s malformed: %d, want 400", p, rec.Code)
		}
		if rec := env.do(t, "POST", p, `{"host":"`+strings.Repeat("a", 64<<10)+`"}`); rec.Code != 400 {
			t.Fatalf("%s oversized: %d, want 400", p, rec.Code)
		}
	}
}

// sseClient is a connected /api/sse reader.
type sseClient struct {
	resp   *http.Response
	r      *bufio.Reader
	cancel context.CancelFunc
}

// dialSSE connects to /api/sse and waits for the initial comment.
func dialSSE(t *testing.T, baseURL string) *sseClient {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/sse", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		cancel()
		t.Fatalf("sse: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	c := &sseClient{resp: resp, r: bufio.NewReader(resp.Body), cancel: cancel}
	t.Cleanup(c.close)
	line, err := c.r.ReadString('\n')
	if err != nil || line != ": connected\n" {
		t.Fatalf("hello = %q, %v", line, err)
	}
	return c
}

// close disconnects the client.
func (c *sseClient) close() {
	c.cancel()
	_ = c.resp.Body.Close()
}

// next returns the next event name and data payload, skipping comments.
func (c *sseClient) next(t *testing.T) (string, string) {
	t.Helper()
	var ev, data string
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			t.Fatalf("read sse: %v", err)
		}
		line = strings.TrimRight(line, "\n")
		switch {
		case line == "":
			if ev != "" || data != "" {
				return ev, data
			}
		case strings.HasPrefix(line, ":"):
		case strings.HasPrefix(line, "event: "):
			ev = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			data = strings.TrimPrefix(line, "data: ")
		}
	}
}

func TestSSEBroadcastAndDisconnectCleanup(t *testing.T) {
	env := newTestEnv(t, nil)
	ts := startHTTP(t, env)

	a := dialSSE(t, ts.URL)
	b := dialSSE(t, ts.URL)
	if n := brokerClients(env.broker); n != 2 {
		t.Fatalf("clients = %d, want 2", n)
	}

	env.broker.Broadcast(model.SSEMessage{Event: "event", Data: model.Event{MAC: macA, Type: model.EventConnected}})
	env.broker.Broadcast(model.SSEMessage{Event: "stats", Data: model.DashboardStats{Total: 7, Online: 3}})
	env.broker.Broadcast(model.SSEMessage{Data: "plain"})

	for _, c := range []*sseClient{a, b} {
		ev, data := c.next(t)
		var got model.Event
		if ev != "event" || json.Unmarshal([]byte(data), &got) != nil || got.MAC != macA {
			t.Fatalf("event frame = %q %q", ev, data)
		}
		ev, data = c.next(t)
		var st model.DashboardStats
		if ev != "stats" || json.Unmarshal([]byte(data), &st) != nil || st.Total != 7 || st.Online != 3 {
			t.Fatalf("stats frame = %q %q", ev, data)
		}
		if ev, data = c.next(t); ev != "message" || data != `"plain"` {
			t.Fatalf("default frame = %q %q", ev, data)
		}
	}

	// Unmarshalable payloads are skipped, not fatal.
	env.broker.Broadcast(model.SSEMessage{Event: "bad", Data: make(chan int)})
	env.broker.Broadcast(model.SSEMessage{Event: "after", Data: 1})
	if ev, _ := a.next(t); ev != "after" {
		t.Fatalf("stream broken after bad payload: got %q", ev)
	}

	a.close()
	waitFor(t, 3*time.Second, "client a removal", func() bool { return brokerClients(env.broker) == 1 })
	b.close()
	waitFor(t, 3*time.Second, "client b removal", func() bool { return brokerClients(env.broker) == 0 })

	// Broadcasting with no clients is a no-op.
	env.broker.Broadcast(model.SSEMessage{Event: "nobody"})
}

func TestSSESlowClientDoesNotBlockAndIsEvicted(t *testing.T) {
	old := sseWriteTimeout
	sseWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { sseWriteTimeout = old })

	env := newTestEnv(t, nil)
	ts := startHTTP(t, env)

	// A raw TCP client that sends the request and then never reads.
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := fmt.Fprint(conn, "GET /api/sse HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "slow client registration", func() bool { return brokerClients(env.broker) == 1 })

	fast := dialSSE(t, ts.URL)
	var fastFrames atomic.Int64
	fastDone := make(chan struct{})
	go func() {
		defer close(fastDone)
		for {
			line, err := fast.r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "event: ") {
				fastFrames.Add(1)
			}
		}
	}()

	payload := strings.Repeat("x", 64<<10)
	var worst time.Duration
	deadline := time.Now().Add(10 * time.Second)
	for brokerClients(env.broker) > 1 {
		if time.Now().After(deadline) {
			t.Fatal("stalled SSE client was never evicted (handler goroutine leak)")
		}
		start := time.Now()
		env.broker.Broadcast(model.SSEMessage{Event: "bulk", Data: payload})
		if d := time.Since(start); d > worst {
			worst = d
		}
		time.Sleep(2 * time.Millisecond)
	}
	if worst > 250*time.Millisecond {
		t.Fatalf("Broadcast blocked for %v behind a stalled client", worst)
	}

	// The fast client is still connected and still receiving.
	before := fastFrames.Load()
	env.broker.Broadcast(model.SSEMessage{Event: "final", Data: 1})
	waitFor(t, 3*time.Second, "fast client frame", func() bool { return fastFrames.Load() > before })
	if brokerClients(env.broker) != 1 {
		t.Fatalf("fast client was evicted")
	}
	fast.close()
	<-fastDone
	waitFor(t, 3*time.Second, "fast client removal", func() bool { return brokerClients(env.broker) == 0 })
}

func TestSSEBrokerCloseEndsStreams(t *testing.T) {
	env := newTestEnv(t, nil)
	ts := startHTTP(t, env)
	c := dialSSE(t, ts.URL)

	env.broker.Close()
	env.broker.Close() // idempotent
	if _, err := io.ReadAll(c.r); err != nil {
		t.Fatalf("stream did not end cleanly: %v", err)
	}
	waitFor(t, 3*time.Second, "client removal after Close", func() bool { return brokerClients(env.broker) == 0 })

	resp, err := http.Get(ts.URL + "/api/sse")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("SSE after Close: %d, want 503", resp.StatusCode)
	}
}

func TestServeShutdownWithOpenSSEStream(t *testing.T) {
	env := newTestEnv(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- env.srv.Serve(ctx, ln) }()

	base := "http://" + ln.Addr().String()
	// No keep-alives: a pooled transport can leave a speculatively dialed socket in StateNew,
	// which net/http's Shutdown deliberately waits up to 5s for regardless of SSE handling.
	probe := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	waitFor(t, 3*time.Second, "server up", func() bool {
		resp, err := probe.Get(base + "/api/health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == 200
	})
	c := dialSSE(t, base)

	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v on clean shutdown", err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("shutdown took %v with an open SSE stream", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
	if _, err := io.ReadAll(c.r); err != nil && !strings.Contains(err.Error(), "EOF") {
		t.Logf("stream ended with %v", err)
	}
}

func TestListenAndServeBadAddr(t *testing.T) {
	env := newTestEnv(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() { errCh <- env.srv.ListenAndServe(context.Background(), ln.Addr().String()) }()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected address-in-use error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe hung on a busy address")
	}
}

func TestConcurrentStressRace(t *testing.T) {
	env := newTestEnv(t, nil)
	seedDevices(t, env.st)
	ts := startHTTP(t, env)
	client := ts.Client()

	const workers = 20
	const iters = 15
	var wg sync.WaitGroup
	errs := make(chan error, workers*iters*5)
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			mac := []string{macA, macB, macC, macD}[w%4]
			for i := range iters {
				reqs := []struct{ method, path, body string }{
					{"GET", "/api/devices", ""},
					{"GET", "/api/stats", ""},
					{"PATCH", "/api/devices/" + mac, fmt.Sprintf(`{"isFavorite":%t,"comments":"w%d-i%d"}`, i%2 == 0, w, i)},
					{"GET", "/api/events?limit=50", ""},
					{"GET", "/api/devices/" + mac, ""},
				}
				for _, r := range reqs {
					var body io.Reader
					if r.body != "" {
						body = strings.NewReader(r.body)
					}
					req, _ := http.NewRequest(r.method, ts.URL+r.path, body)
					if body != nil {
						req.Header.Set("Content-Type", "application/json")
					}
					resp, err := client.Do(req)
					if err != nil {
						errs <- err
						return
					}
					b, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode != 200 {
						errs <- fmt.Errorf("%s %s: %d %s", r.method, r.path, resp.StatusCode, b)
						return
					}
				}
				if _, err := env.st.InsertEvent(context.Background(), model.Event{MAC: mac, Type: model.EventConnected}); err != nil {
					errs <- err
					return
				}
				env.broker.Broadcast(model.SSEMessage{Event: "stats", Data: i})
			}
		}(w)
	}
	// Config readers/writers race alongside the HTTP traffic.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 30 {
			if err := env.cfg.Update(func(c *config.Config) { c.ScanIntervalSec = 10 + i }); err != nil {
				errs <- err
				return
			}
			_ = env.cfg.Get()
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	evs := decode[[]model.Event](t, env.do(t, "GET", "/api/events?limit=1000", ""))
	if len(evs) != workers*iters {
		t.Fatalf("events = %d, want %d (lost writes)", len(evs), workers*iters)
	}
	if n := len(decode[[]model.Device](t, env.do(t, "GET", "/api/devices", ""))); n != 4 {
		t.Fatalf("devices = %d after stress", n)
	}
}

func TestDeviceCSVBackup(t *testing.T) {
	e := newTestEnv(t, nil)
	const path = "/api/devices/import.csv"
	const data = "devMAC,devName,devOwner,devType,devLastIP,devFavorite,devArchived,devAlertDown,devComments\r\nAA-BB-CC-DD-EE-FF,Desk,Alex,PC,192.0.2.3,1,0,true,\"a,b\"\r\ninvalid,x,,,,,,,\r\n"
	rec := e.do(t, "POST", path, data, "Content-Type", "text/csv; charset=utf-8")
	if counts := decode[map[string]int](t, rec); counts["imported"] != 1 || counts["skipped"] != 1 {
		t.Fatal(rec.Body.String())
	}
	rec = e.do(t, "POST", "/api/devices", `{"mac":"aa:bb:cc:dd:ee:ff","customName":"My desk","alertEvents":true}`)
	d := decode[model.Device](t, rec)
	if rec.Code != 201 || d.Name != "Desk" || d.Owner != "Alex" || !d.IsFavorite || !d.AlertDown || !d.AlertEvents || d.Comments != "a,b" || d.Type != "PC" || d.LastIP != "192.0.2.3" {
		t.Fatal(d)
	}
	rec = e.do(t, "GET", "/api/devices/export.csv", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "\r\n") || !strings.Contains(rec.Body.String(), `"a,b"`) {
		t.Fatal(rec.Body.String())
	}
	body, _ := json.Marshal(map[string]string{"csv": rec.Body.String()})
	other := newTestEnv(t, nil)
	rec = other.do(t, "POST", path, string(body))
	if counts := decode[map[string]int](t, rec); counts["imported"] != 1 {
		t.Fatal(rec.Body.String())
	}
	copyDev, err := other.st.GetDevice(t.Context(), d.MAC)
	if err != nil || copyDev.CustomName != "My desk" || copyDev.Comments != d.Comments || !copyDev.FirstSeen.Equal(d.FirstSeen) {
		t.Fatal(copyDev, err)
	}
	rec = e.do(t, "GET", "/api/backup/db", "")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/x-sqlite3" || !bytes.HasPrefix(rec.Body.Bytes(), []byte("SQLite format 3\x00")) {
		t.Fatal(rec.Code, rec.Header())
	}
}

func TestWANRoutes(t *testing.T) {
	e := newTestEnv(t, nil)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "192.0.2.3") }))
	defer ts.Close()
	m := scanner.NewWANMonitor(nil, nil)
	m.SetEndpoints([]string{ts.URL})
	e.srv.SetWANMonitor(m)
	status := decode[scanner.WANStatus](t, e.do(t, "POST", "/api/wan/check", ""))
	if !status.Online || status.IP != "192.0.2.3" {
		t.Fatal(status)
	}
	if cached := decode[scanner.WANStatus](t, e.do(t, "GET", "/api/wan", "")); cached != status {
		t.Fatal(cached)
	}
}

type countedPayload struct{ calls int }

func (p *countedPayload) MarshalJSON() ([]byte, error) { p.calls++; return []byte("42"), nil }

func TestSSEMarshalsOnce(t *testing.T) {
	b := NewSSEBroker()
	defer b.Close()
	a, c := make(chan []byte, 1), make(chan []byte, 1)
	b.clients[a] = struct{}{}
	b.clients[c] = struct{}{}
	p := new(countedPayload)
	b.Broadcast(model.SSEMessage{Data: p})
	if p.calls != 1 || len(a) != 1 || len(c) != 1 || string(<-a) != "event: message\ndata: 42\n\n" || string(<-c) != "event: message\ndata: 42\n\n" {
		t.Fatal("expected a single marshal and two frames")
	}
}
