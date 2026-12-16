package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

// captured records one HTTP request received by a test server.
type captured struct {
	path   string
	header http.Header
	body   []byte
}

// recorder is a thread-safe httptest server that records requests and returns status.
type recorder struct {
	mu     sync.Mutex
	reqs   []captured
	status int
	srv    *httptest.Server
}

func newRecorder(t *testing.T, status int) *recorder {
	t.Helper()
	r := &recorder{status: status}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.reqs = append(r.reqs, captured{path: req.URL.Path, header: req.Header.Clone(), body: b})
		r.mu.Unlock()
		w.WriteHeader(r.status)
		_, _ = w.Write([]byte("resp"))
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *recorder) all() []captured {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]captured(nil), r.reqs...)
}

// newManager loads a config manager from a temp file and applies fn.
func newManager(t *testing.T, fn func(*config.Config)) *config.Manager {
	t.Helper()
	m, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Update(func(c *config.Config) {
		c.NotifyNewDevice, c.NotifyDeviceDown, c.NotifyIPChange, c.MacOSNotify = false, false, false, false
		c.WebhookURL, c.NtfyURL, c.NtfyTopic = "", "", ""
		fn(c)
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

var testDev = model.Device{MAC: "aa:bb:cc:dd:ee:01", Name: "Laptop", Vendor: "Acme", LastIP: "192.168.1.5", AlertDown: true, AlertEvents: true}

func testEvent(typ model.EventType) model.Event {
	return model.Event{ID: 7, MAC: testDev.MAC, DeviceName: "Laptop", IP: "192.168.1.5", Type: typ,
		Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func TestDispatchWebhookPayloadAndAuth(t *testing.T) {
	rec := newRecorder(t, http.StatusOK)
	mgr := newManager(t, func(c *config.Config) {
		c.NotifyNewDevice = true
		c.WebhookURL = rec.srv.URL + "/hook"
		c.WebhookAuth = "Token abc\r\nX-Injected: 1"
	})
	var got []model.SSEMessage
	d := NewDispatcher(mgr, func(m model.SSEMessage) { got = append(got, m) })
	d.Dispatch(context.Background(), testEvent(model.EventNewDevice), testDev)
	d.Wait()

	if len(got) != 1 || got[0].Event != "event" || got[0].Data.(model.Event).ID != 7 {
		t.Fatalf("broadcast: %+v", got)
	}
	reqs := rec.all()
	if len(reqs) != 1 {
		t.Fatalf("webhook requests = %d", len(reqs))
	}
	r := reqs[0]
	if r.path != "/hook" || r.header.Get("Content-Type") != "application/json" {
		t.Fatalf("path/content-type: %s %s", r.path, r.header.Get("Content-Type"))
	}
	if auth := r.header.Get("Authorization"); auth != "Token abc  X-Injected: 1" || r.header.Get("X-Injected") != "" {
		t.Fatalf("auth header not sanitized: %q", auth)
	}
	var p WebhookPayload
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Event.Type != model.EventNewDevice || p.Event.ID != 7 || p.Device.MAC != testDev.MAC ||
		p.Device.Vendor != "Acme" || !strings.Contains(p.Title, "Laptop") || p.Test {
		t.Fatalf("payload: %+v", p)
	}
}

func TestDispatchNtfyHeaders(t *testing.T) {
	rec := newRecorder(t, http.StatusOK)
	mgr := newManager(t, func(c *config.Config) {
		c.NotifyDeviceDown = true
		c.NtfyURL = rec.srv.URL + "/"
		c.NtfyTopic = "netalert"
		c.NtfyToken = "tk_123"
	})
	d := NewDispatcher(mgr, nil)
	dev := testDev
	dev.Name = "Evil\nName"
	d.Dispatch(context.Background(), testEvent(model.EventDeviceDown), dev)
	d.Wait()

	reqs := rec.all()
	if len(reqs) != 1 {
		t.Fatalf("ntfy requests = %d", len(reqs))
	}
	r := reqs[0]
	if r.path != "/netalert" {
		t.Fatalf("path = %s", r.path)
	}
	if r.header.Get("Authorization") != "Bearer tk_123" {
		t.Fatalf("auth = %q", r.header.Get("Authorization"))
	}
	if r.header.Get("Title") != "Device down: Evil Name" || r.header.Get("Priority") != "high" || r.header.Get("Tags") != "warning" {
		t.Fatalf("headers: %v", r.header)
	}
	if !strings.Contains(string(r.body), "no longer responding") {
		t.Fatalf("body = %q", r.body)
	}
}

func TestDispatchNtfyNoTokenNoAuth(t *testing.T) {
	rec := newRecorder(t, http.StatusOK)
	mgr := newManager(t, func(c *config.Config) {
		c.NotifyIPChange = true
		c.NtfyURL, c.NtfyTopic = rec.srv.URL, "t"
	})
	d := NewDispatcher(mgr, nil)
	d.Dispatch(context.Background(), testEvent(model.EventIPChanged), testDev)
	d.Wait()
	reqs := rec.all()
	if len(reqs) != 1 || reqs[0].header.Get("Authorization") != "" || reqs[0].header.Get("Priority") != "default" {
		t.Fatalf("reqs: %+v", reqs)
	}
}

func TestDispatchGating(t *testing.T) {
	cases := []struct {
		name string
		cfg  func(*config.Config)
		ev   model.EventType
		dev  func(*model.Device)
		want int
	}{
		{"new disabled", func(c *config.Config) {}, model.EventNewDevice, nil, 0},
		{"new enabled", func(c *config.Config) { c.NotifyNewDevice = true }, model.EventNewDevice, nil, 1},
		{"down needs device alert", func(c *config.Config) { c.NotifyDeviceDown = true }, model.EventDeviceDown,
			func(d *model.Device) { d.AlertDown = false }, 0},
		{"down enabled", func(c *config.Config) { c.NotifyDeviceDown = true }, model.EventDeviceDown, nil, 1},
		{"ip disabled", func(c *config.Config) { c.NotifyNewDevice = true }, model.EventIPChanged, nil, 0},
		{"ip enabled", func(c *config.Config) { c.NotifyIPChange = true }, model.EventIPChanged, nil, 1},
		{"ip needs alertEvents", func(c *config.Config) { c.NotifyIPChange = true }, model.EventIPChanged,
			func(d *model.Device) { d.AlertEvents = false }, 0},
		{"new needs alertEvents", func(c *config.Config) { c.NotifyNewDevice = true }, model.EventNewDevice,
			func(d *model.Device) { d.AlertEvents = false }, 0},
		{"archived never", func(c *config.Config) { c.NotifyNewDevice, c.NotifyDeviceDown, c.NotifyIPChange = true, true, true },
			model.EventDeviceDown, func(d *model.Device) { d.IsArchived = true }, 0},
		{"connected never", func(c *config.Config) { c.NotifyNewDevice, c.NotifyDeviceDown, c.NotifyIPChange = true, true, true },
			model.EventConnected, nil, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := newRecorder(t, http.StatusOK)
			mgr := newManager(t, func(c *config.Config) { tc.cfg(c); c.WebhookURL = rec.srv.URL })
			broadcasts := 0
			d := NewDispatcher(mgr, func(model.SSEMessage) { broadcasts++ })
			dev := testDev
			if tc.dev != nil {
				tc.dev(&dev)
			}
			d.Dispatch(context.Background(), testEvent(tc.ev), dev)
			d.Wait()
			if broadcasts != 1 {
				t.Fatalf("broadcasts = %d, want 1 always", broadcasts)
			}
			if n := len(rec.all()); n != tc.want {
				t.Fatalf("deliveries = %d, want %d", n, tc.want)
			}
		})
	}
}

func TestDispatchSurvivesCanceledContextAndNilManager(t *testing.T) {
	rec := newRecorder(t, http.StatusOK)
	mgr := newManager(t, func(c *config.Config) { c.NotifyNewDevice = true; c.WebhookURL = rec.srv.URL })
	ctx, cancel := context.WithCancel(context.Background())
	d := NewDispatcher(mgr, nil)
	d.Dispatch(ctx, testEvent(model.EventNewDevice), testDev)
	cancel()
	d.Wait()
	if len(rec.all()) != 1 {
		t.Fatal("delivery should not depend on caller context")
	}
	called := false
	NewDispatcher(nil, func(model.SSEMessage) { called = true }).Dispatch(context.Background(), testEvent(model.EventNewDevice), testDev)
	if !called {
		t.Fatal("nil manager should still broadcast")
	}
}

func TestSendTest(t *testing.T) {
	hook := newRecorder(t, http.StatusOK)
	ntfy := newRecorder(t, http.StatusOK)
	mgr := newManager(t, func(c *config.Config) {
		c.WebhookURL = hook.srv.URL
		c.NtfyURL, c.NtfyTopic = ntfy.srv.URL, "topic"
	})
	d := NewDispatcher(mgr, nil)
	if err := d.SendTest(context.Background()); err != nil {
		t.Fatal(err)
	}
	hr, nr := hook.all(), ntfy.all()
	if len(hr) != 1 || len(nr) != 1 {
		t.Fatalf("hook=%d ntfy=%d", len(hr), len(nr))
	}
	var p WebhookPayload
	if err := json.Unmarshal(hr[0].body, &p); err != nil || !p.Test {
		t.Fatalf("test payload: %+v %v", p, err)
	}
	if nr[0].header.Get("Title") != "NetAlertX test notification" {
		t.Fatalf("ntfy title = %q", nr[0].header.Get("Title"))
	}
}

func TestSendTestErrors(t *testing.T) {
	bad := newRecorder(t, http.StatusUnauthorized)
	good := newRecorder(t, http.StatusOK)
	mgr := newManager(t, func(c *config.Config) {
		c.WebhookURL = good.srv.URL
		c.NtfyURL, c.NtfyTopic = bad.srv.URL, "x"
	})
	err := NewDispatcher(mgr, nil).SendTest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "ntfy") || !strings.Contains(err.Error(), "401") ||
		strings.Contains(err.Error(), "webhook") {
		t.Fatalf("err = %v", err)
	}
	if err := NewDispatcher(newManager(t, func(*config.Config) {}), nil).SendTest(context.Background()); err == nil {
		t.Fatal("expected error with no channels configured")
	}
	if err := NewDispatcher(nil, nil).SendTest(context.Background()); err == nil {
		t.Fatal("expected error with nil manager")
	}
}

func TestSendTestTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(block); srv.Close() })
	mgr := newManager(t, func(c *config.Config) { c.WebhookURL = srv.URL })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := NewDispatcher(mgr, nil).SendTest(ctx); err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("SendTest did not honor context deadline")
	}
}

func TestMacOSChannel(t *testing.T) {
	mgr := newManager(t, func(c *config.Config) { c.NotifyNewDevice = true; c.MacOSNotify = true })
	var mu sync.Mutex
	var scripts []string
	d := NewDispatcher(mgr, nil)
	d.goos = "darwin"
	d.runOSA = func(_ context.Context, s string) error {
		mu.Lock()
		scripts = append(scripts, s)
		mu.Unlock()
		return nil
	}
	dev := testDev
	dev.Name = `Bob's "Mac" \ book`
	d.Dispatch(context.Background(), testEvent(model.EventNewDevice), dev)
	d.Wait()
	if len(scripts) != 1 {
		t.Fatalf("scripts = %d", len(scripts))
	}
	if !strings.Contains(scripts[0], `subtitle "New device: Bob's \"Mac\" \\ book"`) ||
		!strings.HasPrefix(scripts[0], `display notification "`) {
		t.Fatalf("script = %s", scripts[0])
	}

	// Not on darwin: channel is not configured.
	d2 := NewDispatcher(mgr, nil)
	d2.goos = "linux"
	if err := d2.SendTest(context.Background()); err == nil {
		t.Fatal("macOS channel should be ignored off darwin")
	}
}

func TestErrorsNeverEchoUpstreamBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("SECRET-INTERNAL-RESPONSE"))
	}))
	t.Cleanup(srv.Close)
	mgr := newManager(t, func(c *config.Config) { c.WebhookURL = srv.URL })
	err := NewDispatcher(mgr, nil).SendTest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err = %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	target := newRecorder(t, http.StatusOK)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.srv.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redir.Close)
	mgr := newManager(t, func(c *config.Config) { c.WebhookURL = redir.URL; c.WebhookAuth = "Bearer s" })
	err := NewDispatcher(mgr, nil).SendTest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want HTTP 307", err)
	}
	if n := len(target.all()); n != 0 {
		t.Fatalf("redirect target received %d requests", n)
	}
}

func TestDeliveryConcurrencyIsBounded(t *testing.T) {
	var mu sync.Mutex
	inFlight, peak := 0, 0
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		peak = max(peak, inFlight)
		mu.Unlock()
		<-release
		mu.Lock()
		inFlight--
		mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	mgr := newManager(t, func(c *config.Config) { c.NotifyNewDevice = true; c.WebhookURL = srv.URL })
	d := NewDispatcher(mgr, nil)
	for range 12 {
		d.Dispatch(context.Background(), testEvent(model.EventNewDevice), testDev)
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	d.Wait()
	if peak > maxConcurrentSends || peak == 0 {
		t.Fatalf("peak concurrent sends = %d, want 1..%d", peak, maxConcurrentSends)
	}
}

func TestOsascriptPathIsAbsolute(t *testing.T) {
	if osascriptPath != "/usr/bin/osascript" {
		t.Fatalf("osascriptPath = %q", osascriptPath)
	}
}

func TestEscapeAppleScript(t *testing.T) {
	got := escapeAppleScript("a\"b\\c\nd")
	if got != `a\"b\\c d` {
		t.Fatalf("got %q", got)
	}
}
