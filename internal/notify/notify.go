// Package notify fans device events out to the UI (SSE) and to external alert channels.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

const (
	// sendTimeout bounds each individual channel delivery.
	sendTimeout = 5 * time.Second
	// maxConcurrentSends caps simultaneous outbound deliveries so an event burst cannot open unbounded connections.
	maxConcurrentSends = 4
	// osascriptPath is absolute so a planted osascript earlier in PATH is never executed.
	osascriptPath = "/usr/bin/osascript"
)

// Dispatcher routes events to the SSE broadcaster and configured notification channels.
type Dispatcher struct {
	cfgMgr      *config.Manager
	onBroadcast func(model.SSEMessage)
	client      *http.Client
	wg          sync.WaitGroup
	sem         chan struct{}

	// goos and runOSA are indirections so tests can exercise the macOS path.
	goos   string
	runOSA func(ctx context.Context, script string) error
}

// WebhookPayload is the JSON body POSTed to the configured webhook.
type WebhookPayload struct {
	Event   model.Event  `json:"event"`
	Device  model.Device `json:"device"`
	Title   string       `json:"title"`
	Message string       `json:"message"`
	Test    bool         `json:"test,omitempty"`
}

// message is a rendered, channel-independent notification.
type message struct {
	title    string
	body     string
	priority string
	tags     string
	ev       model.Event
	dev      model.Device
	test     bool
}

// NewDispatcher builds a Dispatcher reading settings from cfgMgr on every dispatch.
func NewDispatcher(cfgMgr *config.Manager, onBroadcast func(model.SSEMessage)) *Dispatcher {
	return &Dispatcher{
		cfgMgr:      cfgMgr,
		onBroadcast: onBroadcast,
		client: &http.Client{
			Timeout: sendTimeout,
			// Never follow redirects: a webhook target must not be able to bounce requests (and auth headers) elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sem:    make(chan struct{}, maxConcurrentSends),
		goos:   runtime.GOOS,
		runOSA: runOsascript,
	}
}

// deliver runs send under the concurrency semaphore and a per-delivery timeout derived from ctx.
func (d *Dispatcher) deliver(ctx context.Context, send func(context.Context, message) error, m message) error {
	select {
	case d.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-d.sem }()
	cctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	return send(cctx, m)
}

// Wait blocks until all in-flight asynchronous deliveries have finished.
func (d *Dispatcher) Wait() {
	d.wg.Wait()
}

// Dispatch broadcasts ev to the UI and, if the event type is enabled, delivers it asynchronously
// to every configured external channel. It never blocks on network I/O.
func (d *Dispatcher) Dispatch(ctx context.Context, ev model.Event, dev model.Device) {
	if d.onBroadcast != nil {
		d.onBroadcast(model.SSEMessage{Event: "event", Data: ev})
	}
	if d.cfgMgr == nil {
		return
	}
	cfg := d.cfgMgr.Get()
	if !shouldNotify(cfg, ev, dev) {
		return
	}
	msg := render(ev, dev)
	// Deliveries outlive the caller's request, so detach from its cancellation.
	base := context.WithoutCancel(ctx)
	for name, send := range d.channels(cfg) {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			if err := d.deliver(base, send, msg); err != nil {
				slog.Warn("notification delivery failed", "channel", name, "event", ev.Type, "mac", ev.MAC, "err", err)
			}
		}()
	}
}

// SendTest delivers a test notification synchronously to every configured external channel
// and returns the joined errors of any that failed.
func (d *Dispatcher) SendTest(ctx context.Context) error {
	if d.cfgMgr == nil {
		return errors.New("notify: no configuration")
	}
	cfg := d.cfgMgr.Get()
	chans := d.channels(cfg)
	if len(chans) == 0 {
		return errors.New("notify: no notification channels configured")
	}
	now := time.Now().UTC()
	dev := model.Device{MAC: "00:00:5e:00:53:01", Name: "NetAlertX Test Device", LastIP: "192.0.2.1",
		Status: model.StatusOnline, FirstSeen: now, LastSeen: now}
	ev := model.Event{MAC: dev.MAC, DeviceName: dev.Name, IP: dev.LastIP, Type: model.EventNewDevice,
		Details: "This is a test notification from NetAlertX.", Timestamp: now}
	msg := render(ev, dev)
	msg.title = "NetAlertX test notification"
	msg.body = "Notifications are configured correctly."
	msg.tags = "white_check_mark"
	msg.test = true

	var (
		mu   sync.Mutex
		errs []error
		wg   sync.WaitGroup
	)
	for name, send := range chans {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := d.deliver(ctx, send, msg); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// shouldNotify reports whether ev should go to external channels: never for archived devices,
// down events need the device's AlertDown flag, and other events need its AlertEvents flag.
func shouldNotify(cfg config.Config, ev model.Event, dev model.Device) bool {
	if dev.IsArchived {
		return false
	}
	switch ev.Type {
	case model.EventNewDevice:
		return cfg.NotifyNewDevice && dev.AlertEvents
	case model.EventDeviceDown:
		return cfg.NotifyDeviceDown && dev.AlertDown
	case model.EventIPChanged:
		return cfg.NotifyIPChange && dev.AlertEvents
	default:
		return false
	}
}

// channels returns the delivery functions for every channel configured in cfg.
func (d *Dispatcher) channels(cfg config.Config) map[string]func(context.Context, message) error {
	out := map[string]func(context.Context, message) error{}
	if strings.TrimSpace(cfg.WebhookURL) != "" {
		out["webhook"] = func(ctx context.Context, m message) error { return d.sendWebhook(ctx, cfg, m) }
	}
	if strings.TrimSpace(cfg.NtfyURL) != "" && strings.TrimSpace(cfg.NtfyTopic) != "" {
		out["ntfy"] = func(ctx context.Context, m message) error { return d.sendNtfy(ctx, cfg, m) }
	}
	if cfg.MacOSNotify && d.goos == "darwin" {
		out["macos"] = func(ctx context.Context, m message) error {
			return d.runOSA(ctx, appleScript(m.title, m.body))
		}
	}
	return out
}

// render builds the human-readable title, body, ntfy priority and tags for an event.
func render(ev model.Event, dev model.Device) message {
	name := dev.DisplayName()
	if name == "" {
		name = ev.DeviceName
	}
	if name == "" {
		name = ev.MAC
	}
	ip := ev.IP
	if ip == "" {
		ip = dev.LastIP
	}
	m := message{ev: ev, dev: dev, priority: "default", tags: "bell"}
	switch ev.Type {
	case model.EventNewDevice:
		m.title, m.tags = "New device: "+name, "new"
		m.body = fmt.Sprintf("%s (%s) joined the network at %s", name, ev.MAC, ip)
		if dev.Vendor != "" {
			m.body += " [" + dev.Vendor + "]"
		}
	case model.EventDeviceDown:
		m.title, m.priority, m.tags = "Device down: "+name, "high", "warning"
		m.body = fmt.Sprintf("%s (%s, last IP %s) is no longer responding", name, ev.MAC, ip)
	case model.EventIPChanged:
		m.title, m.tags = "IP changed: "+name, "arrows_counterclockwise"
		m.body = fmt.Sprintf("%s (%s) is now at %s", name, ev.MAC, ip)
	default:
		m.title = fmt.Sprintf("%s: %s", ev.Type, name)
		m.body = fmt.Sprintf("%s (%s) %s", name, ev.MAC, ip)
	}
	if ev.Details != "" {
		m.body += " — " + ev.Details
	}
	return m
}

// sendWebhook POSTs the JSON payload to cfg.WebhookURL with the optional Authorization header.
func (d *Dispatcher) sendWebhook(ctx context.Context, cfg config.Config, m message) error {
	body, err := json.Marshal(WebhookPayload{Event: m.ev, Device: m.dev, Title: m.title, Message: m.body, Test: m.test})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NetAlertX-Go")
	if auth := headerValue(cfg.WebhookAuth); auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return d.do(req)
}

// sendNtfy publishes a plain-text message to cfg.NtfyURL/cfg.NtfyTopic.
func (d *Dispatcher) sendNtfy(ctx context.Context, cfg config.Config, m message) error {
	url := strings.TrimRight(strings.TrimSpace(cfg.NtfyURL), "/") + "/" + strings.Trim(strings.TrimSpace(cfg.NtfyTopic), "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(m.body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", headerValue(m.title))
	req.Header.Set("Priority", m.priority)
	req.Header.Set("Tags", m.tags)
	if tok := headerValue(cfg.NtfyToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return d.do(req)
}

// do executes req and turns a non-2xx response into an error carrying only the status code,
// so an attacker-chosen URL's response body is never read back to the caller.
func (d *Dispatcher) do(req *http.Request) error {
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	// Drain a bounded amount so the connection can be reused; the content is discarded.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// headerValue strips CR/LF and surrounding space so untrusted text (device names) is a valid header value.
func headerValue(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	return strings.TrimSpace(s)
}

// escapeAppleScript escapes s for use inside an AppleScript double-quoted string literal.
func escapeAppleScript(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", " ", "\n", " ").Replace(s)
}

// appleScript builds the osascript `display notification` statement for title and body.
func appleScript(title, body string) string {
	return fmt.Sprintf(`display notification "%s" with title "NetAlertX" subtitle "%s"`,
		escapeAppleScript(body), escapeAppleScript(title))
}

// runOsascript runs script with /usr/bin/osascript (absolute path, no shell involved), bounded by ctx.
func runOsascript(ctx context.Context, script string) error {
	out, err := exec.CommandContext(ctx, osascriptPath, "-e", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("osascript: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
