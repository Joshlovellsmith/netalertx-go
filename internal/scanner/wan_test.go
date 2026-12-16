package scanner

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

type wanEvents []model.Event

func (e *wanEvents) Dispatch(_ context.Context, ev model.Event, _ model.Device) { *e = append(*e, ev) }

func TestWANMonitorTransitions(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/first", http.StatusFound)
		case "/first":
			_, _ = io.WriteString(w, "192.0.2.1\n")
		case "/next":
			_, _ = io.WriteString(w, "2001:db8::2")
		case "/bad":
			_, _ = io.WriteString(w, "not an IP")
		default:
			w.WriteHeader(503)
		}
	}))
	defer ts.Close()
	var events wanEvents
	var frames []string
	m := NewWANMonitor(&events, func(msg model.SSEMessage) { frames = append(frames, msg.Event) })
	check := func(path string) WANStatus {
		m.SetEndpoints([]string{ts.URL + "/redirect", ts.URL + path})
		return m.CheckNow(t.Context())
	}
	first := check("/first")
	if !first.Online || first.IP != "192.0.2.1" || first.LastChecked.IsZero() || len(events) != 0 {
		t.Fatal(first, events)
	}
	next := check("/next")
	if !next.Online || next.PreviousIP != first.IP || next.IP != "2001:db8::2" {
		t.Fatal(next)
	}
	if same := check("/next"); !same.LastChanged.Equal(next.LastChanged) {
		t.Fatal(same)
	}
	down := check("/bad")
	if down.Online || down.OutageSince == nil || down.Error == "" || down.IP != next.IP {
		t.Fatal(down)
	}
	if again := check("/fail"); again.OutageSince == nil || !again.OutageSince.Equal(*down.OutageSince) {
		t.Fatal(again)
	}
	before := m.Status()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if m.CheckNow(ctx).LastChecked != before.LastChecked || m.Status().Online {
		t.Fatal("canceled probe changed status")
	}
	up := check("/next")
	if !up.Online || up.OutageSince != nil || up.Error != "" {
		t.Fatal(up)
	}
	if !slices.Equal(frames, []string{"wan", "wan", "wan", "wan"}) {
		t.Fatal(frames)
	}
	var kinds []model.EventType
	for _, ev := range events {
		if ev.MAC != "internet" || ev.DeviceName != "Internet WAN" {
			t.Fatal(ev)
		}
		kinds = append(kinds, ev.Type)
	}
	if !slices.Equal(kinds, []model.EventType{model.EventIPChanged, model.EventDeviceDown, model.EventConnected}) {
		t.Fatal(events)
	}
}
