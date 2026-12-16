package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

// WANStatus retains the last known address during an outage.
type WANStatus struct {
	IP          string     `json:"ip"`
	PreviousIP  string     `json:"previousIP"`
	Online      bool       `json:"online"`
	LastChecked time.Time  `json:"lastChecked"`
	LastChanged time.Time  `json:"lastChanged"`
	OutageSince *time.Time `json:"outageSince"`
	Error       string     `json:"error"`
}

type WANMonitor struct {
	check     sync.Mutex
	mu        sync.RWMutex
	status    WANStatus
	urls      []string
	client    http.Client
	notifier  EventNotifier
	broadcast func(model.SSEMessage)
}

func NewWANMonitor(notifier EventNotifier, onBroadcast func(model.SSEMessage)) *WANMonitor {
	return &WANMonitor{notifier: notifier, broadcast: onBroadcast,
		urls:   []string{"https://api.ipify.org", "https://icanhazip.com"},
		client: http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (m *WANMonitor) SetEndpoints(urls []string) {
	m.check.Lock()
	defer m.check.Unlock()
	m.urls = slices.Clone(urls)
}

func (m *WANMonitor) Start(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		m.CheckNow(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *WANMonitor) Status() WANStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.status
	if s.OutageSince != nil {
		t := *s.OutageSince
		s.OutageSince = &t
	}
	return s
}

func (m *WANMonitor) probe(ctx context.Context, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("WAN lookup: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 129))
	if err != nil {
		return "", err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || len(body) > 128 || ip.Zone() != "" {
		return "", errors.New("invalid WAN address")
	}
	return ip.String(), nil
}

func (m *WANMonitor) CheckNow(ctx context.Context) WANStatus {
	m.check.Lock()
	defer m.check.Unlock()
	s := m.Status()
	var ip string
	err := errors.New("no WAN endpoints")
	for _, endpoint := range m.urls {
		ip, err = m.probe(ctx, endpoint)
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	if ctx.Err() != nil {
		return s
	}
	now := time.Now().UTC()
	initial := s.LastChecked.IsZero()
	wasOnline := s.Online
	s.LastChecked = now
	s.Online = err == nil
	changed := s.Online && s.IP != "" && s.IP != ip
	if err != nil {
		s.Error = err.Error()
		if s.OutageSince == nil {
			s.OutageSince = &now
		}
	} else {
		s.Error = ""
		s.OutageSince = nil
		if changed {
			s.PreviousIP = s.IP
		}
		s.IP = ip
	}
	transition := wasOnline != s.Online
	if initial || transition || changed {
		s.LastChanged = now
	}
	m.mu.Lock()
	m.status = s
	m.mu.Unlock()
	if (initial || transition || changed) && m.broadcast != nil {
		m.broadcast(model.SSEMessage{Event: "wan", Data: m.Status()})
	}
	// The first sample establishes a baseline without sending external alerts.
	if !initial && (transition || changed) && m.notifier != nil {
		dev := model.Device{MAC: "internet", Name: "Internet WAN", LastIP: s.IP, AlertDown: true, AlertEvents: true, Status: model.StatusOnline}
		if !s.Online {
			dev.Status = model.StatusDown
		}
		emit := func(kind model.EventType, details string) {
			m.notifier.Dispatch(ctx, model.Event{MAC: dev.MAC, DeviceName: dev.Name, IP: s.IP, Type: kind, Timestamp: now, Details: details}, dev)
		}
		if changed {
			emit(model.EventIPChanged, s.PreviousIP+" -> "+s.IP)
		}
		if transition {
			if s.Online {
				emit(model.EventConnected, "WAN recovered")
			} else {
				emit(model.EventDeviceDown, s.Error)
			}
		}
	}
	return m.Status()
}
