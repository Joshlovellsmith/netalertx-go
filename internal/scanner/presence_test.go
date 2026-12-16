package scanner

import (
	"slices"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func TestTransitionPresence_FullStateTable(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	obs := func(ip string) model.Observation {
		return model.Observation{
			MAC:       "00:11:22:33:44:55",
			IP:        ip,
			Interface: "en0",
			Source:    "arp",
			SeenAt:    now,
		}
	}
	lookup := func(string) string { return "Apple, Inc." }

	cases := []struct {
		name          string
		exists        bool
		current       model.Device
		input         PresenceInput
		wantFrom      PresenceState
		wantTo        PresenceState
		wantChanged   bool
		wantEvents    []model.EventType
		wantSession   SessionAction
		wantStatus    model.DeviceStatus
		wantMissed    int
		wantVendor    string
		wantRandomMAC bool
	}{
		{
			name:   "unknown + observed -> online (new device, opens session)",
			exists: false,
			input: PresenceInput{
				Trigger:           TriggerObserved,
				Now:               now,
				Observation:       obs("192.168.1.10"),
				HostnameMDNS:      "macbook.local",
				LookupVendor:      lookup,
				OfflineGraceScans: 2,
			},
			wantFrom:    PresenceUnknown,
			wantTo:      PresenceOnline,
			wantChanged: true,
			wantEvents:  []model.EventType{model.EventNewDevice},
			wantSession: SessionOpen,
			wantStatus:  model.StatusOnline,
			wantMissed:  0,
			wantVendor:  "Apple, Inc.",
		},
		{
			name:        "unknown + missed -> unknown (no-op)",
			exists:      false,
			input:       PresenceInput{Trigger: TriggerMissed, Now: now, OfflineGraceScans: 2},
			wantFrom:    PresenceUnknown,
			wantTo:      PresenceUnknown,
			wantChanged: false,
			wantSession: SessionNone,
		},
		{
			name:   "online + observed same IP -> online (no events, no session action)",
			exists: true,
			current: model.Device{
				MAC:    "00:11:22:33:44:55",
				LastIP: "192.168.1.10",
				Status: model.StatusOnline,
			},
			input: PresenceInput{
				Trigger:           TriggerObserved,
				Now:               now,
				Observation:       obs("192.168.1.10"),
				OfflineGraceScans: 2,
			},
			wantFrom:    PresenceOnline,
			wantTo:      PresenceOnline,
			wantChanged: true,
			wantEvents:  nil,
			wantSession: SessionNone,
			wantStatus:  model.StatusOnline,
			wantMissed:  0,
		},
		{
			name:   "online + observed new IP -> online (EventIPChanged)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				HostnameDNS: "old.lan",
				Status:      model.StatusOnline,
			},
			input: PresenceInput{
				Trigger:           TriggerObserved,
				Now:               now,
				Observation:       obs("192.168.1.20"),
				OfflineGraceScans: 2,
			},
			wantFrom:    PresenceOnline,
			wantTo:      PresenceOnline,
			wantChanged: true,
			wantEvents:  []model.EventType{model.EventIPChanged},
			wantSession: SessionNone,
			wantStatus:  model.StatusOnline,
			wantMissed:  0,
		},
		{
			name:   "online + missed (< grace) -> grace (no events, no close)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusOnline,
				MissedScans: 0,
			},
			input:       PresenceInput{Trigger: TriggerMissed, Now: now, OfflineGraceScans: 2},
			wantFrom:    PresenceOnline,
			wantTo:      PresenceGrace,
			wantChanged: true,
			wantEvents:  nil,
			wantSession: SessionNone,
			wantStatus:  model.StatusOnline,
			wantMissed:  1,
		},
		{
			name:   "grace + observed -> online (resets missed scans, no connect event)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusOnline,
				MissedScans: 1,
			},
			input: PresenceInput{
				Trigger:           TriggerObserved,
				Now:               now,
				Observation:       obs("192.168.1.10"),
				OfflineGraceScans: 2,
			},
			wantFrom:    PresenceGrace,
			wantTo:      PresenceOnline,
			wantChanged: true,
			wantEvents:  nil,
			wantSession: SessionNone,
			wantStatus:  model.StatusOnline,
			wantMissed:  0,
		},
		{
			name:   "grace + missed (sleep-wake guarded) -> unchanged",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusOnline,
				MissedScans: 1,
			},
			input:       PresenceInput{Trigger: TriggerMissed, Now: now, OfflineGraceScans: 2, SleepWakeGuarded: true},
			wantFrom:    PresenceGrace,
			wantTo:      PresenceGrace,
			wantChanged: false,
			wantEvents:  nil,
			wantSession: SessionNone,
			wantStatus:  model.StatusOnline,
			wantMissed:  1,
		},
		{
			name:   "grace + missed (>= grace, !AlertDown) -> offline (disconnect + close)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusOnline,
				MissedScans: 1,
				AlertDown:   false,
			},
			input:       PresenceInput{Trigger: TriggerMissed, Now: now, OfflineGraceScans: 2},
			wantFrom:    PresenceGrace,
			wantTo:      PresenceOffline,
			wantChanged: true,
			wantEvents:  []model.EventType{model.EventDisconnected},
			wantSession: SessionClose,
			wantStatus:  model.StatusOffline,
			wantMissed:  2,
		},
		{
			name:   "grace + missed (>= grace, AlertDown) -> down (disconnect + down + close)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusOnline,
				MissedScans: 1,
				AlertDown:   true,
			},
			input:       PresenceInput{Trigger: TriggerMissed, Now: now, OfflineGraceScans: 2},
			wantFrom:    PresenceGrace,
			wantTo:      PresenceDown,
			wantChanged: true,
			wantEvents:  []model.EventType{model.EventDisconnected, model.EventDeviceDown},
			wantSession: SessionClose,
			wantStatus:  model.StatusDown,
			wantMissed:  2,
		},
		{
			name:   "offline + missed -> offline (never double-fires)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusOffline,
				MissedScans: 2,
			},
			input:       PresenceInput{Trigger: TriggerMissed, Now: now, OfflineGraceScans: 2},
			wantFrom:    PresenceOffline,
			wantTo:      PresenceOffline,
			wantChanged: false,
			wantEvents:  nil,
			wantSession: SessionNone,
			wantStatus:  model.StatusOffline,
			wantMissed:  2,
		},
		{
			name:   "down + missed -> down (never double-fires)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusDown,
				MissedScans: 2,
				AlertDown:   true,
			},
			input:       PresenceInput{Trigger: TriggerMissed, Now: now, OfflineGraceScans: 2},
			wantFrom:    PresenceDown,
			wantTo:      PresenceDown,
			wantChanged: false,
			wantEvents:  nil,
			wantSession: SessionNone,
			wantStatus:  model.StatusDown,
			wantMissed:  2,
		},
		{
			name:   "offline + observed -> online (reconnect + open session)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusOffline,
				MissedScans: 2,
			},
			input: PresenceInput{
				Trigger:           TriggerObserved,
				Now:               now,
				Observation:       obs("192.168.1.10"),
				OfflineGraceScans: 2,
			},
			wantFrom:    PresenceOffline,
			wantTo:      PresenceOnline,
			wantChanged: true,
			wantEvents:  []model.EventType{model.EventConnected},
			wantSession: SessionOpen,
			wantStatus:  model.StatusOnline,
			wantMissed:  0,
		},
		{
			name:   "down + observed with new IP -> online (reconnect + IP change + open session)",
			exists: true,
			current: model.Device{
				MAC:         "00:11:22:33:44:55",
				LastIP:      "192.168.1.10",
				Status:      model.StatusDown,
				MissedScans: 3,
				AlertDown:   true,
			},
			input: PresenceInput{
				Trigger:           TriggerObserved,
				Now:               now,
				Observation:       obs("192.168.1.99"),
				OfflineGraceScans: 2,
			},
			wantFrom:    PresenceDown,
			wantTo:      PresenceOnline,
			wantChanged: true,
			wantEvents:  []model.EventType{model.EventConnected, model.EventIPChanged},
			wantSession: SessionOpen,
			wantStatus:  model.StatusOnline,
			wantMissed:  0,
		},
		{
			name:   "archived + observed -> archived (inert)",
			exists: true,
			current: model.Device{
				MAC:        "00:11:22:33:44:55",
				LastIP:     "192.168.1.10",
				Status:     model.StatusOffline,
				IsArchived: true,
			},
			input: PresenceInput{
				Trigger:           TriggerObserved,
				Now:               now,
				Observation:       obs("192.168.1.10"),
				OfflineGraceScans: 2,
			},
			wantFrom:    PresenceArchived,
			wantTo:      PresenceArchived,
			wantChanged: false,
			wantEvents:  nil,
			wantSession: SessionNone,
			wantStatus:  model.StatusOffline,
		},
		{
			name:   "archived + missed -> archived (inert)",
			exists: true,
			current: model.Device{
				MAC:        "00:11:22:33:44:55",
				LastIP:     "192.168.1.10",
				Status:     model.StatusOnline,
				IsArchived: true,
			},
			input:       PresenceInput{Trigger: TriggerMissed, Now: now, OfflineGraceScans: 1},
			wantFrom:    PresenceArchived,
			wantTo:      PresenceArchived,
			wantChanged: false,
			wantEvents:  nil,
			wantSession: SessionNone,
			wantStatus:  model.StatusOnline,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TransitionPresence(tc.current, tc.exists, tc.input)
			if got.From != tc.wantFrom {
				t.Errorf("From = %q, want %q", got.From, tc.wantFrom)
			}
			if got.To != tc.wantTo {
				t.Errorf("To = %q, want %q", got.To, tc.wantTo)
			}
			if got.Changed != tc.wantChanged {
				t.Errorf("Changed = %v, want %v", got.Changed, tc.wantChanged)
			}
			if !slices.Equal(got.Events, tc.wantEvents) {
				t.Errorf("Events = %v, want %v", got.Events, tc.wantEvents)
			}
			if got.SessionAction != tc.wantSession {
				t.Errorf("SessionAction = %q, want %q", got.SessionAction, tc.wantSession)
			}
			if tc.wantStatus != "" && got.Device.Status != tc.wantStatus {
				t.Errorf("Device.Status = %q, want %q", got.Device.Status, tc.wantStatus)
			}
			if got.Device.MissedScans != tc.wantMissed {
				t.Errorf("Device.MissedScans = %d, want %d", got.Device.MissedScans, tc.wantMissed)
			}
			if tc.wantVendor != "" && got.Device.Vendor != tc.wantVendor {
				t.Errorf("Device.Vendor = %q, want %q", got.Device.Vendor, tc.wantVendor)
			}
		})
	}
}

func TestTransitionPresence_SessionBalanceInvariant(t *testing.T) {
	// Simulate a long sequence of observed/missed/guarded transitions and verify
	// that open sessions never exceed 1 and never drop below 0.
	now := time.Now().UTC()
	var dev model.Device
	exists := false
	openSessions := 0

	sequence := []struct {
		trigger PresenceTrigger
		guarded bool
		ip      string
	}{
		{TriggerObserved, false, "192.168.1.5"},
		{TriggerObserved, false, "192.168.1.5"},
		{TriggerMissed, false, ""},
		{TriggerMissed, true, ""}, // sleep/wake guard
		{TriggerObserved, false, "192.168.1.6"},
		{TriggerMissed, false, ""},
		{TriggerMissed, false, ""}, // transitions to offline
		{TriggerMissed, false, ""}, // already offline
		{TriggerObserved, false, "192.168.1.6"},
		{TriggerMissed, false, ""},
		{TriggerMissed, false, ""}, // transitions to offline again
	}

	for i, step := range sequence {
		now = now.Add(time.Minute)
		tr := TransitionPresence(dev, exists, PresenceInput{
			Trigger:           step.trigger,
			Now:               now,
			Observation:       model.Observation{MAC: "00:11:22:33:44:55", IP: step.ip, Interface: "en0"},
			OfflineGraceScans: 2,
			SleepWakeGuarded:  step.guarded,
		})
		if tr.Changed {
			dev = tr.Device
			exists = true
		}
		switch tr.SessionAction {
		case SessionOpen:
			openSessions++
		case SessionClose:
			openSessions--
		case SessionNone:
		}
		if openSessions < 0 || openSessions > 1 {
			t.Fatalf("step %d (%s): session balance invariant violated: openSessions=%d", i, step.trigger, openSessions)
		}
	}
	if openSessions != 0 {
		t.Fatalf("expected 0 open sessions at end, got %d", openSessions)
	}
}
