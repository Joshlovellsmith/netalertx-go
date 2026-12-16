package scanner

import (
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

// PresenceState enumerates the explicit lifecycle states of a tracked device.
type PresenceState string

const (
	PresenceUnknown  PresenceState = "unknown"
	PresenceOnline   PresenceState = "online"
	PresenceGrace    PresenceState = "grace"
	PresenceOffline  PresenceState = "offline"
	PresenceDown     PresenceState = "down"
	PresenceArchived PresenceState = "archived"
)

// PresenceTrigger identifies the input event fed into the presence state machine.
type PresenceTrigger string

const (
	TriggerObserved PresenceTrigger = "observed"
	TriggerMissed   PresenceTrigger = "missed"
)

// SessionAction indicates the side-effect the engine should apply to the sessions table.
type SessionAction string

const (
	SessionNone  SessionAction = "none"
	SessionOpen  SessionAction = "open"
	SessionClose SessionAction = "close"
)

// PresenceInput carries all facts needed for a pure, deterministic state transition.
type PresenceInput struct {
	Trigger           PresenceTrigger
	Now               time.Time
	Observation       model.Observation
	HostnameDNS       string
	HostnameMDNS      string
	HostnameNBNS      string
	LookupVendor      func(mac string) string
	OfflineGraceScans int
	SleepWakeGuarded  bool
}

// PresenceTransition is the deterministic output of TransitionPresence.
type PresenceTransition struct {
	From          PresenceState
	To            PresenceState
	Changed       bool
	Device        model.Device
	Events        []model.EventType
	SessionAction SessionAction
	OldIP         string
}

// DerivePresenceState computes the explicit PresenceState from a persisted device record.
func DerivePresenceState(d model.Device, exists bool) PresenceState {
	if !exists {
		return PresenceUnknown
	}
	if d.IsArchived {
		return PresenceArchived
	}
	switch d.Status {
	case model.StatusOnline:
		if d.MissedScans > 0 {
			return PresenceGrace
		}
		return PresenceOnline
	case model.StatusDown:
		return PresenceDown
	default:
		return PresenceOffline
	}
}

// TransitionPresence applies a pure, explicit state-machine transition for one device.
//
// State transition table:
//   - Archived + any trigger           -> Archived (no-op, no events, no session changes)
//   - Unknown  + Observed              -> Online   (EventNewDevice, SessionOpen)
//   - Unknown  + Missed                -> Unknown  (no-op)
//   - Online   + Observed              -> Online   (optional EventIPChanged, SessionNone)
//   - Grace    + Observed              -> Online   (MissedScans=0, optional EventIPChanged, SessionNone)
//   - Offline  + Observed              -> Online   (EventConnected, optional EventIPChanged, SessionOpen)
//   - Down     + Observed              -> Online   (EventConnected, optional EventIPChanged, SessionOpen)
//   - Online/Grace + Missed (guarded)  -> unchanged (sleep/wake storm guard: no MissedScans bump, no events)
//   - Online/Grace + Missed (< grace)  -> Grace    (MissedScans++, no events, SessionNone)
//   - Online/Grace + Missed (>= grace, !AlertDown) -> Offline (EventDisconnected, SessionClose)
//   - Online/Grace + Missed (>= grace,  AlertDown) -> Down    (EventDisconnected + EventDeviceDown, SessionClose)
//   - Offline/Down + Missed            -> unchanged (no-op, never double-fires disconnect/down)
func TransitionPresence(current model.Device, exists bool, in PresenceInput) PresenceTransition {
	from := DerivePresenceState(current, exists)
	grace := max(1, in.OfflineGraceScans)

	// Archived devices are inert until unarchived by the user.
	if from == PresenceArchived {
		return PresenceTransition{
			From:          PresenceArchived,
			To:            PresenceArchived,
			Changed:       false,
			Device:        current,
			SessionAction: SessionNone,
		}
	}

	switch in.Trigger {
	case TriggerObserved:
		return transitionObserved(current, from, in)
	case TriggerMissed:
		return transitionMissed(current, from, grace, in.SleepWakeGuarded)
	default:
		return PresenceTransition{
			From:          from,
			To:            from,
			Changed:       false,
			Device:        current,
			SessionAction: SessionNone,
		}
	}
}

func knownVendor(v string) string {
	lower := strings.ToLower(strings.TrimSpace(v))
	if lower == "(unknown)" || strings.HasPrefix(lower, "(unknown:") {
		return ""
	}
	return v
}

func transitionObserved(d model.Device, from PresenceState, in PresenceInput) PresenceTransition {
	o := in.Observation
	oldIP := d.LastIP
	var events []model.EventType
	sessionAction := SessionNone

	switch from {
	case PresenceUnknown:
		d = model.Device{
			MAC:         o.MAC,
			FirstSeen:   in.Now,
			IsNew:       true,
			IsRandomMAC: model.IsLocallyAdministeredMAC(o.MAC),
			AlertEvents: true,
		}
		events = append(events, model.EventNewDevice)
		sessionAction = SessionOpen
	case PresenceOffline, PresenceDown:
		events = append(events, model.EventConnected)
		sessionAction = SessionOpen
	case PresenceOnline, PresenceGrace, PresenceArchived:
		// Already online (or guarded earlier for archived); keep existing session state.
	}

	if o.IP != "" {
		if oldIP != "" && oldIP != o.IP {
			events = append(events, model.EventIPChanged)
			d.HostnameDNS, d.HostnameMDNS, d.HostnameNBNS = "", "", ""
		}
		d.LastIP = o.IP
		if in.HostnameDNS != "" {
			d.HostnameDNS = in.HostnameDNS
		}
		if in.HostnameMDNS != "" {
			d.HostnameMDNS = in.HostnameMDNS
		}
		if in.HostnameNBNS != "" {
			d.HostnameNBNS = in.HostnameNBNS
		}
	}
	if o.IPv6 != "" {
		d.IPv6 = o.IPv6
	}
	if o.Hostname != "" {
		d.Name = o.Hostname
	}
	d.Vendor = knownVendor(d.Vendor)
	if vendor := knownVendor(o.Vendor); vendor != "" {
		d.Vendor = vendor
	}
	if d.Vendor == "" && in.LookupVendor != nil {
		d.Vendor = in.LookupVendor(d.MAC)
	}
	d.Interface = o.Interface
	d.Source = o.Source
	d.LastSeen = in.Now
	d.Status = model.StatusOnline
	d.MissedScans = 0

	return PresenceTransition{
		From:          from,
		To:            PresenceOnline,
		Changed:       true,
		Device:        d,
		Events:        events,
		SessionAction: sessionAction,
		OldIP:         oldIP,
	}
}

func transitionMissed(d model.Device, from PresenceState, grace int, guarded bool) PresenceTransition {
	if guarded {
		return PresenceTransition{
			From:          from,
			To:            from,
			Changed:       false,
			Device:        d,
			SessionAction: SessionNone,
		}
	}
	if from != PresenceOnline && from != PresenceGrace {
		return PresenceTransition{
			From:          from,
			To:            from,
			Changed:       false,
			Device:        d,
			SessionAction: SessionNone,
		}
	}

	d.MissedScans++
	if d.MissedScans < grace {
		return PresenceTransition{
			From:          from,
			To:            PresenceGrace,
			Changed:       true,
			Device:        d,
			SessionAction: SessionNone,
		}
	}

	events := []model.EventType{model.EventDisconnected}
	to := PresenceOffline
	d.Status = model.StatusOffline
	if d.AlertDown {
		d.Status = model.StatusDown
		to = PresenceDown
		events = append(events, model.EventDeviceDown)
	}
	return PresenceTransition{
		From:          from,
		To:            to,
		Changed:       true,
		Device:        d,
		Events:        events,
		SessionAction: SessionClose,
	}
}
