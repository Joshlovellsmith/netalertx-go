package model

import (
	"net"
	"strings"
	"time"
)

// DeviceStatus represents the current presence state of a device.
type DeviceStatus string

const (
	StatusOnline  DeviceStatus = "online"
	StatusOffline DeviceStatus = "offline"
	StatusDown    DeviceStatus = "down"
)

// EventType identifies a discrete presence or network change event.
type EventType string

const (
	EventNewDevice    EventType = "new_device"
	EventConnected    EventType = "connected"
	EventDisconnected EventType = "disconnected"
	EventDeviceDown   EventType = "device_down"
	EventIPChanged    EventType = "ip_changed"
	EventNameChanged  EventType = "name_changed"
)

// Device represents a tracked network asset keyed by normalized lowercase MAC address.
type Device struct {
	MAC          string       `json:"mac"`
	Name         string       `json:"name"`
	CustomName   string       `json:"customName,omitempty"`
	Owner        string       `json:"owner,omitempty"`
	Type         string       `json:"type,omitempty"`
	Vendor       string       `json:"vendor,omitempty"`
	LastIP       string       `json:"lastIP"`
	IPv6         string       `json:"ipv6,omitempty"`
	Interface    string       `json:"interface,omitempty"`
	FirstSeen    time.Time    `json:"firstSeen"`
	LastSeen     time.Time    `json:"lastSeen"`
	Status       DeviceStatus `json:"status"`
	IsNew        bool         `json:"isNew"`
	IsFavorite   bool         `json:"isFavorite"`
	IsArchived   bool         `json:"isArchived"`
	IsRandomMAC  bool         `json:"isRandomMAC"`
	AlertEvents  bool         `json:"alertEvents"`
	AlertDown    bool         `json:"alertDown"`
	StaticIP     bool         `json:"staticIP"`
	Comments     string       `json:"comments,omitempty"`
	Source       string       `json:"source,omitempty"`
	HostnameDNS  string       `json:"hostnameDNS,omitempty"`
	HostnameMDNS string       `json:"hostnameMDNS,omitempty"`
	HostnameNBNS string       `json:"hostnameNBNS,omitempty"`
	OpenPorts    string       `json:"openPorts,omitempty"`
	MissedScans  int          `json:"missedScans"`
}

// DisplayName returns the best human-readable name for a device.
func (d Device) DisplayName() string {
	if d.CustomName != "" {
		return d.CustomName
	}
	if d.Name != "" {
		return d.Name
	}
	if d.HostnameMDNS != "" {
		return d.HostnameMDNS
	}
	if d.HostnameDNS != "" {
		return d.HostnameDNS
	}
	if d.HostnameNBNS != "" {
		return d.HostnameNBNS
	}
	if d.LastIP != "" {
		return d.LastIP
	}
	return d.MAC
}

// DeviceUpdate captures user-editable fields on a device.
type DeviceUpdate struct {
	CustomName  *string `json:"customName,omitempty"`
	Owner       *string `json:"owner,omitempty"`
	Type        *string `json:"type,omitempty"`
	Comments    *string `json:"comments,omitempty"`
	IsFavorite  *bool   `json:"isFavorite,omitempty"`
	IsArchived  *bool   `json:"isArchived,omitempty"`
	IsNew       *bool   `json:"isNew,omitempty"`
	AlertEvents *bool   `json:"alertEvents,omitempty"`
	AlertDown   *bool   `json:"alertDown,omitempty"`
	StaticIP    *bool   `json:"staticIP,omitempty"`
}

// Event is an immutable audit record of a device state transition.
type Event struct {
	ID         int64     `json:"id"`
	MAC        string    `json:"mac"`
	DeviceName string    `json:"deviceName,omitempty"`
	IP         string    `json:"ip"`
	Type       EventType `json:"type"`
	Details    string    `json:"details,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
	Pending    bool      `json:"pending"`
}

// Session tracks a continuous online interval for a device.
type Session struct {
	ID        int64      `json:"id"`
	MAC       string     `json:"mac"`
	IP        string     `json:"ip"`
	StartedAt time.Time  `json:"startedAt"`
	EndedAt   *time.Time `json:"endedAt,omitempty"`
	DurationS int64      `json:"durationSeconds"`
}

// OnlineHistoryPoint stores an aggregate presence snapshot per scan cycle.
type OnlineHistoryPoint struct {
	Timestamp time.Time `json:"timestamp"`
	Online    int       `json:"online"`
	Offline   int       `json:"offline"`
	Down      int       `json:"down"`
	Archived  int       `json:"archived"`
	Total     int       `json:"total"`
}

// DashboardStats summarizes fleet presence counts for the header/KPI cards.
type DashboardStats struct {
	Total       int       `json:"total"`
	Online      int       `json:"online"`
	Offline     int       `json:"offline"`
	Down        int       `json:"down"`
	NewDevices  int       `json:"newDevices"`
	Favorites   int       `json:"favorites"`
	Archived    int       `json:"archived"`
	RandomMACs  int       `json:"randomMACs"`
	LastScanAt  time.Time `json:"lastScanAt"`
	ScanRunning bool      `json:"scanRunning"`
	ScanCount   int64     `json:"scanCount"`
	LastScanMS  int64     `json:"lastScanMs"`
}

// Observation is a raw sighting produced by a scanner before reconciliation.
type Observation struct {
	MAC       string
	IP        string
	IPv6      string
	Hostname  string
	Vendor    string
	Interface string
	Source    string
	SeenAt    time.Time
}

// NetInterface describes a local host network interface.
type NetInterface struct {
	Name       string   `json:"name"`
	MAC        string   `json:"mac"`
	IPv4       []string `json:"ipv4"`
	IPv6       []string `json:"ipv6"`
	CIDRs      []string `json:"cidrs"`
	IsUp       bool     `json:"isUp"`
	IsDefault  bool     `json:"isDefault"`
	Skipped    bool     `json:"skipped"`
	SkipReason string   `json:"skipReason,omitempty"`
}

// SystemInfo summarizes native host runtime metrics for the System Info view.
type SystemInfo struct {
	Hostname     string         `json:"hostname"`
	OS           string         `json:"os"`
	Arch         string         `json:"arch"`
	NumCPU       int            `json:"numCPU"`
	GoVersion    string         `json:"goVersion"`
	UptimeSec    int64          `json:"uptimeSec"`
	MemoryMB     float64        `json:"memoryMB"`
	Goroutines   int            `json:"goroutines"`
	DBSizeBytes  int64          `json:"dbSizeBytes"`
	OUIEntries   int            `json:"ouiEntries"`
	ArpScanAvail bool           `json:"arpScanAvailable"`
	Interfaces   []NetInterface `json:"interfaces"`
}

// SSEMessage is pushed to connected UI clients over /api/sse.
type SSEMessage struct {
	Event string `json:"event"`
	Data  any    `json:"data"`
}

// NormalizeMAC canonicalizes a MAC address to lowercase colon-separated form (aa:bb:cc:dd:ee:ff).
// Returns "" if invalid.
func NormalizeMAC(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// Handle macOS `arp -an` single-digit octets like "0:1a:2b:3:4:5".
	if strings.Contains(raw, ":") && !strings.Contains(raw, "-") {
		parts := strings.Split(raw, ":")
		if len(parts) == 6 {
			for i, p := range parts {
				if len(p) == 1 {
					parts[i] = "0" + p
				}
			}
			raw = strings.Join(parts, ":")
		}
	}
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) != 6 {
		return ""
	}
	// Reject all-zero and broadcast MACs.
	if hw[0] == 0 && hw[1] == 0 && hw[2] == 0 && hw[3] == 0 && hw[4] == 0 && hw[5] == 0 {
		return ""
	}
	if hw[0] == 0xff && hw[1] == 0xff && hw[2] == 0xff && hw[3] == 0xff && hw[4] == 0xff && hw[5] == 0xff {
		return ""
	}
	// Reject multicast MACs (LSB of first octet == 1).
	if hw[0]&0x01 == 0x01 {
		return ""
	}
	return strings.ToLower(hw.String())
}

// IsLocallyAdministeredMAC returns true if the MAC has the LAA bit set (Apple Private Wi-Fi, Android randomized MAC).
func IsLocallyAdministeredMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) < 1 {
		return false
	}
	return (hw[0] & 0x02) != 0
}
