package model

import "testing"

func TestNormalizeMAC(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"},
		{"AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"},
		{"Aa:bB:cC:Dd:eE:Ff", "aa:bb:cc:dd:ee:ff"},
		{"AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"},
		{"aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"},
		// macOS `arp -an` drops leading zeros.
		{"0:1:a:b:c:d", "00:01:0a:0b:0c:0d"},
		{"0:1a:2b:3:4:5", "00:1a:2b:03:04:05"},
		{"  aa:bb:cc:dd:ee:ff\n", "aa:bb:cc:dd:ee:ff"},
		{"\taa-bb-cc-dd-ee-ff ", "aa:bb:cc:dd:ee:ff"},
		{"02:00:00:00:00:01", "02:00:00:00:00:01"},

		// Invalid.
		{"", ""},
		{"   ", ""},
		{"not-a-mac", ""},
		{"aa:bb:cc:dd:ee", ""},
		{"aa:bb:cc:dd:ee:ff:00", ""},
		{"aa:bb:cc:dd:ee:gg", ""},
		{"aa:bb:cc:dd:ee:fff", ""},
		{"aa:bb-cc:dd-ee:ff", ""},
		{"aa::cc:dd:ee:ff", ""},
		{"0:1:a:b:c", ""},
		{"aa:bb:cc:dd:ee:ff:00:11", ""}, // EUI-64 parses but is not 6 bytes
		{"aa:bb:cc:dd:ee:ff\x00", ""},

		// Reserved / non-unicast addresses are never tracked.
		{"00:00:00:00:00:00", ""},
		{"0:0:0:0:0:0", ""},
		{"ff:ff:ff:ff:ff:ff", ""},
		{"FF-FF-FF-FF-FF-FF", ""},
		{"01:00:5e:00:00:01", ""}, // IPv4 multicast
		{"33:33:00:00:00:01", ""}, // IPv6 multicast
		{"01:80:c2:00:00:00", ""}, // STP
	}
	for _, c := range cases {
		if got := NormalizeMAC(c.in); got != c.want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeMACIdempotent(t *testing.T) {
	for _, in := range []string{"AA-BB-CC-DD-EE-FF", "0:1:a:b:c:d", "aabb.ccdd.eeff"} {
		once := NormalizeMAC(in)
		if once == "" || NormalizeMAC(once) != once {
			t.Errorf("NormalizeMAC not idempotent for %q: %q -> %q", in, once, NormalizeMAC(once))
		}
	}
}

func TestIsLocallyAdministeredMAC(t *testing.T) {
	cases := map[string]bool{
		"02:00:00:00:00:01": true,  // LAA bit set
		"da:a1:19:00:00:01": true,  // typical Apple private Wi-Fi
		"DA-A1-19-00-00-01": true,  // hyphenated, uppercase
		"f6:12:34:56:78:9a": true,  // Android randomized
		"00:1a:2b:3c:4d:5e": false, // universal
		"a4:83:e7:00:00:01": false, // Apple OUI
		"fc:ff:ff:ff:ff:ff": false,
		"":                  false,
		"garbage":           false,
		"0:1:a:b:c:d":       false, // ParseMAC rejects un-normalized input
	}
	for in, want := range cases {
		if got := IsLocallyAdministeredMAC(in); got != want {
			t.Errorf("IsLocallyAdministeredMAC(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestDisplayNamePrecedence(t *testing.T) {
	full := Device{
		MAC: "aa:bb:cc:dd:ee:ff", LastIP: "10.0.0.5", HostnameNBNS: "NBNS",
		HostnameDNS: "dns.lan", HostnameMDNS: "mdns.local", Name: "scanner-name", CustomName: "Custom",
	}
	steps := []struct {
		clear func(*Device)
		want  string
	}{
		{func(*Device) {}, "Custom"},
		{func(d *Device) { d.CustomName = "" }, "scanner-name"},
		{func(d *Device) { d.Name = "" }, "mdns.local"},
		{func(d *Device) { d.HostnameMDNS = "" }, "dns.lan"},
		{func(d *Device) { d.HostnameDNS = "" }, "NBNS"},
		{func(d *Device) { d.HostnameNBNS = "" }, "10.0.0.5"},
		{func(d *Device) { d.LastIP = "" }, "aa:bb:cc:dd:ee:ff"},
		{func(d *Device) { d.MAC = "" }, ""},
	}
	d := full
	for i, s := range steps {
		s.clear(&d)
		if got := d.DisplayName(); got != s.want {
			t.Fatalf("step %d: DisplayName() = %q, want %q", i, got, s.want)
		}
	}
}
