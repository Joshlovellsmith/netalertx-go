package scanner

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCollectSweepTargets_BlocksPublicAndBoundsSize(t *testing.T) {
	// Must refuse public internet, loopback, link-local, multicast, and invalid CIDRs.
	blocked := []string{
		"8.8.8.0/24",
		"1.1.1.0/24",
		"127.0.0.0/24",
		"169.254.0.0/24",
		"224.0.0.0/24",
		"fe80::/64",
		"not-a-cidr",
	}
	if targets := collectSweepTargets(blocked); len(targets) != 0 {
		t.Fatalf("expected 0 targets for non-private CIDRs, got %d (first=%v)", len(targets), targets[0])
	}

	// Huge RFC 1918 /8 must be clamped to /24 (254 usable hosts) so it can never storm a network.
	huge := collectSweepTargets([]string{"10.0.1.5/8"})
	if len(huge) != 254 {
		t.Fatalf("expected /8 clamped to 254 hosts, got %d", len(huge))
	}
	for _, ip := range huge {
		if !ip.IsPrivate() || ip.String() == "10.0.1.0" || ip.String() == "10.0.1.255" {
			t.Fatalf("unexpected target in clamped /24: %v", ip)
		}
	}

	// Multiple private /23 subnets must respect the hard total cap (maxSweepTotalHosts).
	many := collectSweepTargets([]string{
		"192.168.0.1/23",
		"192.168.2.1/23",
		"192.168.4.1/23",
	})
	if len(many) > maxSweepTotalHosts {
		t.Fatalf("exceeded hard total sweep cap: %d > %d", len(many), maxSweepTotalHosts)
	}
}

func TestSweepSubnets_RespectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	err := SweepSubnets(ctx, []string{"192.168.250.1/24"})
	if err == nil {
		t.Fatal("expected context canceled error")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("canceled sweep took too long: %v", time.Since(start))
	}
}

func TestNetTools_InputValidationAndPortCap(t *testing.T) {
	// Ping must reject flag injection and whitespace.
	for _, bad := range []string{"", "-c", "--help", "127.0.0.1; id", "127.0.0.1\n-c"} {
		if _, err := Ping(context.Background(), bad); err == nil {
			t.Errorf("Ping accepted invalid target %q", bad)
		}
	}

	// PortScan must reject invalid targets and >1024 ports.
	if _, err := PortScan(context.Background(), "-bad", []int{80}); err == nil {
		t.Error("PortScan accepted flag-like host")
	}
	tooMany := make([]int, maxPortScanPorts+1)
	for i := range tooMany {
		tooMany[i] = i + 1
	}
	if _, err := PortScan(context.Background(), "127.0.0.1", tooMany); err == nil {
		t.Error("PortScan accepted oversized port list")
	}

	// PortScan against a real local listener must detect the open port cleanly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	res, err := PortScan(context.Background(), "127.0.0.1", []int{port, port})
	if err != nil {
		t.Fatalf("PortScan failed: %v", err)
	}
	if len(res) != 1 || res[0].Port != port || !res[0].Open {
		t.Fatalf("expected open port %d, got %+v", port, res)
	}
}

func TestBuildAndParseMDNSPTR(t *testing.T) {
	q := buildReversePTRQuery(netip.MustParseAddr("192.168.1.42"))
	if len(q) < 12 {
		t.Fatalf("query too short: %d", len(q))
	}
	// Construct a minimal valid DNS PTR response pointing to "macbook.local."
	resp := []byte{
		0x00, 0x00, // ID
		0x84, 0x00, // QR=1 AA=1
		0x00, 0x00, // QDCOUNT=0
		0x00, 0x01, // ANCOUNT=1
		0x00, 0x00, // NSCOUNT=0
		0x00, 0x00, // ARCOUNT=0
		// Answer name: root "."
		0x00,
		0x00, 0x0c, // TYPE=PTR
		0x00, 0x01, // CLASS=IN
		0x00, 0x00, 0x00, 0x78, // TTL
		0x00, 0x0f, // RDLENGTH=15
		0x07, 'm', 'a', 'c', 'b', 'o', 'o', 'k',
		0x05, 'l', 'o', 'c', 'a', 'l',
		0x00,
	}
	if got := parseDNSPTRResponse(resp); got != "macbook.local" {
		t.Fatalf("expected macbook.local, got %q", got)
	}

	// Self-referential DNS compression pointer loop must never hang or panic.
	loopPkt := []byte{
		0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02,
		0xc0, 0x17, // points to itself!
	}
	_ = parseDNSPTRResponse(loopPkt)
}

func FuzzParseDNSPTRResponse(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0xc0, 0x17})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = parseDNSPTRResponse(data)
	})
}

func FuzzParseNBNSResponse(f *testing.F) {
	f.Add([]byte{})
	f.Add(nbnsStatQuery)
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseNBNSResponse(data)
	})
}

func FuzzParseNeighborOutputs(f *testing.F) {
	f.Add("? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]")
	f.Add("192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0")
	f.Add("192.168.1.50\taa:bb:cc:11:22:33\tApple, Inc.")
	f.Fuzz(func(t *testing.T, raw string) {
		_ = ParseDarwinARP(raw)
		_ = ParseLinuxProcARP(raw)
		_ = ParseArpScanOutput(raw)
	})
}
