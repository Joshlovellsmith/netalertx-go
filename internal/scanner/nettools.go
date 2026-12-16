package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

type PingResult struct {
	Host       string `json:"host"`
	Reachable  bool   `json:"reachable"`
	Output     string `json:"output"`
	DurationMS int64  `json:"durationMs"`
}
type PortResult struct {
	Port    int    `json:"port"`
	Open    bool   `json:"open"`
	Service string `json:"service"`
}
type DNSResult struct {
	Host      string   `json:"host"`
	Addresses []string `json:"addresses,omitempty"`
	Names     []string `json:"names,omitempty"`
}

func Ping(ctx context.Context, host string) (PingResult, error) {
	r := PingResult{Host: host}
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n\x00") {
		return r, errors.New("invalid ping target")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ping, wait := "ping", "1"
	if runtime.GOOS == "darwin" {
		ping, wait = "/sbin/ping", "1000"
	}
	start := time.Now()
	b, err := exec.CommandContext(ctx, ping, "-n", "-c", "1", "-W", wait, host).CombinedOutput()
	r.Output = strings.TrimSpace(string(b))
	r.DurationMS = time.Since(start).Milliseconds()
	r.Reachable = err == nil
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	var exit *exec.ExitError
	noReply := 1
	if runtime.GOOS == "darwin" {
		noReply = 2
	}
	if errors.As(err, &exit) && exit.ExitCode() == noReply {
		return r, nil
	}
	return r, err
}

var defaultCommonPorts = map[int]string{
	21:    "ftp",
	22:    "ssh",
	23:    "telnet",
	53:    "dns",
	80:    "http",
	139:   "netbios",
	443:   "https",
	445:   "smb",
	548:   "afp",
	554:   "rtsp",
	631:   "ipp",
	1883:  "mqtt",
	3000:  "http-alt",
	3306:  "mysql",
	3389:  "rdp",
	5000:  "upnp/http",
	5432:  "postgres",
	5900:  "vnc",
	6379:  "redis",
	8000:  "http-alt",
	8080:  "http-proxy",
	8123:  "home-assistant",
	8443:  "https-alt",
	9000:  "http-alt",
	62078: "apple-lockdownd",
}

const (
	maxPortScanPorts    = 1024
	maxPortScanDuration = 10 * time.Second
)

func PortScan(ctx context.Context, host string, ports []int) ([]PortResult, error) {
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n\x00") {
		return nil, errors.New("invalid portscan target")
	}
	if len(ports) > maxPortScanPorts {
		return nil, fmt.Errorf("too many ports requested (%d > %d)", len(ports), maxPortScanPorts)
	}
	if len(ports) == 0 {
		for p := range defaultCommonPorts {
			ports = append(ports, p)
		}
		sort.Ints(ports)
	}
	scanCtx, cancel := context.WithTimeout(ctx, maxPortScanDuration)
	defer cancel()

	jobs := make(chan int, len(ports))
	seen := make(map[int]bool)
	for _, p := range ports {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			jobs <- p
		}
	}
	close(jobs)

	var mu sync.Mutex
	var open []PortResult
	workers := min(32, len(ports))
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: 350 * time.Millisecond}
			for port := range jobs {
				if scanCtx.Err() != nil {
					return
				}
				conn, err := d.DialContext(scanCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
				if err == nil {
					_ = conn.Close()
					svc := defaultCommonPorts[port]
					if svc == "" {
						svc = "tcp"
					}
					mu.Lock()
					open = append(open, PortResult{Port: port, Open: true, Service: svc})
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	return open, nil
}

func magicPacket(mac string) ([102]byte, error) {
	var packet [102]byte
	hw, err := net.ParseMAC(model.NormalizeMAC(mac))
	if err != nil {
		return packet, fmt.Errorf("invalid Wake-on-LAN address: %w", err)
	}
	for i := range 6 {
		packet[i] = 0xff
	}
	for i := 6; i < len(packet); i += 6 {
		copy(packet[i:], hw)
	}
	return packet, nil
}

func directedBroadcast(raw string) (net.IP, net.IP) {
	ip, network, err := net.ParseCIDR(raw)
	if err != nil || ip.To4() == nil {
		return nil, nil
	}
	ones, bits := network.Mask.Size()
	if bits != 32 || ones > 30 {
		return nil, nil
	}
	broadcast := network.IP.To4()
	for i := range broadcast {
		broadcast[i] |= ^network.Mask[i]
	}
	return ip, broadcast
}

func WakeOnLAN(mac string) error {
	packet, err := magicPacket(mac)
	if err != nil {
		return err
	}
	ifaces, _ := DiscoverInterfaces(nil)
	var failures []error
	sent := false
	for _, iface := range ifaces {
		if iface.Skipped {
			continue
		}
		for _, raw := range iface.CIDRs {
			ip, broadcast := directedBroadcast(raw)
			if broadcast == nil {
				continue
			}
			if err := sendMagicPacket(ip, broadcast, packet[:]); err != nil {
				failures = append(failures, err)
			} else {
				sent = true
			}
		}
	}
	if err := sendMagicPacket(nil, net.IPv4bcast, packet[:]); err != nil && !sent {
		return errors.Join(append(failures, err)...)
	}
	return nil
}

func sendMagicPacket(src, dst net.IP, packet []byte) error {
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: src}, &net.UDPAddr{IP: dst, Port: 9})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	_, err = conn.Write(packet)
	return err
}

func DNSLookup(ctx context.Context, host string) (DNSResult, error) {
	r := DNSResult{Host: host}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var err error
	if net.ParseIP(host) != nil {
		r.Names, err = net.DefaultResolver.LookupAddr(ctx, host)
	} else {
		r.Addresses, err = net.DefaultResolver.LookupHost(ctx, host)
	}
	return r, err
}
