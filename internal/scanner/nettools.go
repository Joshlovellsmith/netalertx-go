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
	wait := "1"
	if runtime.GOOS == "darwin" {
		wait = "1000"
	}
	start := time.Now()
	b, err := exec.CommandContext(ctx, "ping", "-n", "-c", "1", "-W", wait, host).CombinedOutput()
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
	for _, p := range ports {
		if p > 0 && p <= 65535 {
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

func WakeOnLAN(mac string) error {
	packet, err := magicPacket(mac)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4bcast, Port: 9})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write(packet[:])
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
