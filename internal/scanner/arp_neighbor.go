package scanner

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func ArpScanAvailable() bool { _, err := exec.LookPath("arp-scan"); return err == nil }

func ParseDarwinARP(raw string) []model.Observation     { return parseRows(raw, "arp") }
func ParseLinuxProcARP(raw string) []model.Observation  { return parseRows(raw, "proc") }
func ParseArpScanOutput(raw string) []model.Observation { return parseRows(raw, "arp-scan") }

func parseRows(raw, source string) []model.Observation {
	var out []model.Observation
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		var ip, mac, iface, vendor string
		switch source {
		case "arp":
			if len(f) < 6 || f[2] != "at" || f[4] != "on" {
				continue
			}
			ip, mac, iface = strings.Trim(f[1], "()"), f[3], f[5]
		case "proc":
			if len(f) < 6 {
				continue
			}
			flags, err := strconv.ParseUint(f[2], 0, 32)
			if err != nil || flags&2 == 0 {
				continue
			}
			ip, mac, iface = f[0], f[3], f[5]
		case "ndp":
			if len(f) < 3 {
				continue
			}
			ip, mac, iface = f[0], f[1], f[2]
		case "ip":
			if len(f) < 5 || f[1] != "dev" || f[3] != "lladdr" {
				continue
			}
			ip, mac, iface = f[0], f[4], f[2]
		case "arp-scan":
			if len(f) < 2 {
				continue
			}
			ip, mac, vendor = f[0], f[1], strings.Join(f[2:], " ")
		default:
			continue
		}
		addr, err := netip.ParseAddr(ip)
		mac = model.NormalizeMAC(mac)
		if err != nil || mac == "" || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		o := model.Observation{MAC: mac, Source: source, Interface: iface, Vendor: vendor}
		if addr.Is4() {
			if source == "ndp" {
				continue
			}
			o.IP = addr.String()
		} else {
			if source != "ndp" && source != "ip" {
				continue
			}
			o.IPv6 = addr.WithZone("").String()
		}
		out = append(out, o)
	}
	return out
}

func ReadOSNeighbors(ctx context.Context) ([]model.Observation, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []model.Observation
	switch runtime.GOOS {
	case "linux":
		if b, err := os.ReadFile("/proc/net/arp"); err == nil {
			out = ParseLinuxProcARP(string(b))
		} else {
			b, err := exec.CommandContext(ctx, "ip", "neigh", "show").Output()
			if err != nil {
				return nil, err
			}
			out = parseRows(string(b), "ip")
		}
	case "darwin":
		b, err := exec.CommandContext(ctx, "arp", "-an").Output()
		if err != nil {
			return nil, err
		}
		out = ParseDarwinARP(string(b))
		if b, err := exec.CommandContext(ctx, "ndp", "-an").Output(); err == nil {
			out = append(out, parseRows(string(b), "ndp")...)
		}
	default:
		return nil, errors.ErrUnsupported
	}
	now := time.Now()
	for i := range out {
		out[i].SeenAt = now
	}
	return out, ctx.Err()
}

func RunArpScan(ctx context.Context, ifaces []model.NetInterface, subnets []string) ([]model.Observation, error) {
	if !ArpScanAvailable() {
		return nil, errors.ErrUnsupported
	}
	var out []model.Observation
	now := time.Now()
	for _, iface := range ifaces {
		if iface.Skipped || !iface.IsUp || len(iface.IPv4) == 0 {
			continue
		}
		args := []string{"--interface=" + iface.Name, "--retry=1", "--timeout=250"}
		if len(subnets) > 0 {
			args = append(args, subnets...)
		} else {
			args = append(args, "--localnet")
		}
		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		b, err := exec.CommandContext(runCtx, "arp-scan", args...).Output()
		cancel()
		if err != nil {
			continue
		}
		rows := ParseArpScanOutput(string(b))
		for i := range rows {
			rows[i].Interface = iface.Name
			rows[i].SeenAt = now
		}
		out = append(out, rows...)
	}
	return out, nil
}
