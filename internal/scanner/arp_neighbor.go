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
	"syscall"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func ArpScanPath() string {
	candidates := []string{"arp-scan"}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates, "/opt/homebrew/sbin/arp-scan", "/opt/homebrew/bin/arp-scan", "/usr/local/sbin/arp-scan", "/usr/local/bin/arp-scan")
	}
	for _, candidate := range candidates {
		path, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		if os.Geteuid() == 0 {
			fi, err := os.Stat(path)
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
				continue
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				continue
			}
		}
		return path
	}
	return ""
}

func ArpScanAvailable() bool { return ArpScanPath() != "" }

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
			ip, mac, vendor = f[0], f[1], knownVendor(strings.Join(f[2:], " "))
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
		b, err := exec.CommandContext(ctx, "/usr/sbin/arp", "-an").Output()
		if err != nil {
			return nil, err
		}
		out = ParseDarwinARP(string(b))
		if b, err := exec.CommandContext(ctx, "/usr/sbin/ndp", "-an").Output(); err == nil {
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

// interfaceTargets intersects configured networks with the directly attached LANs.
// Keep the host bits until after the intersection so wide networks clamp locally.
func interfaceTargets(iface model.NetInterface, subnets []string) []string {
	var targets []string
	seen := make(map[netip.Prefix]bool)
	total := 0
	add := func(p netip.Prefix) {
		p = boundedPrefix(p)
		if !p.IsValid() || seen[p] {
			return
		}
		size := 1 << (32 - p.Bits())
		if total+size > maxSweepTotalHosts {
			return
		}
		total += size
		seen[p] = true
		targets = append(targets, p.String())
	}
	for _, raw := range iface.CIDRs {
		local, err := netip.ParsePrefix(raw)
		if err != nil || !isPrivateLANAddr(local.Addr()) {
			continue
		}
		if len(subnets) == 0 {
			add(local)
			continue
		}
		for _, raw := range subnets {
			p, err := netip.ParsePrefix(raw)
			if err != nil || !local.Overlaps(p) {
				continue
			}
			if p.Contains(local.Addr()) {
				p = netip.PrefixFrom(local.Addr(), max(local.Bits(), p.Bits()))
			}
			add(p)
		}
	}
	return targets
}

func RunArpScan(ctx context.Context, ifaces []model.NetInterface, subnets []string) ([]model.Observation, map[string]bool, error) {
	path := ArpScanPath()
	if path == "" {
		return nil, nil, errors.ErrUnsupported
	}
	covered := make(map[string]bool)
	var out []model.Observation
	now := time.Now()
	for _, iface := range ifaces {
		if iface.Skipped || !iface.IsUp || len(iface.IPv4) == 0 {
			continue
		}
		args := []string{"--interface=" + iface.Name, "--retry=1", "--timeout=250"}
		targets := interfaceTargets(iface, subnets)
		if len(targets) == 0 {
			continue
		}
		args = append(args, targets...)
		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		b, err := exec.CommandContext(runCtx, path, args...).Output()
		cancel()
		if err != nil {
			continue
		}
		covered[iface.Name] = true
		rows := ParseArpScanOutput(string(b))
		for i := range rows {
			rows[i].Interface = iface.Name
			rows[i].SeenAt = now
		}
		out = append(out, rows...)
	}
	return out, covered, ctx.Err()
}
