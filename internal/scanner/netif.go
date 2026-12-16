package scanner

import (
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func skipReason(i net.Interface, allowed []string) string {
	if i.Flags&net.FlagUp == 0 {
		return "interface down"
	}
	if len(allowed) > 0 {
		if slices.Contains(allowed, i.Name) {
			return ""
		}
		return "outside interface allowlist"
	}
	if i.Flags&net.FlagLoopback != 0 {
		return "loopback"
	}
	for _, prefix := range []string{"lo", "utun", "tun", "tap", "awdl", "llw", "ap", "p2p", "docker", "veth", "br-", "virbr", "anpi"} {
		if strings.HasPrefix(i.Name, prefix) {
			return "excluded interface prefix " + prefix
		}
	}
	return ""
}

func DiscoverInterfaces(allowed []string) ([]model.NetInterface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var local net.IP
	if c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 80}); err == nil {
		local = c.LocalAddr().(*net.UDPAddr).IP
		_ = c.Close()
	}
	out := make([]model.NetInterface, 0, len(ifs))
	for _, i := range ifs {
		reason := skipReason(i, allowed)
		d := model.NetInterface{Name: i.Name, MAC: model.NormalizeMAC(i.HardwareAddr.String()), IsUp: i.Flags&net.FlagUp != 0, Skipped: reason != "", SkipReason: reason}
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if n.IP.To4() != nil {
				d.IPv4 = append(d.IPv4, n.IP.String())
				d.CIDRs = append(d.CIDRs, (&net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}).String())
				d.IsDefault = d.IsDefault || local.Equal(n.IP)
			} else {
				d.IPv6 = append(d.IPv6, n.IP.String())
			}
		}
		out = append(out, d)
	}
	return out, nil
}

func OwnDeviceObservations(ifaces []model.NetInterface, now time.Time) []model.Observation {
	host, _ := os.Hostname()
	var out []model.Observation
	for _, i := range ifaces {
		mac := model.NormalizeMAC(i.MAC)
		if i.Skipped || !i.IsUp || mac == "" {
			continue
		}
		o := model.Observation{MAC: mac, Interface: i.Name, Source: "local", Hostname: host, SeenAt: now}
		if len(i.IPv4) > 0 {
			o.IP = i.IPv4[0]
		}
		if len(i.IPv6) > 0 {
			o.IPv6 = i.IPv6[0]
		}
		if o.IP != "" || o.IPv6 != "" {
			out = append(out, o)
		}
	}
	return out
}
