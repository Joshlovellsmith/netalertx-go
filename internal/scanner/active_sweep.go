package scanner

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxSweepHostsPerCIDR = 1024
	sweepWorkers         = 64
)

// SweepSubnets sends lightweight probes across local IPv4 CIDRs so the OS kernel
// populates its ARP neighbor cache without requiring root or /dev/bpf* access.
func SweepSubnets(ctx context.Context, cidrs []string) error {
	var ips []netip.Addr
	seen := make(map[netip.Addr]struct{})
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		// Clamp huge subnets (e.g., /16) to the local /24 around the interface IP.
		if p.Bits() < 22 {
			p = netip.PrefixFrom(p.Addr(), 24)
		}
		p = p.Masked()
		count := 0
		for addr := p.Addr().Next(); p.Contains(addr) && count < maxSweepHostsPerCIDR; addr = addr.Next() {
			// Skip broadcast address of the prefix.
			if !p.Contains(addr.Next()) {
				break
			}
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				ips = append(ips, addr)
				count++
			}
		}
	}
	if len(ips) == 0 {
		return nil
	}

	jobs := make(chan netip.Addr, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	workers := min(sweepWorkers, len(ips))
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			dialer := net.Dialer{Timeout: 120 * time.Millisecond}
			for addr := range jobs {
				if ctx.Err() != nil {
					return
				}
				ipStr := addr.String()
				// 1. Fast UDP packet to port 9 (discard) triggers kernel ARP resolution immediately.
				if c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: addr.AsSlice(), Port: 9}); err == nil {
					_, _ = c.Write([]byte{0})
					_ = c.Close()
				}
				// 2. Quick TCP probe on port 80/443/62078 (iOS lockdownd) wakes sleeping devices.
				for _, port := range []string{"80", "443", "62078"} {
					if ctx.Err() != nil {
						return
					}
					c, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ipStr, port))
					if err == nil {
						_ = c.Close()
						break
					}
				}
			}
		}()
	}
	wg.Wait()
	return ctx.Err()
}
