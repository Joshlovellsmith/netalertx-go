package scanner

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxSweepHostsPerCIDR = 512
	maxSweepTotalHosts   = 1024
	sweepWorkers         = 32
	maxSweepDuration     = 10 * time.Second
)

// isPrivateLANAddr returns true only for RFC 1918 private IPv4 addresses.
// This prevents accidental active sweeping of public internet or carrier ranges.
func isPrivateLANAddr(addr netip.Addr) bool {
	if !addr.Is4() || addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return false
	}
	return addr.IsPrivate()
}

// boundedPrefix keeps large LANs centered on the interface address.
func boundedPrefix(p netip.Prefix) netip.Prefix {
	if !isPrivateLANAddr(p.Addr()) || p.Bits() > 30 {
		return netip.Prefix{}
	}
	if p.Bits() < 23 {
		p = netip.PrefixFrom(p.Addr(), 24)
	}
	return p.Masked()
}

// collectSweepTargets expands allowed private IPv4 CIDRs into a strictly bounded host list.
func collectSweepTargets(cidrs []string) []netip.Addr {
	var ips []netip.Addr
	seen := make(map[netip.Addr]struct{})
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		p = boundedPrefix(p)
		if !p.IsValid() {
			continue
		}
		count := 0
		for addr := p.Addr().Next(); p.Contains(addr) && count < maxSweepHostsPerCIDR && len(ips) < maxSweepTotalHosts; addr = addr.Next() {
			// Skip broadcast address of the prefix.
			if !p.Contains(addr.Next()) {
				break
			}
			if !isPrivateLANAddr(addr) {
				continue
			}
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				ips = append(ips, addr)
				count++
			}
		}
	}
	return ips
}

// SweepSubnets sends lightweight probes across local RFC 1918 IPv4 CIDRs so the OS kernel
// populates its ARP neighbor cache without requiring root or /dev/bpf* access.
func SweepSubnets(ctx context.Context, cidrs []string) error {
	ips := collectSweepTargets(cidrs)
	if len(ips) == 0 {
		return nil
	}

	sweepCtx, cancel := context.WithTimeout(ctx, maxSweepDuration)
	defer cancel()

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
			dialer := net.Dialer{Timeout: 100 * time.Millisecond}
			for addr := range jobs {
				if sweepCtx.Err() != nil {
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
					if sweepCtx.Err() != nil {
						return
					}
					c, err := dialer.DialContext(sweepCtx, "tcp4", net.JoinHostPort(ipStr, port))
					if err == nil {
						_ = c.Close()
						break
					}
				}
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}
