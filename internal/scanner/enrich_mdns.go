package scanner

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// QueryMDNS resolves .local hostnames for IPv4 addresses via unicast mDNS PTR queries on UDP 5353.
func QueryMDNS(ctx context.Context, ips []string, timeout time.Duration) map[string]string {
	out := make(map[string]string)
	if len(ips) == 0 {
		return out
	}
	if timeout <= 0 {
		timeout = 400 * time.Millisecond
	}

	jobs := make(chan string, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	var mu sync.Mutex
	workers := min(32, len(ips))
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			buf := make([]byte, 1500)
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				addr, err := netip.ParseAddr(ip)
				if err != nil || !addr.Is4() {
					continue
				}
				q := buildReversePTRQuery(addr)
				dialer := net.Dialer{Timeout: timeout}
				conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(ip, "5353"))
				if err != nil {
					continue
				}
				_ = conn.SetDeadline(time.Now().Add(timeout))
				if _, err := conn.Write(q); err == nil {
					if n, err := conn.Read(buf); err == nil && n > 12 {
						if name := parseDNSPTRResponse(buf[:n]); name != "" {
							mu.Lock()
							out[ip] = name
							mu.Unlock()
						}
					}
				}
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()
	return out
}

func buildReversePTRQuery(addr netip.Addr) []byte {
	b := addr.As4()
	labels := []string{
		strconv.Itoa(int(b[3])),
		strconv.Itoa(int(b[2])),
		strconv.Itoa(int(b[1])),
		strconv.Itoa(int(b[0])),
		"in-addr", "arpa",
	}
	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[4:6], 1) // QDCOUNT=1
	for _, l := range labels {
		if len(l) > 63 {
			l = l[:63]
		}
		//nolint:gosec // G115: len(l) is explicitly bounded to <= 63 above.
		pkt = append(pkt, byte(len(l)))
		pkt = append(pkt, l...)
	}
	pkt = append(pkt, 0x00)       // root
	pkt = append(pkt, 0x00, 0x0c) // QTYPE=PTR
	pkt = append(pkt, 0x80, 0x01) // QCLASS=IN with QU (unicast response requested)
	return pkt
}

func parseDNSPTRResponse(b []byte) string {
	if len(b) < 12 || b[2]&0x80 == 0 {
		return ""
	}
	u16 := binary.BigEndian.Uint16
	qd := int(u16(b[4:6]))
	an := int(u16(b[6:8]))
	i := 12
	for range qd {
		i = skipName(b, i)
		if i < 0 || i+4 > len(b) {
			return ""
		}
		i += 4
	}
	for range an {
		i = skipName(b, i)
		if i < 0 || i+10 > len(b) {
			return ""
		}
		rtype := u16(b[i : i+2])
		rdlen := int(u16(b[i+8 : i+10]))
		i += 10
		if i+rdlen > len(b) {
			return ""
		}
		if rtype == 12 { // PTR
			if name := readDNSName(b, i, 0); name != "" {
				return strings.TrimSuffix(name, ".")
			}
		}
		i += rdlen
	}
	return ""
}

func readDNSName(b []byte, offset, depth int) string {
	if depth > 8 || offset < 0 || offset >= len(b) {
		return ""
	}
	var parts []string
	i := offset
	for i < len(b) {
		n := int(b[i])
		if n == 0 {
			break
		}
		if n&0xc0 == 0xc0 {
			if i+1 >= len(b) {
				return ""
			}
			ptr := int(binary.BigEndian.Uint16(b[i:i+2]) & 0x3fff)
			if tail := readDNSName(b, ptr, depth+1); tail != "" {
				parts = append(parts, tail)
			}
			break
		}
		i++
		if i+n > len(b) {
			return ""
		}
		parts = append(parts, string(b[i:i+n]))
		i += n
	}
	return strings.Join(parts, ".")
}
