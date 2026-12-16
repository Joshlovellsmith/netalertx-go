package scanner

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"
)

// nbnsStatQuery is a standard NetBIOS Node Status (NBSTAT) request for wildcard "*".
var nbnsStatQuery = []byte{
	0xab, 0xcd, // Transaction ID
	0x00, 0x00, // Flags: standard query
	0x00, 0x01, // Questions: 1
	0x00, 0x00, // Answer RRs
	0x00, 0x00, // Authority RRs
	0x00, 0x00, // Additional RRs
	0x20, // Length 32
	'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
	'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
	0x00,       // Null terminator
	0x00, 0x21, // Type: NBSTAT
	0x00, 0x01, // Class: IN
}

// ResolveNBNSBatch queries UDP port 137 on each IP concurrently for its NetBIOS workstation name.
func ResolveNBNSBatch(ctx context.Context, ips []string) map[string]string {
	out := make(map[string]string)
	if len(ips) == 0 {
		return out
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
			buf := make([]byte, 1024)
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				dialer := net.Dialer{Timeout: 300 * time.Millisecond}
				conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(ip, "137"))
				if err != nil {
					continue
				}
				_ = conn.SetDeadline(time.Now().Add(350 * time.Millisecond))
				if _, err := conn.Write(nbnsStatQuery); err == nil {
					if n, err := conn.Read(buf); err == nil && n > 12 {
						if name := ParseNBNSResponse(buf[:n]); name != "" {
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

// skipName advances past a DNS-encoded name without following compression pointers.
func skipName(b []byte, i int) int {
	for i < len(b) {
		n := int(b[i])
		i++
		if n == 0 {
			return i
		}
		if n&0xc0 == 0xc0 && i < len(b) {
			return i + 1
		}
		if n > 63 {
			return -1
		}
		i += n
	}
	return -1
}

// ParseNBNSResponse reads the first unique workstation name in a saved node status response.
func ParseNBNSResponse(b []byte) string {
	u16 := binary.BigEndian.Uint16
	if len(b) < 12 || b[2]&0x80 == 0 || b[3]&15 != 0 {
		return ""
	}
	i := 12
	for range u16(b[4:]) {
		i = skipName(b, i)
		if i < 0 || i+4 > len(b) {
			return ""
		}
		i += 4
	}
	for range u16(b[6:]) {
		i = skipName(b, i)
		if i < 0 || i+10 > len(b) {
			return ""
		}
		kind := u16(b[i:])
		size := int(u16(b[i+8:]))
		i += 10
		if i+size > len(b) {
			return ""
		}
		data := b[i : i+size]
		i += size
		if kind != 0x21 || size < 1 {
			continue
		}
		count := int(data[0])
		if len(data) < 1+18*count {
			return ""
		}
		data = data[1:]
		for range count {
			if data[15] == 0 && data[16]&0x80 == 0 {
				name := strings.Trim(string(data[:15]), " \x00")
				if name != "" && strings.IndexFunc(name, func(r rune) bool { return r < 32 || r > 126 }) < 0 {
					return name
				}
			}
			data = data[18:]
		}
	}
	return ""
}
