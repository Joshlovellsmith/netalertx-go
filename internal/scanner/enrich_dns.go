package scanner

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

func ResolvePTRBatch(ctx context.Context, ips []string) map[string]string {
	out := make(map[string]string)
	jobs := make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range min(32, len(ips)) {
		wg.Go(func() {
			for ip := range jobs {
				q, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				names, err := net.DefaultResolver.LookupAddr(q, ip)
				cancel()
				if err == nil && len(names) > 0 {
					mu.Lock()
					out[ip] = strings.TrimSuffix(names[0], ".")
					mu.Unlock()
				}
			}
		})
	}
send:
	for _, ip := range ips {
		select {
		case <-ctx.Done():
			break send
		case jobs <- ip:
		}
	}
	close(jobs)
	wg.Wait()
	return out
}
