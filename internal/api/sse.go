package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

var (
	// sseWriteTimeout bounds each write to a client so a connected-but-stalled reader cannot pin its handler forever.
	sseWriteTimeout = 15 * time.Second
	// sseHeartbeat is how often an idle stream gets a comment line, so dead peers are detected and proxies keep the stream open.
	sseHeartbeat = 25 * time.Second
)

// SSEBroker fans out live events to connected browser clients over /api/sse.
type SSEBroker struct {
	mu        sync.RWMutex
	clients   map[chan model.SSEMessage]struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// NewSSEBroker constructs a ready-to-use SSE broker.
func NewSSEBroker() *SSEBroker {
	return &SSEBroker{
		clients: make(map[chan model.SSEMessage]struct{}),
		done:    make(chan struct{}),
	}
}

// Close ends every open stream and rejects new ones; it is safe to call more than once.
func (b *SSEBroker) Close() {
	b.closeOnce.Do(func() { close(b.done) })
}

// Broadcast sends a message to all connected clients without blocking slow receivers.
func (b *SSEBroker) Broadcast(msg model.SSEMessage) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.clients {
		select {
		case ch <- msg:
		default:
			// Drop if client buffer is full; client will refresh on next scan_complete.
		}
	}
}

// ServeHTTP streams Server-Sent Events to the client until it disconnects, stalls past sseWriteTimeout, or the broker closes.
func (b *SSEBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	select {
	case <-b.done:
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		return
	default:
	}
	rc := http.NewResponseController(w)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan model.SSEMessage, 32)
	b.mu.Lock()
	b.clients[ch] = struct{}{}
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.clients, ch)
		b.mu.Unlock()
	}()

	// send writes one frame under a fresh write deadline and reports whether the stream is still usable.
	send := func(frame string) bool {
		// ErrNotSupported (e.g. a test recorder) just means no deadline; the write itself still runs.
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		if _, err := fmt.Fprint(w, frame); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	// Initial hello comment so the browser's EventSource transitions to open immediately.
	if !send(": connected\n\n") {
		return
	}

	heartbeat := time.NewTicker(sseHeartbeat)
	defer heartbeat.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.done:
			return
		case <-heartbeat.C:
			if !send(": ping\n\n") {
				return
			}
		case msg := <-ch:
			payload, err := json.Marshal(msg.Data)
			if err != nil {
				continue
			}
			evName := msg.Event
			if evName == "" {
				evName = "message"
			}
			if !send(fmt.Sprintf("event: %s\ndata: %s\n\n", evName, payload)) {
				return
			}
		}
	}
}
