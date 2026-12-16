package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

// SSEBroker fans out live events to connected browser clients over /api/sse.
type SSEBroker struct {
	mu      sync.RWMutex
	clients map[chan model.SSEMessage]struct{}
}

// NewSSEBroker constructs a ready-to-use SSE broker.
func NewSSEBroker() *SSEBroker {
	return &SSEBroker{
		clients: make(map[chan model.SSEMessage]struct{}),
	}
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

// ServeHTTP streams Server-Sent Events to the client until it disconnects.
func (b *SSEBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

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

	// Initial hello comment so the browser's EventSource transitions to open immediately.
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-ch:
			payload, err := json.Marshal(msg.Data)
			if err != nil {
				continue
			}
			evName := msg.Event
			if evName == "" {
				evName = "message"
			}
			_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", evName, payload)
			if err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
