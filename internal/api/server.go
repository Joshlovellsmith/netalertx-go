package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/notify"
	"github.com/Joshlovellsmith/netalertx-go/internal/oui"
	"github.com/Joshlovellsmith/netalertx-go/internal/scanner"
	"github.com/Joshlovellsmith/netalertx-go/internal/store"
)

// Server wires HTTP routes for the REST API, SSE stream, and embedded UI.
type Server struct {
	cfgMgr    *config.Manager
	store     *store.Store
	engine    *scanner.Engine
	notifier  *notify.Dispatcher
	ouiDB     *oui.Database
	broker    *SSEBroker
	staticFS  fs.FS
	startedAt time.Time
	mux       *http.ServeMux
}

// NewServer creates a configured HTTP handler for NetAlertX-Go.
func NewServer(
	cfgMgr *config.Manager,
	st *store.Store,
	eng *scanner.Engine,
	not *notify.Dispatcher,
	ouiDB *oui.Database,
	broker *SSEBroker,
	staticFS fs.FS,
) *Server {
	s := &Server{
		cfgMgr:    cfgMgr,
		store:     st,
		engine:    eng,
		notifier:  not,
		ouiDB:     ouiDB,
		broker:    broker,
		staticFS:  staticFS,
		startedAt: time.Now(),
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	// Health & Stats
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/stats", s.handleStats)
	s.mux.HandleFunc("GET /api/system", s.handleSystem)
	s.mux.HandleFunc("GET /api/history", s.handleHistory)

	// Devices
	s.mux.HandleFunc("GET /api/devices", s.handleListDevices)
	s.mux.HandleFunc("GET /api/devices/{mac}", s.handleGetDevice)
	s.mux.HandleFunc("PATCH /api/devices/{mac}", s.handleUpdateDevice)
	s.mux.HandleFunc("DELETE /api/devices/{mac}", s.handleDeleteDevice)
	s.mux.HandleFunc("GET /api/devices/{mac}/sessions", s.handleDeviceSessions)
	s.mux.HandleFunc("GET /api/devices/{mac}/events", s.handleDeviceEvents)

	// Events & Scans
	s.mux.HandleFunc("GET /api/events", s.handleListEvents)
	s.mux.HandleFunc("POST /api/scan", s.handleTriggerScan)

	// Config & Notifications
	s.mux.HandleFunc("GET /api/config", s.handleGetConfig)
	s.mux.HandleFunc("PUT /api/config", s.handleUpdateConfig)
	s.mux.HandleFunc("POST /api/notify/test", s.handleTestNotify)

	// Interactive NetTools
	s.mux.HandleFunc("POST /api/tools/wol", s.handleToolWOL)
	s.mux.HandleFunc("POST /api/tools/ping", s.handleToolPing)
	s.mux.HandleFunc("POST /api/tools/portscan", s.handleToolPortScan)
	s.mux.HandleFunc("POST /api/tools/dns", s.handleToolDNS)

	// SSE live stream
	if s.broker != nil {
		s.mux.Handle("GET /api/sse", s.broker)
	}

	// Embedded UI static assets
	if s.staticFS != nil {
		fileServer := http.FileServer(http.FS(s.staticFS))
		s.mux.Handle("/", fileServer)
	}
}

// ServeHTTP handles incoming HTTP requests with optional bearer-token enforcement for API calls.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Optional API auth if Password is set (token header or same-origin UI).
	if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/health" {
		cfg := s.cfgMgr.Get()
		if cfg.Password != "" && !tokenMatches(r, cfg.APIToken) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

// tokenMatches reports whether r carries token as a Bearer header or ?token= value, comparing in constant time; an empty token never matches.
func tokenMatches(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	want := []byte(token)
	if auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok &&
		subtle.ConstantTimeCompare([]byte(auth), want) == 1 {
		return true
	}
	q := r.URL.Query().Get("token")
	return q != "" && subtle.ConstantTimeCompare([]byte(q), want) == 1
}

// ListenAndServe listens on addr and serves until ctx is canceled, then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is canceled; shutdown closes open SSE streams so it does not wait out the drain timeout.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if s.broker != nil {
		srv.RegisterOnShutdown(s.broker.Close)
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
