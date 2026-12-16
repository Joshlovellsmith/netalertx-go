package api

import (
	"context"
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
	wan       *scanner.WANMonitor
	notifier  *notify.Dispatcher
	ouiDB     *oui.Database
	broker    *SSEBroker
	staticFS  fs.FS
	startedAt time.Time
	mux       *http.ServeMux
	logins    loginLimiter
	toolSem   chan struct{}
}

// maxConcurrentTools caps simultaneous /api/tools/* calls (ping, port scan, DNS, WoL).
const maxConcurrentTools = 4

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
		toolSem:   make(chan struct{}, maxConcurrentTools),
	}
	s.registerRoutes()
	return s
}

// SetWANMonitor attaches the monitor before serving requests.
func (s *Server) SetWANMonitor(w *scanner.WANMonitor) { s.wan = w }

// registerRoutes attaches every API route, the SSE stream and the embedded UI to the mux.
func (s *Server) registerRoutes() {
	// Health & Auth (public)
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)

	// Stats
	s.mux.HandleFunc("GET /api/stats", s.handleStats)
	s.mux.HandleFunc("GET /api/system", s.handleSystem)
	s.mux.HandleFunc("GET /api/history", s.handleHistory)

	s.mux.HandleFunc("GET /api/backup/db", s.handleBackup)
	s.mux.HandleFunc("GET /api/wan", s.handleWAN)
	s.mux.HandleFunc("POST /api/wan/check", s.handleWAN)
	s.mux.HandleFunc("POST /api/oui/refresh", s.handleOUIRefresh)
	s.mux.HandleFunc("POST /mcp", s.handleMCP)
	s.mux.HandleFunc("GET /mcp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	})

	// Devices
	s.mux.HandleFunc("POST /api/devices", s.handleAddDevice)
	s.mux.HandleFunc("POST /api/devices/bulk", s.handleBulk)
	s.mux.HandleFunc("GET /api/devices/export.csv", s.handleExportCSV)
	s.mux.HandleFunc("POST /api/devices/import.csv", s.handleImportCSV)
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
	s.mux.HandleFunc("POST /api/tools/wol", s.limitTools(s.handleToolWOL))
	s.mux.HandleFunc("POST /api/tools/ping", s.limitTools(s.handleToolPing))
	s.mux.HandleFunc("POST /api/tools/portscan", s.limitTools(s.handleToolPortScan))
	s.mux.HandleFunc("POST /api/tools/dns", s.limitTools(s.handleToolDNS))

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

// ServeHTTP adds security headers to every response and, for /api/* calls, enforces auth (session cookie or
// bearer token when a password is set) and browser-CSRF defenses on mutating requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
		cfg := s.cfgMgr.Get()
		bearer := bearerMatches(r, cfg.APIToken)
		roBearer := !bearer && bearerMatches(r, cfg.ReadOnlyToken)
		if cfg.Password != "" && !publicAPIPaths[r.URL.Path] && !bearer && !sessionValid(r, cfg, time.Now()) {
			if roBearer {
				if !readOnlyAllowed(r) {
					writeError(w, http.StatusForbidden, "read-only token cannot access this endpoint")
					return
				}
			} else {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}
		// A browser cannot attach the bearer header cross-origin, so token clients skip the CSRF checks.
		if isMutating(r.Method) && !bearer {
			if !sameOrigin(r) {
				writeError(w, http.StatusForbidden, "cross-origin request rejected")
				return
			}
			if requiresJSON(r) && !isJSONContent(r) && !isCSVImport(r) {
				writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
				return
			}
		}
	}
	s.mux.ServeHTTP(w, r)
}

// limitTools wraps a tool handler so at most maxConcurrentTools run at once; extra calls get 429.
func (s *Server) limitTools(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.toolSem <- struct{}{}:
			defer func() { <-s.toolSem }()
			h(w, r)
		default:
			writeError(w, http.StatusTooManyRequests, "too many concurrent tool requests")
		}
	}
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
		// ReadTimeout bounds reading the request only; long-lived SSE responses are unaffected.
		ReadTimeout: 30 * time.Second,
		IdleTimeout: 120 * time.Second,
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
