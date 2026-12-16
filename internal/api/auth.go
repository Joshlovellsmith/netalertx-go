package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
)

const (
	// sessionCookieName is the HttpOnly cookie that carries a signed UI session.
	sessionCookieName = "netalertx_session"
	// sessionTTL is how long a login stays valid.
	sessionTTL = 7 * 24 * time.Hour
	// loginMaxFailures is how many failed logins one client IP may make per loginWindow before getting 429.
	loginMaxFailures = 10
	// loginWindow is the failed-login counting window.
	loginWindow = 5 * time.Minute
	// loginTrackMax caps the failure map so a flood of source addresses cannot grow it without bound.
	loginTrackMax = 4096
)

// publicAPIPaths are reachable without a session or bearer token even when a password is set.
var publicAPIPaths = map[string]bool{
	"/api/health":      true,
	"/api/auth/status": true,
	"/api/login":       true,
	"/api/logout":      true,
}

// readOnlyBlockedPaths are GET endpoints that a read-only bearer token may not access.
var readOnlyBlockedPaths = map[string]bool{
	"/api/backup/db": true,
}

// readOnlyAllowed reports whether a read-only bearer token may access r.
func readOnlyAllowed(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	return !readOnlyBlockedPaths[path.Clean(r.URL.Path)]
}

// sessionMAC returns the hex HMAC-SHA256 of a session expiring at exp, keyed by the API token and bound to the
// current password, so rotating either invalidates every outstanding session.
func sessionMAC(cfg config.Config, exp int64) string {
	pw := sha256.Sum256([]byte(cfg.Password))
	m := hmac.New(sha256.New, []byte(cfg.APIToken))
	m.Write([]byte("netalertx-session-v1|" + strconv.FormatInt(exp, 10) + "|" + hex.EncodeToString(pw[:])))
	return hex.EncodeToString(m.Sum(nil))
}

// newSessionValue returns a signed "<expiryUnix>.<mac>" cookie value valid until now+sessionTTL.
func newSessionValue(cfg config.Config, now time.Time) string {
	exp := now.Add(sessionTTL).Unix()
	return strconv.FormatInt(exp, 10) + "." + sessionMAC(cfg, exp)
}

// sessionValid reports whether r carries an unexpired session cookie signed with the current token and password.
func sessionValid(r *http.Request, cfg config.Config, now time.Time) bool {
	if cfg.APIToken == "" || cfg.Password == "" {
		return false
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	expStr, mac, ok := strings.Cut(c.Value, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || now.Unix() >= exp {
		return false
	}
	return hmac.Equal([]byte(mac), []byte(sessionMAC(cfg, exp)))
}

// bearerMatches reports whether r carries token as an Authorization Bearer header, compared in constant time;
// an empty token never matches.
func bearerMatches(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(auth), []byte(token)) == 1
}

// isMutating reports whether method changes server state.
func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// sameOrigin rejects browser cross-site requests: a cross-site Sec-Fetch-Site, an opaque "null" Origin, or an
// Origin whose host differs from the request Host. Requests with no Origin (non-browser clients) pass.
func sameOrigin(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// requiresJSON reports whether a mutating request must declare a JSON body: every PUT/PATCH, login and tool
// calls, and any request that actually carries a body.
func requiresJSON(r *http.Request) bool {
	if r.Method == http.MethodPut || r.Method == http.MethodPatch {
		return true
	}
	if r.URL.Path == "/api/login" || strings.HasPrefix(r.URL.Path, "/api/tools/") {
		return true
	}
	return r.ContentLength != 0
}

// isJSONContent reports whether r's Content-Type is application/json (parameters such as charset allowed).
func isJSONContent(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "application/json"
}

// setSecurityHeaders adds anti-sniffing, anti-framing and CSP headers to every response.
func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("Referrer-Policy", "no-referrer")
}

// loginLimiter counts failed logins per client IP inside a fixed window.
type loginLimiter struct {
	mu       sync.Mutex
	failures map[string]loginFailures
}

// loginFailures is one client's failure count and the start of its window.
type loginFailures struct {
	count int
	start time.Time
}

// blocked reports whether ip has used up its failed attempts in the current window.
func (l *loginLimiter) blocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.failures[ip]
	return ok && now.Sub(f.start) < loginWindow && f.count >= loginMaxFailures
}

// fail records a failed attempt from ip, pruning expired entries when the map is full.
func (l *loginLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures == nil {
		l.failures = map[string]loginFailures{}
	}
	if len(l.failures) >= loginTrackMax {
		for k, f := range l.failures {
			if now.Sub(f.start) >= loginWindow {
				delete(l.failures, k)
			}
		}
		if len(l.failures) >= loginTrackMax {
			clear(l.failures)
		}
	}
	f := l.failures[ip]
	if now.Sub(f.start) >= loginWindow {
		f = loginFailures{start: now}
	}
	f.count++
	l.failures[ip] = f
}

// reset forgets ip's failures after a successful login.
func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, ip)
}

// clientIP returns the host part of r.RemoteAddr.
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// sessionCookie builds the session cookie with value and maxAge (negative deletes it); Secure is set whenever the
// request arrived over TLS, since the UI is usually served over plain HTTP on the LAN where a Secure cookie is dropped.
func sessionCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	//nolint:gosec // G124: Secure follows r.TLS on purpose (plain-HTTP LAN deployments); HttpOnly and SameSite=Strict are always set.
	return &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	}
}

// handleAuthStatus reports whether a password is required and whether this request is already authenticated.
func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfgMgr.Get()
	required := cfg.Password != ""
	writeJSON(w, http.StatusOK, map[string]bool{
		"authRequired":  required,
		"authenticated": !required || s.authenticated(r, cfg),
	})
}

// handleLogin checks the posted password in constant time and, on success, sets a signed session cookie.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	cfg := s.cfgMgr.Get()
	if cfg.Password == "" {
		writeError(w, http.StatusBadRequest, "password login is not enabled")
		return
	}
	ip, now := clientIP(r), time.Now()
	if s.logins.blocked(ip, now) {
		writeError(w, http.StatusTooManyRequests, "too many failed logins; try again later")
		return
	}
	got, want := sha256.Sum256([]byte(req.Password)), sha256.Sum256([]byte(cfg.Password))
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		s.logins.fail(ip, now)
		writeError(w, http.StatusUnauthorized, "invalid password")
		return
	}
	s.logins.reset(ip)
	http.SetCookie(w, sessionCookie(r, newSessionValue(cfg, now), int(sessionTTL/time.Second)))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleLogout clears the session cookie.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, sessionCookie(r, "", -1))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// authenticated reports whether r carries a valid session cookie or the API bearer token.
func (s *Server) authenticated(r *http.Request, cfg config.Config) bool {
	return bearerMatches(r, cfg.APIToken) || sessionValid(r, cfg, time.Now())
}
