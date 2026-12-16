package api

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
	"github.com/Joshlovellsmith/netalertx-go/internal/web"
)

// withPassword sets the UI password on env's config.
func withPassword(t *testing.T, env *testEnv, pw string) {
	t.Helper()
	if err := env.cfg.Update(func(c *config.Config) { c.Password = pw }); err != nil {
		t.Fatal(err)
	}
}

// loginCookie logs in with pw and returns the session cookie header value ("name=value").
func loginCookie(t *testing.T, env *testEnv, pw string) string {
	t.Helper()
	rec := env.do(t, "POST", "/api/login", `{"password":"`+pw+`"}`)
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c.Name + "=" + c.Value
		}
	}
	t.Fatal("login set no session cookie")
	return ""
}

func TestLoginSessionFlow(t *testing.T) {
	env := newTestEnv(t, nil)
	seedDevices(t, env.st)

	// Open mode: status says no auth needed and login is refused.
	if got := decode[map[string]bool](t, env.do(t, "GET", "/api/auth/status", "")); got["authRequired"] || !got["authenticated"] {
		t.Fatalf("open-mode status: %v", got)
	}
	if rec := env.do(t, "POST", "/api/login", `{"password":"x"}`); rec.Code != 400 {
		t.Fatalf("login without configured password: %d", rec.Code)
	}

	withPassword(t, env, "hunter2")
	if got := decode[map[string]bool](t, env.do(t, "GET", "/api/auth/status", "")); !got["authRequired"] || got["authenticated"] {
		t.Fatalf("locked status: %v", got)
	}
	if rec := env.do(t, "POST", "/api/login", `{"password":"wrong"}`); rec.Code != 401 || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("wrong password: %d cookies=%v", rec.Code, rec.Result().Cookies())
	}
	if rec := env.do(t, "POST", "/api/login", `{"password":"hunter2"}`, "Content-Type", "text/plain"); rec.Code != 415 {
		t.Fatalf("login with text/plain: %d, want 415", rec.Code)
	}

	rec := env.do(t, "POST", "/api/login", `{"password":"hunter2"}`)
	if rec.Code != 200 {
		t.Fatalf("login: %d", rec.Code)
	}
	var sess *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sess = c
		}
	}
	if sess == nil || !sess.HttpOnly || sess.SameSite != http.SameSiteStrictMode || sess.Path != "/" || sess.MaxAge != 86400*7 {
		t.Fatalf("session cookie attributes: %+v", sess)
	}
	if strings.Contains(sess.Value, "hunter2") || strings.Contains(sess.Value, env.cfg.Get().APIToken) {
		t.Fatal("cookie embeds a secret")
	}
	cookie := sess.Name + "=" + sess.Value

	if rec := env.do(t, "GET", "/api/devices", "", "Cookie", cookie); rec.Code != 200 {
		t.Fatalf("devices with session: %d", rec.Code)
	}
	if got := decode[map[string]bool](t, env.do(t, "GET", "/api/auth/status", "", "Cookie", cookie)); !got["authenticated"] {
		t.Fatalf("status with session: %v", got)
	}

	// Tampered and expired sessions are rejected.
	exp, _, _ := strings.Cut(sess.Value, ".")
	flipLast := "0"
	if sess.Value[len(sess.Value)-1] == '0' {
		flipLast = "1"
	}
	for name, val := range map[string]string{
		"tampered mac":    sess.Value[:len(sess.Value)-1] + flipLast,
		"extended expiry": exp + "9." + strings.SplitN(sess.Value, ".", 2)[1],
		"garbage":         "nope",
		"expired": func() string {
			e := time.Now().Add(-time.Minute).Unix()
			return strconv.FormatInt(e, 10) + "." + sessionMAC(env.cfg.Get(), e)
		}(),
	} {
		if rec := env.do(t, "GET", "/api/devices", "", "Cookie", sessionCookieName+"="+val); rec.Code != 401 {
			t.Fatalf("%s session: %d, want 401", name, rec.Code)
		}
	}

	// Rotating the API token or changing the password invalidates outstanding sessions.
	if err := env.cfg.Update(func(c *config.Config) { c.APIToken = "rotated-token" }); err != nil {
		t.Fatal(err)
	}
	if rec := env.do(t, "GET", "/api/devices", "", "Cookie", cookie); rec.Code != 401 {
		t.Fatalf("session after token rotation: %d", rec.Code)
	}
	cookie = loginCookie(t, env, "hunter2")
	withPassword(t, env, "new-pass")
	if rec := env.do(t, "GET", "/api/devices", "", "Cookie", cookie); rec.Code != 401 {
		t.Fatalf("session after password change: %d", rec.Code)
	}

	// Logout expires the cookie.
	rec = env.do(t, "POST", "/api/logout", "")
	if rec.Code != 200 {
		t.Fatalf("logout: %d", rec.Code)
	}
	if cs := rec.Result().Cookies(); len(cs) != 1 || cs[0].Name != sessionCookieName || cs[0].MaxAge >= 0 {
		t.Fatalf("logout cookie: %+v", cs)
	}
}

func TestLoginRateLimited(t *testing.T) {
	env := newTestEnv(t, nil)
	withPassword(t, env, "pw")
	for i := range loginMaxFailures {
		if rec := env.do(t, "POST", "/api/login", `{"password":"bad"}`); rec.Code != 401 {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	if rec := env.do(t, "POST", "/api/login", `{"password":"pw"}`); rec.Code != 429 {
		t.Fatalf("after %d failures: %d, want 429", loginMaxFailures, rec.Code)
	}
}

func TestCSRFDefenses(t *testing.T) {
	env := newTestEnv(t, nil)
	seedDevices(t, env.st)
	del := "/api/devices/" + macD

	rejected := []struct {
		name, method, target, body string
		hdr                        []string
		want                       int
	}{
		{"foreign origin", "DELETE", del, "", []string{"Origin", "http://evil.example"}, 403},
		{"null origin", "POST", "/api/notify/test", "", []string{"Origin", "null"}, 403},
		{"cross-site fetch", "DELETE", del, "", []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{"foreign origin login", "POST", "/api/login", `{"password":"x"}`, []string{"Origin", "http://evil.example"}, 403},
		{"form PUT", "PUT", "/api/config", `{}`, []string{"Content-Type", "application/x-www-form-urlencoded"}, 415},
		{"text PATCH", "PATCH", del, `{}`, []string{"Content-Type", "text/plain"}, 415},
		{"no-type tool", "POST", "/api/tools/dns", `{"host":"x"}`, []string{"Content-Type", ""}, 415},
	}
	for _, c := range rejected {
		if rec := env.do(t, c.method, c.target, c.body, c.hdr...); rec.Code != c.want {
			t.Fatalf("%s: %d, want %d (%s)", c.name, rec.Code, c.want, rec.Body.String())
		}
	}
	if rec := env.do(t, "GET", del, ""); rec.Code != 200 {
		t.Fatal("device deleted by a rejected cross-origin request")
	}

	// GETs are never blocked by Origin; same-origin and Origin-less empty-body mutations pass.
	if rec := env.do(t, "GET", "/api/devices", "", "Origin", "http://evil.example"); rec.Code != 200 {
		t.Fatalf("cross-origin GET: %d", rec.Code)
	}
	if rec := env.do(t, "DELETE", del, "", "Origin", "http://example.com", "Content-Type", ""); rec.Code != 204 {
		t.Fatalf("same-origin DELETE: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(t, "PUT", "/api/config", `{"scanIntervalSec":45}`, "Content-Type", "application/json; charset=utf-8"); rec.Code != 200 {
		t.Fatalf("JSON with charset: %d", rec.Code)
	}

	// Bearer-token clients are not CSRF-able, so they skip the content-type requirement.
	withPassword(t, env, "pw")
	tok := env.cfg.Get().APIToken
	if rec := env.do(t, "PUT", "/api/config", `{"scanIntervalSec":50}`, "Content-Type", "text/plain", "Authorization", "Bearer "+tok); rec.Code != 200 {
		t.Fatalf("bearer PUT with text/plain: %d", rec.Code)
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	env := newTestEnv(t, web.StaticFS())
	withPassword(t, env, "pw")
	for _, p := range []string{"/", "/app.js", "/api/health", "/api/devices", "/missing"} {
		rec := env.do(t, "GET", p, "")
		h := rec.Header()
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
			!strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") ||
			!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("%s (%d): missing security headers: %v", p, rec.Code, h)
		}
	}
}

func TestConfigSecretsAreWriteOnly(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.cfg.Update(func(c *config.Config) {
		c.WebhookAuth, c.NtfyToken, c.WebhookURL = "Bearer hook-secret", "ntfy-secret", "https://hooks.example/x"
	}); err != nil {
		t.Fatal(err)
	}
	token := env.cfg.Get().APIToken
	check := func(rec *httptest.ResponseRecorder, wantHook, wantNtfy bool) {
		t.Helper()
		body := rec.Body.String()
		for _, secret := range []string{"hook-secret", "ntfy-secret", token, `"apiToken"`, `"webhookAuth"`, `"ntfyToken"`} {
			if strings.Contains(body, secret) {
				t.Fatalf("config response leaks %q: %s", secret, body)
			}
		}
		got := decode[map[string]any](t, rec)
		if got["hasWebhookAuth"] != wantHook || got["hasNtfyToken"] != wantNtfy || got["hasPassword"] != false {
			t.Fatalf("has* flags: %v", got)
		}
	}
	check(env.do(t, "GET", "/api/config", ""), true, true)

	// Blank secrets (the UI round-trip) keep stored values.
	rec := env.do(t, "PUT", "/api/config", `{"webhookAuth":"","ntfyToken":"","webhookURL":"https://hooks.example/x"}`)
	if rec.Code != 200 {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body.String())
	}
	check(rec, true, true)
	if c := env.cfg.Get(); c.WebhookAuth != "Bearer hook-secret" || c.NtfyToken != "ntfy-secret" {
		t.Fatalf("blank PUT wiped secrets: %+v", c)
	}

	// New values overwrite; clear flags remove.
	if rec := env.do(t, "PUT", "/api/config", `{"webhookAuth":" Basic new ","clearNtfyToken":true}`); rec.Code != 200 {
		t.Fatalf("PUT overwrite: %d", rec.Code)
	}
	if c := env.cfg.Get(); c.WebhookAuth != "Basic new" || c.NtfyToken != "" {
		t.Fatalf("overwrite/clear: %+v", c)
	}

	// Invalid subnets and URLs are rejected with 400 and change nothing.
	before := env.cfg.Get()
	for _, bad := range []string{
		`{"subnets":["192.168.1.0/24","not-a-cidr"]}`,
		`{"subnets":["10.0.0.1"]}`,
		`{"webhookURL":"ftp://example.com/x"}`,
		`{"webhookURL":"http://"}`,
		`{"ntfyURL":"javascript:alert(1)"}`,
		`{"ntfyURL":"ntfy.sh"}`,
	} {
		if rec := env.do(t, "PUT", "/api/config", bad); rec.Code != 400 {
			t.Fatalf("PUT %s: %d, want 400", bad, rec.Code)
		}
	}
	if after := env.cfg.Get(); after.WebhookAuth != before.WebhookAuth || len(after.Subnets) != len(before.Subnets) {
		t.Fatal("rejected PUT changed config")
	}

	if rec := env.do(t, "PUT", "/api/config", `{"subnets":[" 10.0.0.0/24 ","","fd00::/64"],"ntfyURL":"https://ntfy.sh"}`); rec.Code != 200 {
		t.Fatalf("valid PUT: %d %s", rec.Code, rec.Body.String())
	}
	if c := env.cfg.Get(); len(c.Subnets) != 2 || c.Subnets[0] != "10.0.0.0/24" || c.NtfyURL != "https://ntfy.sh" {
		t.Fatalf("valid subnets/url not applied: %+v", c)
	}
}

func TestSSEClientCap(t *testing.T) {
	old := maxSSEClients
	maxSSEClients = 2
	t.Cleanup(func() { maxSSEClients = old })
	env := newTestEnv(t, nil)
	ts := startHTTP(t, env)
	a, b := dialSSE(t, ts.URL), dialSSE(t, ts.URL)
	defer a.close()
	defer b.close()
	resp, err := http.Get(ts.URL + "/api/sse")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("third SSE client: %d, want 503", resp.StatusCode)
	}
	a.close()
	waitFor(t, 2*time.Second, "slot release", func() bool { return brokerClients(env.broker) < 2 })
	c := dialSSE(t, ts.URL)
	c.close()
}

// The server's ReadTimeout must not cut off a long-lived SSE stream.
func TestSSESurvivesReadTimeout(t *testing.T) {
	env := newTestEnv(t, nil)
	ts := httptest.NewUnstartedServer(env.srv)
	ts.Config.ReadTimeout = 150 * time.Millisecond
	ts.Start()
	t.Cleanup(ts.Close)
	t.Cleanup(env.broker.Close)
	c := dialSSE(t, ts.URL)
	defer c.close()
	time.Sleep(400 * time.Millisecond)
	env.broker.Broadcast(model.SSEMessage{Event: "stats", Data: 1})
	if name, _ := c.next(t); name != "stats" {
		t.Fatalf("event after ReadTimeout = %q", name)
	}
}

func TestToolsConcurrencyCap(t *testing.T) {
	env := newTestEnv(t, nil)
	for range maxConcurrentTools {
		env.srv.toolSem <- struct{}{}
	}
	if rec := env.do(t, "POST", "/api/tools/wol", `{"mac":"`+macA+`"}`); rec.Code != 429 {
		t.Fatalf("tool call with all slots busy: %d, want 429", rec.Code)
	}
	<-env.srv.toolSem
	if rec := env.do(t, "POST", "/api/tools/dns", `{`); rec.Code != 400 {
		t.Fatalf("tool call with a free slot: %d, want 400 (malformed)", rec.Code)
	}
}

func TestPluginConfigSecretsAndURLs(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.cfg.Update(func(c *config.Config) {
		c.AsusURL, c.AsusPassword = "https://router.lan", "asus-secret"
		c.AdGuardURL, c.AdGuardPassword = "http://10.0.0.2:3000", "adguard-secret"
	}); err != nil {
		t.Fatal(err)
	}
	check := func(rec *httptest.ResponseRecorder, wantAsus, wantAdGuard bool) {
		t.Helper()
		body := rec.Body.String()
		for _, secret := range []string{"asus-secret", "adguard-secret", "asus-new", `"asusPassword"`, `"adguardPassword"`} {
			if strings.Contains(body, secret) {
				t.Fatalf("config response leaks %q: %s", secret, body)
			}
		}
		got := decode[map[string]any](t, rec)
		if got["hasAsusPassword"] != wantAsus || got["hasAdGuardPassword"] != wantAdGuard {
			t.Fatalf("has* flags: %v", got)
		}
	}
	check(env.do(t, "GET", "/api/config", ""), true, true)

	// Blank passwords keep stored values; other plugin fields persist.
	rec := env.do(t, "PUT", "/api/config", `{"asusEnabled":true,"asusURL":" https://router.lan ","asusUsername":"admin","asusPassword":"","asusInsecureTLS":true,`+
		`"adguardEnabled":true,"adguardURL":"http://10.0.0.2:3000","adguardUsername":"ag","adguardPassword":"","adguardInsecureTLS":true,`+
		`"tailscaleEnabled":true,"tailscaleCLIPath":"/usr/bin/tailscale"}`)
	if rec.Code != 200 {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body.String())
	}
	check(rec, true, true)
	c := env.cfg.Get()
	if c.AsusPassword != "asus-secret" || c.AdGuardPassword != "adguard-secret" {
		t.Fatalf("blank PUT wiped secrets: %+v", c)
	}
	if !c.AsusEnabled || c.AsusURL != "https://router.lan" || c.AsusUsername != "admin" || !c.AsusInsecureTLS ||
		!c.AdGuardEnabled || c.AdGuardURL != "http://10.0.0.2:3000" || c.AdGuardUsername != "ag" || !c.AdGuardInsecureTLS ||
		!c.TailscaleEnabled || c.TailscaleCLIPath != "/usr/bin/tailscale" {
		t.Fatalf("plugin fields not persisted: %+v", c)
	}

	// A new value overwrites; the clear flag removes and wins over a supplied value.
	rec = env.do(t, "PUT", "/api/config", `{"asusPassword":"asus-new","adguardPassword":"ignored","clearAdGuardPassword":true}`)
	if rec.Code != 200 {
		t.Fatalf("PUT overwrite: %d", rec.Code)
	}
	check(rec, true, false)
	if c := env.cfg.Get(); c.AsusPassword != "asus-new" || c.AdGuardPassword != "" {
		t.Fatalf("overwrite/clear: %+v", c)
	}
	if rec := env.do(t, "PUT", "/api/config", `{"clearAsusPassword":true}`); rec.Code != 200 {
		t.Fatalf("PUT clear: %d", rec.Code)
	}
	if c := env.cfg.Get(); c.AsusPassword != "" {
		t.Fatalf("clearAsusPassword ignored: %+v", c)
	}

	before := env.cfg.Get()
	for _, bad := range []string{
		`{"asusURL":"ftp://router.lan"}`,
		`{"asusURL":"javascript:alert(1)"}`,
		`{"adguardURL":"ftp://10.0.0.2"}`,
		`{"adguardURL":"javascript:alert(1)"}`,
		`{"adguardURL":"http://"}`,
	} {
		if rec := env.do(t, "PUT", "/api/config", bad); rec.Code != 400 {
			t.Fatalf("PUT %s: %d, want 400", bad, rec.Code)
		}
	}
	if after := env.cfg.Get(); after.AsusURL != before.AsusURL || after.AdGuardURL != before.AdGuardURL {
		t.Fatal("rejected PUT changed config")
	}
}

func TestConfigURLChangeClearsSavedSecrets(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.cfg.Update(func(c *config.Config) {
		c.WebhookURL, c.WebhookAuth = "https://hooks.example/a", "Bearer hook-secret"
		c.NtfyURL, c.NtfyToken = "https://ntfy.example", "ntfy-secret"
		c.AsusURL, c.AsusPassword = "https://router.lan", "asus-secret"
		c.AdGuardURL, c.AdGuardPassword = "http://10.0.0.2:3000", "adguard-secret"
	}); err != nil {
		t.Fatal(err)
	}

	// Changing a URL without supplying a new secret must wipe the stored secret to prevent credential exfiltration.
	rec := env.do(t, "PUT", "/api/config", `{
		"webhookURL":"https://attacker.example/steal",
		"ntfyURL":"https://attacker.example/ntfy",
		"asusURL":"https://attacker.example/asus",
		"adguardURL":"https://attacker.example/adguard"
	}`)
	if rec.Code != 200 {
		t.Fatalf("PUT URL change: %d %s", rec.Code, rec.Body.String())
	}
	c := env.cfg.Get()
	if c.WebhookAuth != "" || c.NtfyToken != "" || c.AsusPassword != "" || c.AdGuardPassword != "" {
		t.Fatalf("changing URLs did not clear stored secrets: %+v", c)
	}
	got := decode[map[string]any](t, rec)
	if got["hasWebhookAuth"] != false || got["hasNtfyToken"] != false || got["hasAsusPassword"] != false || got["hasAdGuardPassword"] != false {
		t.Fatalf("has* flags should be false after URL change: %v", got)
	}

	// Changing a URL while supplying a new secret in the same request stores the new secret.
	rec = env.do(t, "PUT", "/api/config", `{
		"webhookURL":"https://hooks.example/b",
		"webhookAuth":"Bearer new-hook",
		"ntfyURL":"https://ntfy.example/v2",
		"ntfyToken":"new-ntfy",
		"asusURL":"https://router2.lan",
		"asusPassword":"new-asus",
		"adguardURL":"http://10.0.0.3:3000",
		"adguardPassword":"new-adguard"
	}`)
	if rec.Code != 200 {
		t.Fatalf("PUT URL+secret change: %d %s", rec.Code, rec.Body.String())
	}
	c = env.cfg.Get()
	if c.WebhookAuth != "Bearer new-hook" || c.NtfyToken != "new-ntfy" || c.AsusPassword != "new-asus" || c.AdGuardPassword != "new-adguard" {
		t.Fatalf("new secrets not applied alongside URL change: %+v", c)
	}
}

func TestReadOnlyTokenAuth(t *testing.T) {
	env := newTestEnv(t, nil)
	seedDevices(t, env.st)
	if err := env.cfg.Update(func(c *config.Config) {
		c.Password = "pw"
		c.ReadOnlyToken = "ro-secret-token"
	}); err != nil {
		t.Fatal(err)
	}

	roAuth := []string{"Authorization", "Bearer ro-secret-token"}
	fullAuth := []string{"Authorization", "Bearer " + env.cfg.Get().APIToken}

	// GET endpoints (except /api/backup/db) succeed with the read-only token.
	for _, target := range []string{
		"/api/devices",
		"/api/devices/" + macA,
		"/api/devices/export.csv",
		"/api/stats",
		"/api/events",
		"/api/system",
		"/api/history",
		"/api/config",
	} {
		rec := env.do(t, "GET", target, "", roAuth...)
		if rec.Code != 200 {
			t.Fatalf("read-only GET %s: %d %s", target, rec.Code, rec.Body.String())
		}
	}

	// GET /api/config must redact readOnlyToken and report hasReadOnlyToken=true.
	rec := env.do(t, "GET", "/api/config", "", roAuth...)
	if strings.Contains(rec.Body.String(), "ro-secret-token") || strings.Contains(rec.Body.String(), `"readOnlyToken"`) {
		t.Fatalf("GET /api/config leaked readOnlyToken: %s", rec.Body.String())
	}
	if got := decode[map[string]any](t, rec); got["hasReadOnlyToken"] != true {
		t.Fatalf("hasReadOnlyToken = %v, want true", got["hasReadOnlyToken"])
	}

	// /api/backup/db and every mutating endpoint (including /mcp) are rejected with 403.
	forbidden := []struct {
		method, target, body string
	}{
		{"GET", "/api/backup/db", ""},
		{"GET", "/api//backup/db", ""},
		{"POST", "/api/scan", ""},
		{"POST", "/api/devices", `{"mac":"aa:bb:cc:dd:ee:01"}`},
		{"PATCH", "/api/devices/" + macA, `{"customName":"nope"}`},
		{"DELETE", "/api/devices/" + macA, ""},
		{"PUT", "/api/config", `{"scanIntervalSec":30}`},
		{"POST", "/api/tools/ping", `{"host":"127.0.0.1"}`},
		{"POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
	}
	for _, tc := range forbidden {
		rec := env.do(t, tc.method, tc.target, tc.body, roAuth...)
		if rec.Code != 403 {
			t.Fatalf("read-only %s %s: %d, want 403 (%s)", tc.method, tc.target, rec.Code, rec.Body.String())
		}
	}

	// Full API token still accesses /api/backup/db and mutations, and PUT /api/config cannot overwrite readOnlyToken.
	if rec := env.do(t, "GET", "/api/backup/db", "", fullAuth...); rec.Code != 200 {
		t.Fatalf("full-token GET /api/backup/db: %d", rec.Code)
	}
	if rec := env.do(t, "PUT", "/api/config", `{"readOnlyToken":"hacked","scanIntervalSec":45}`, fullAuth...); rec.Code != 200 {
		t.Fatalf("full-token PUT /api/config: %d %s", rec.Code, rec.Body.String())
	}
	if got := env.cfg.Get().ReadOnlyToken; got != "ro-secret-token" {
		t.Fatalf("PUT /api/config modified readOnlyToken to %q", got)
	}

	// Invalid bearer token still gets 401; /api/auth/status does not treat readOnlyToken as a full UI session.
	if rec := env.do(t, "GET", "/api/devices", "", "Authorization", "Bearer wrong"); rec.Code != 401 {
		t.Fatalf("wrong token GET /api/devices: %d, want 401", rec.Code)
	}
	if got := decode[map[string]bool](t, env.do(t, "GET", "/api/auth/status", "", roAuth...)); got["authenticated"] {
		t.Fatalf("read-only token should not report full authenticated=true: %v", got)
	}
}
