package scanner

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func pluginHTTPClient(insecure bool) *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecure, //nolint:gosec // G402: user opted into self-signed router certificate
		}},
	}
}

func pluginRequest(client *http.Client, req *http.Request) ([]byte, []*http.Cookie, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("%s: HTTP %d", req.URL.Path, resp.StatusCode)
	}
	const limit = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > limit {
		return nil, nil, errors.New("plugin response exceeds 4 MiB")
	}
	return body, resp.Cookies(), nil
}

func FetchAsusClients(ctx context.Context, cfg config.Config) ([]model.Observation, error) {
	const agent = "asusrouter--DUTUtil-"
	client := pluginHTTPClient(cfg.AsusInsecureTLS)
	defer client.CloseIdleConnections()
	base := strings.TrimRight(cfg.AsusURL, "/")
	auth := base64.StdEncoding.EncodeToString([]byte(cfg.AsusUsername + ":" + cfg.AsusPassword))
	form := url.Values{"login_authorization": {auth}}
	login, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/login.cgi", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	login.Header.Set("User-Agent", agent)
	body, cookies, err := pluginRequest(client, login)
	if err != nil {
		return nil, err
	}
	var result struct {
		Token string `json:"asus_token"`
	}
	if json.Unmarshal(body, &result) != nil || result.Token == "" {
		result.Token = ""
		for _, c := range cookies {
			if c.Name == "asus_token" {
				result.Token = c.Value
				break
			}
		}
	}
	token := &http.Cookie{Name: "asus_token", Value: result.Token} //nolint:gosec // G124: outbound request cookie, never set on a browser
	if result.Token == "" || token.Valid() != nil {
		return nil, errors.New("missing or invalid Asus login token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/appGet.cgi?hook=get_clientlist()", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", agent)
	req.AddCookie(token)
	body, _, err = pluginRequest(client, req)
	if err != nil {
		return nil, err
	}
	return ParseAsusClientList(body, time.Now())
}

func ParseAsusClientList(raw []byte, now time.Time) ([]model.Observation, error) {
	var data struct {
		Clients map[string]json.RawMessage `json:"get_clientlist"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}
	if data.Clients == nil {
		return nil, errors.New("missing Asus client list")
	}
	var out []model.Observation
	for key, value := range data.Clients {
		if key == "maclist" || len(value) == 0 || value[0] != '{' {
			continue
		}
		var c struct{ MAC, IP, Name, NickName, Vendor, IsOnline string }
		if err := json.Unmarshal(value, &c); err != nil {
			return nil, err
		}
		if c.IsOnline != "1" {
			continue
		}
		mac := model.NormalizeMAC(c.MAC)
		if mac == "" {
			mac = model.NormalizeMAC(key)
		}
		if mac == "" {
			continue
		}
		var ip, ipv6 string
		if addr, err := netip.ParseAddr(strings.TrimSpace(c.IP)); err == nil {
			if addr.Is4() {
				ip = addr.String()
			} else if addr.Is6() {
				ipv6 = addr.String()
			}
		}
		if strings.TrimSpace(c.NickName) != "" {
			c.Name = c.NickName
		}
		if strings.EqualFold(strings.TrimSpace(c.Vendor), "unknown") {
			c.Vendor = ""
		}
		out = append(out, model.Observation{MAC: mac, IP: ip, IPv6: ipv6, Hostname: c.Name, Vendor: c.Vendor, Interface: "asuswrt", Source: "asuswrt", SeenAt: now})
	}
	return out, nil
}
