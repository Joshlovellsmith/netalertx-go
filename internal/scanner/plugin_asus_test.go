package scanner

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

const asusList = `{"get_clientlist":{"maclist":[],"metadata":42,
 "00:1A:2B:03:04:05":{"name":"phone","nickName":"Kitchen","ip":"10.1.2.3","vendor":"Example","isOnline":"1"},
 "device":{"mac":"00:1a:2b:03:04:06","ip":"10.1.2.4","name":"Laptop","vendor":"unknown","isOnline":"1"},
 "00:1a:2b:03:04:07":{"ip":"10.1.2.5","isOnline":"0"},
 "00:1a:2b:03:04:08":{},
 "00:1a:2b:03:04:09":{"ip":"10.1.2.6","name":"CachedClient"}}}`

func TestParseAsusClientList(t *testing.T) {
	now := time.Now()
	obs, err := ParseAsusClientList([]byte(asusList), now)
	if err != nil || len(obs) != 2 {
		t.Fatal(obs, err)
	}
	byMAC := map[string]model.Observation{}
	for _, o := range obs {
		byMAC[o.MAC] = o
	}
	want := model.Observation{MAC: mac, IP: "10.1.2.3", Hostname: "Kitchen", Vendor: "Example", Interface: "asuswrt", Source: "asuswrt", SeenAt: now}
	laptop := byMAC["00:1a:2b:03:04:06"]
	if byMAC[mac] != want || laptop.Hostname != "Laptop" || laptop.Vendor != "" {
		t.Fatal(obs)
	}
	if _, ok := byMAC["00:1a:2b:03:04:09"]; ok {
		t.Fatal("included cached entry without isOnline=1")
	}
	obsOfflineIP, err := ParseAsusClientList([]byte(`{"get_clientlist":{"00:1a:2b:03:04:0a":{"ip":"offline","name":"NoLease","isOnline":"1"}}}`), now)
	if err != nil || len(obsOfflineIP) != 1 || obsOfflineIP[0].IP != "" {
		t.Fatalf("expected non-IP 'offline' to be cleared, got %+v err=%v", obsOfflineIP, err)
	}
	if _, err := ParseAsusClientList([]byte(`{"error_status":"1"}`), now); err == nil {
		t.Fatal("accepted error payload")
	}
}

func TestFetchAsusClients(t *testing.T) {
	for _, mode := range []string{"json", "cookie", "unauthorized", "redirect", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.UserAgent() != "asusrouter--DUTUtil-" {
					t.Error(r.UserAgent())
				}
				switch r.URL.Path {
				case "/login.cgi":
					if r.Method != "POST" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.FormValue("login_authorization") != base64.StdEncoding.EncodeToString([]byte("u:?>")) {
						t.Error("bad login")
					}
					switch mode {
					case "unauthorized":
						w.WriteHeader(401)
					case "redirect":
						http.Redirect(w, r, "/other", http.StatusFound)
					case "cookie":
						w.Header().Set("Set-Cookie", "asus_token=secret; Path=/")
					default:
						w.Write([]byte(`{"asus_token":"secret"}`))
					}
				case "/appGet.cgi":
					if r.Method != "GET" || r.URL.Query().Get("hook") != "get_clientlist()" || r.Header.Get("Cookie") != "asus_token=secret" {
						t.Error("bad client request")
					}
					if mode == "unavailable" {
						w.WriteHeader(503)
						return
					}
					w.Write([]byte(asusList))
				default:
					t.Error(r.URL.Path)
				}
			}))
			defer srv.Close()
			obs, err := FetchAsusClients(t.Context(), config.Config{AsusURL: srv.URL + "/", AsusUsername: "u", AsusPassword: "?>"})
			if mode == "json" || mode == "cookie" {
				if err != nil || len(obs) != 2 {
					t.Fatal(obs, err)
				}
			} else if err == nil {
				t.Fatal("accepted failed request")
			}
		})
	}
}
