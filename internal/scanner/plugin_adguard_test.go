package scanner

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func TestFetchAdGuardClients(t *testing.T) {
	for _, mode := range []string{"active", "disabled", "unauthorized", "failedClients"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user, password, ok := r.BasicAuth()
				if !ok || user != "admin" || password != "pass" || r.Method != "GET" {
					t.Error("bad request")
				}
				if mode == "unauthorized" {
					w.WriteHeader(401)
					return
				}
				switch r.URL.Path {
				case "/control/dhcp/status":
					if mode == "disabled" {
						w.Write([]byte(`{"enabled":false,"leases":[{"mac":"00:1a:2b:03:04:05"}]}`))
						return
					}
					w.Write([]byte(`{"enabled":true,"leases":[{"mac":"00:1A:2B:03:04:05","ip":"10.0.0.1","hostname":"old"}],"static_leases":[{"mac":"00:1a:2b:03:04:06","ip":"10.0.0.2","hostname":"Printer"}]}`))
				case "/control/clients":
					if mode == "failedClients" {
						w.WriteHeader(500)
						return
					}
					if mode == "disabled" {
						w.Write([]byte(`{"clients":[{"ids":["10.0.0.1"],"name":"Phone"}]}`))
						return
					}
					w.Write([]byte(`{"clients":[{"ids":["00:1a:2b:03:04:05","10.0.0.1"],"name":"Phone"},{"ids":["00:1a:2b:03:04:07","10.0.0.3"],"name":"TV"}],"auto_clients":[{"ip":"10.0.0.1","name":"unconfigured"},{"ip":"10.0.0.4","name":"Laptop"}]}`))
				default:
					t.Error(r.URL.Path)
				}
			}))
			defer srv.Close()
			obs, names, err := FetchAdGuardClients(t.Context(), config.Config{AdGuardURL: srv.URL, AdGuardUsername: "admin", AdGuardPassword: "pass"})
			if mode == "unauthorized" || mode == "failedClients" {
				if err == nil || len(obs) > 0 {
					t.Fatal(obs, err)
				}
				return
			}
			if err != nil || names["10.0.0.1"] != "Phone" {
				t.Fatal(names, err)
			}
			if mode == "disabled" {
				if len(obs) != 0 {
					t.Fatal(obs)
				}
				return
			}
			if len(obs) != 3 || obs[0].MAC != mac || obs[0].Hostname != "Phone" || obs[0].Interface != "adguard" || obs[0].Source != "adguard" || obs[1].Hostname != "Printer" || obs[2].Hostname != "TV" || names["10.0.0.4"] != "Laptop" {
				t.Fatal(obs, names)
			}
		})
	}
}

func TestPluginScanCoverage(t *testing.T) {
	var phase atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login.cgi":
			w.Write([]byte(`{"asus_token":"token"}`))
		case "/appGet.cgi":
			switch phase.Load() {
			case 0:
				w.Write([]byte(asusList))
			case 1:
				w.WriteHeader(503)
			default:
				w.Write([]byte(`{"get_clientlist":{}}`))
			}
		case "/control/dhcp/status":
			w.Write([]byte(`{"enabled":false}`))
		case "/control/clients":
			w.Write([]byte(`{"auto_clients":[{"ip":"10.1.2.3","name":"phone.local"}]}`))
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer srv.Close()
	mgr, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.Update(func(c *config.Config) {
		*c = config.Config{Interfaces: []string{"missing-interface"}, Subnets: []string{"192.168.1.0/24"}, OfflineGraceScans: 1, AsusEnabled: true, AsusURL: srv.URL, AdGuardEnabled: true, AdGuardURL: srv.URL}
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{devices: map[string]model.Device{}}
	engine := NewEngine(mgr, store, nil, nil, nil)
	for i, want := range []model.DeviceStatus{model.StatusOnline, model.StatusOnline, model.StatusOffline} {
		phase.Store(int32(i))
		if _, err := engine.TriggerScan(t.Context()); err != nil {
			t.Fatal(err)
		}
		d := store.devices[mac]
		if d.Status != want || d.Name != "Kitchen" || d.HostnameDNS != "phone.local" || d.Interface != "asuswrt" {
			t.Fatalf("phase %d: %+v", i, d)
		}
	}
}
