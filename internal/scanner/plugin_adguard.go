package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

type adGuardLease struct{ MAC, IP, Hostname string }
type adGuardClient struct {
	Name, IP string
	IDs      []string
}

func FetchAdGuardClients(ctx context.Context, cfg config.Config) ([]model.Observation, map[string]string, error) {
	client := pluginHTTPClient(cfg.AdGuardInsecureTLS)
	defer client.CloseIdleConnections()
	get := func(path string, dest any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.AdGuardURL, "/")+"/control/"+path, nil)
		if err != nil {
			return err
		}
		req.SetBasicAuth(cfg.AdGuardUsername, cfg.AdGuardPassword)
		body, _, err := pluginRequest(client, req)
		if err != nil {
			return err
		}
		return json.Unmarshal(body, dest)
	}
	var dhcp struct {
		Enabled *bool
		Leases  []adGuardLease
		Static  []adGuardLease `json:"static_leases"`
	}
	if err := get("dhcp/status", &dhcp); err != nil {
		return nil, nil, err
	}
	if dhcp.Enabled == nil {
		return nil, nil, errors.New("missing AdGuard DHCP status")
	}
	var clients struct {
		Clients []adGuardClient
		Auto    []adGuardClient `json:"auto_clients"`
	}
	if err := get("clients", &clients); err != nil {
		return nil, nil, err
	}
	if clients.Clients == nil && clients.Auto == nil {
		return nil, nil, errors.New("missing AdGuard client list")
	}
	now := time.Now()
	var out []model.Observation
	index := map[string]int{}
	names := map[string]string{}
	upsert := func(mac, ip, name string) {
		if mac == "" {
			return
		}
		i, ok := index[mac]
		if !ok {
			i = len(out)
			index[mac] = i
			out = append(out, model.Observation{MAC: mac, Interface: "adguard", Source: "adguard", SeenAt: now})
		}
		o := &out[i]
		if name != "" {
			o.Hostname = name
		}
		if addr, err := netip.ParseAddr(ip); err == nil {
			if addr.Is4() && o.IP == "" {
				o.IP = addr.String()
			}
			if addr.Is6() && o.IPv6 == "" {
				o.IPv6 = addr.String()
			}
		}
	}
	if *dhcp.Enabled {
		for _, l := range append(dhcp.Leases, dhcp.Static...) {
			upsert(model.NormalizeMAC(l.MAC), l.IP, l.Hostname)
		}
	}
	// Configured client names take precedence over auto-discovered names.
	for _, c := range append(clients.Auto, clients.Clients...) {
		var mac, ip4, ip6 string
		for _, id := range append(c.IDs, c.IP) {
			if ip, err := netip.ParseAddr(id); err == nil {
				if c.Name != "" {
					names[ip.String()] = c.Name
				}
				if ip.Is4() && ip4 == "" {
					ip4 = ip.String()
				}
				if ip.Is6() && ip6 == "" {
					ip6 = ip.String()
				}
			} else if mac == "" {
				mac = model.NormalizeMAC(id)
			}
		}
		if mac != "" {
			upsert(mac, ip4, c.Name)
			if ip6 != "" {
				upsert(mac, ip6, c.Name)
			}
			if c.Name != "" {
				o := out[index[mac]]
				for _, ip := range []string{o.IP, o.IPv6} {
					if ip != "" {
						names[ip] = c.Name
					}
				}
			}
		}
	}
	for i, o := range out {
		name := names[o.IP]
		if name == "" {
			name = names[o.IPv6]
		}
		if name != "" {
			out[i].Hostname = name
		}
	}
	return out, names, nil
}
