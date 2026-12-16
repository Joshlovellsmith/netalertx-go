package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func TestMCPProtocol(t *testing.T) {
	e := newTestEnv(t, nil)
	rpc := func(method string, params any) json.RawMessage {
		t.Helper()
		body, err := json.Marshal(mcpObject{"jsonrpc": "2.0", "method": method, "id": "req", "params": params})
		if err != nil {
			t.Fatal(err)
		}
		rec := e.do(t, "POST", "/mcp", string(body))
		out := decode[struct {
			JSONRPC, ID string
			Result      json.RawMessage
		}](t, rec)
		if rec.Code != 200 || out.JSONRPC != "2.0" || out.ID != "req" || out.Result == nil {
			t.Fatal(rec.Body.String())
		}
		return out.Result
	}
	var init struct {
		ProtocolVersion string
		ServerInfo      struct{ Name, Version string }
		Capabilities    map[string]any
	}
	if err := json.Unmarshal(rpc("initialize", nil), &init); err != nil || init.ProtocolVersion != "2025-03-26" || init.ServerInfo.Name != "netalertx-go" || init.ServerInfo.Version != "1.0.0" || init.Capabilities["tools"] == nil {
		t.Fatal(init, err)
	}
	if rec := e.do(t, "POST", "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); rec.Code != 202 {
		t.Fatal(rec.Code)
	}
	var list struct{ Tools []mcpTool }
	if err := json.Unmarshal(rpc("tools/list", nil), &list); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range list.Tools {
		if tool.InputSchema["type"] != "object" || tool.InputSchema["properties"] == nil {
			t.Fatal(tool)
		}
		names[tool.Name] = true
	}
	for _, name := range []string{"list_devices", "get_device", "add_device", "update_device", "bulk_update_devices", "list_events", "get_stats", "get_wan_status", "trigger_scan", "wake_on_lan", "ping_host", "port_scan", "dns_lookup"} {
		if !names[name] {
			t.Error(name)
		}
	}
	call := func(name string, args mcpObject, wantError bool, dst any) {
		t.Helper()
		var result struct {
			IsError bool
			Content []struct{ Type, Text string }
		}
		err := json.Unmarshal(rpc("tools/call", mcpObject{"name": name, "arguments": args}), &result)
		if err != nil || result.IsError != wantError || len(result.Content) != 1 || result.Content[0].Type != "text" {
			t.Fatal(name, result, err)
		}
		if dst != nil {
			if err := json.Unmarshal([]byte(result.Content[0].Text), dst); err != nil {
				t.Fatal(name, err)
			}
		}
	}
	const mac = "aa:bb:cc:dd:ee:ff"
	var d model.Device
	call("add_device", mcpObject{"mac": "AA-BB-CC-DD-EE-FF", "name": "printer"}, false, &d)
	if d.MAC != mac || d.Name != "printer" {
		t.Fatal(d)
	}
	call("update_device", mcpObject{"mac": mac, "owner": "Alex"}, false, &d)
	if d.Owner != "Alex" {
		t.Fatal(d)
	}
	call("bulk_update_devices", mcpObject{"macs": []string{mac}, "update": mcpObject{"isFavorite": true}}, false, nil)
	var devices []model.Device
	call("list_devices", mcpObject{"favorite": true}, false, &devices)
	if len(devices) != 1 || devices[0].Owner != "Alex" || !devices[0].IsFavorite {
		t.Fatal(devices)
	}
	var stats model.DashboardStats
	call("get_stats", nil, false, &stats)
	if stats.Total != 1 || stats.Favorites != 1 {
		t.Fatal(stats)
	}
	call("get_device", mcpObject{"mac": "../config"}, true, nil)
	call("unknown", nil, true, nil)
}

func TestMCPAuth(t *testing.T) {
	e := newTestEnv(t, nil)
	withPassword(t, e, "secret")
	const body = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for _, method := range []string{"GET", "POST"} {
		if rec := e.do(t, method, "/mcp", body); rec.Code != http.StatusUnauthorized {
			t.Fatal(rec.Code)
		}
	}
	if rec := e.do(t, "POST", "/mcp", body, "Authorization", "Bearer "+e.cfg.Get().APIToken); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	cookie := loginCookie(t, e, "secret")
	if rec := e.do(t, "GET", "/mcp", "", "Cookie", cookie); rec.Code != 405 {
		t.Fatal(rec.Code)
	}
	if rec := e.do(t, "POST", "/mcp", body, "Cookie", cookie, "Origin", "https://unrelated.example"); rec.Code != 403 {
		t.Fatal(rec.Code)
	}
}
