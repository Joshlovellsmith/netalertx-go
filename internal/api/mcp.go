package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

type mcpObject = map[string]any

type mcpTool struct {
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	InputSchema  mcpObject `json:"inputSchema"`
	method, path string
}

func schema(props mcpObject, required ...string) mcpObject {
	v := mcpObject{"type": "object", "properties": props}
	if len(required) > 0 {
		v["required"] = required
	}
	return v
}

func toolCatalog() []mcpTool {
	str := mcpObject{"type": "string"}
	flag := mcpObject{"type": "boolean"}
	integer := mcpObject{"type": "integer"}
	fields := mcpObject{"customName": str, "owner": str, "type": str, "comments": str, "isFavorite": flag, "isArchived": flag, "isNew": flag, "alertDown": flag, "alertEvents": flag, "staticIP": flag}
	add := maps.Clone(fields)
	add["mac"], add["name"], add["lastIP"] = str, str, str
	update := maps.Clone(fields)
	update["mac"] = str
	host := schema(mcpObject{"host": str}, "host")
	mac := schema(mcpObject{"mac": str}, "mac")
	empty := schema(mcpObject{})
	return []mcpTool{
		{"list_devices", "List devices matching optional filters", schema(mcpObject{"q": str, "status": str, "favorite": flag, "archived": flag, "new": flag, "random": flag}), "GET", "/api/devices"},
		{"get_device", "Get a device by MAC", mac, "GET", "/api/devices/{mac}"},
		{"add_device", "Create or merge a device by MAC", schema(add, "mac"), "POST", "/api/devices"},
		{"update_device", "Change editable fields on a device", schema(update, "mac"), "PATCH", "/api/devices/{mac}"},
		{"bulk_update_devices", "Apply the same edit to multiple devices", schema(mcpObject{"macs": mcpObject{"type": "array", "items": str}, "update": schema(fields)}, "macs", "update"), "POST", "/api/devices/bulk"},
		{"list_events", "List recent device events", schema(mcpObject{"mac": str, "type": str, "limit": integer}), "GET", "/api/events"},
		{"get_stats", "Get dashboard statistics", empty, "GET", "/api/stats"},
		{"get_wan_status", "Read last WAN check", empty, "GET", "/api/wan"},
		{"trigger_scan", "Request a device discovery scan", empty, "POST", "/api/scan"},
		{"wake_on_lan", "Send a Wake-on-LAN packet", mac, "POST", "/api/tools/wol"},
		{"ping_host", "Check host reachability", host, "POST", "/api/tools/ping"},
		{"port_scan", "Check TCP ports on a host", schema(mcpObject{"host": str, "ports": mcpObject{"type": "array", "items": integer}}, "host"), "POST", "/api/tools/portscan"},
		{"dns_lookup", "Resolve a hostname or address", host, "POST", "/api/tools/dns"},
	}
}

var mcpTools = toolCatalog()

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	reply := func(result any) {
		writeJSON(w, 200, mcpObject{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	fail := func(code int, msg string) {
		writeJSON(w, 200, mcpObject{"jsonrpc": "2.0", "id": req.ID, "error": mcpObject{"code": code, "message": msg}})
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil || !json.Valid(raw) {
		fail(-32700, "Parse error")
		return
	}
	if json.Unmarshal(raw, &req) != nil || req.Version != "2.0" || req.Method == "" {
		fail(-32600, "Invalid Request")
		return
	}
	if req.ID == nil || req.Method == "notifications/initialized" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		reply(mcpObject{"protocolVersion": "2025-03-26", "capabilities": mcpObject{"tools": mcpObject{}}, "serverInfo": mcpObject{"name": "netalertx-go", "version": "1.0.0"}})
	case "tools/list":
		reply(mcpObject{"tools": mcpTools})
	case "tools/call":
		var call struct {
			Name      string    `json:"name"`
			Arguments mcpObject `json:"arguments"`
		}
		if json.Unmarshal(req.Params, &call) != nil || call.Name == "" {
			fail(-32602, "Invalid params")
			return
		}
		reply(s.callTool(r, call.Name, call.Arguments))
	default:
		fail(-32601, "Method not found")
	}
}

func toolResult(text string, failed bool) mcpObject {
	return mcpObject{"content": []mcpObject{{"type": "text", "text": text}}, "isError": failed}
}

// Route only catalog entries through the existing REST handlers so validation,
// scanner concurrency limits and response formats stay identical.
func (s *Server) callTool(r *http.Request, name string, args mcpObject) mcpObject {
	for _, tool := range mcpTools {
		if tool.Name != name {
			continue
		}
		path := tool.path
		if strings.Contains(path, "{mac}") {
			raw, _ := args["mac"].(string)
			mac := model.NormalizeMAC(raw)
			if mac == "" {
				return toolResult(`{"error":"invalid mac"}`, true)
			}
			path = strings.Replace(path, "{mac}", mac, 1)
			if update, ok := args["update"].(map[string]any); ok {
				args = update
			}
		}
		if tool.method == "GET" {
			q := url.Values{}
			for k, v := range args {
				q.Set(k, fmt.Sprint(v))
			}
			path += "?" + q.Encode()
		}
		body, err := json.Marshal(args)
		if err != nil {
			return toolResult(`{"error":"invalid arguments"}`, true)
		}
		req, err := http.NewRequestWithContext(r.Context(), tool.method, path, bytes.NewReader(body))
		if err != nil {
			return toolResult(`{"error":"invalid request"}`, true)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, req)
		return toolResult(strings.TrimSpace(rec.Body.String()), rec.Code >= 400)
	}
	return toolResult(`{"error":"unknown tool"}`, true)
}
