package mcp

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/nas-guestbook/nas-guestbook/internal/capture"
	"github.com/nas-guestbook/nas-guestbook/internal/config"
	"github.com/nas-guestbook/nas-guestbook/internal/query"
)

// Server serves the read-only MCP endpoint.
type Server struct {
	Cfg     config.Config
	Queries *query.Queries
	Agg     *capture.Aggregator
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

// Minimal MCP Streamable HTTP server: read-only tools over the same queries
// as the web UI. Requires Authorization: Bearer <MCP_TOKEN>.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func rpcResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func rpcError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": msg}})
}

var mcpTools = []map[string]any{
	{"name": "overview", "description": "访客簿总览：指定天数内公网上传/下载、访客IP数、新IP、国家数、管理端口尝试",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"days":       map[string]any{"type": "integer", "description": "统计天数，1=今天", "default": 1},
			"include_qb": map[string]any{"type": "boolean", "default": false}}}},
	{"name": "top_countries", "description": "按访客IP数排的国家排行",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"days":       map[string]any{"type": "integer", "default": 7},
			"include_qb": map[string]any{"type": "boolean", "default": false},
			"limit":      map[string]any{"type": "integer", "default": 20}}}},
	{"name": "top_ips", "description": "访客IP排行，可按国家代码或类型(visitor/qb/outbound)过滤",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"days":         map[string]any{"type": "integer", "default": 7},
			"country_code": map[string]any{"type": "string"},
			"class":        map[string]any{"type": "string"},
			"limit":        map[string]any{"type": "integer", "default": 50}}}},
	{"name": "ip_history", "description": "单个IP的历史：归属地、总流量、访问过的端口、每日活跃",
		"inputSchema": map[string]any{"type": "object", "required": []string{"ip"}, "properties": map[string]any{
			"ip":   map[string]any{"type": "string"},
			"days": map[string]any{"type": "integer", "default": 365}}}},
	{"name": "visitors_by_service", "description": "按本地服务端口统计访客：哪个端口被多少IP访问、流量和连接尝试",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"days": map[string]any{"type": "integer", "default": 7}}}},
	{"name": "upload_daily", "description": "每日公网上传/下载总量",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"days": map[string]any{"type": "integer", "default": 30}}}},
	{"name": "current_connections", "description": "当前活跃连接（内存快照）",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
}

func (a *Server) Handler(w http.ResponseWriter, r *http.Request) {
	if a.Cfg.MCPToken == "" {
		http.Error(w, "MCP disabled: set MCP_TOKEN", http.StatusServiceUnavailable)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(token), []byte(a.Cfg.MCPToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		rpcError(w, nil, -32700, "parse error")
		return
	}
	switch req.Method {
	case "initialize":
		rpcResult(w, req.ID, map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "nas-guestbook", "version": "0.1.0"},
		})
	case "notifications/initialized", "notifications/cancelled":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		rpcResult(w, req.ID, map[string]any{})
	case "tools/list":
		rpcResult(w, req.ID, map[string]any{"tools": mcpTools})
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			rpcError(w, req.ID, -32602, "invalid params")
			return
		}
		result, err := a.callTool(params.Name, params.Arguments)
		if err != nil {
			rpcResult(w, req.ID, map[string]any{
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
				"isError": true})
			return
		}
		raw, _ := json.Marshal(result)
		rpcResult(w, req.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(raw)}}})
	default:
		rpcError(w, req.ID, -32601, "method not found: "+req.Method)
	}
}

func argInt(args map[string]any, key string, def int) int {
	if v, ok := args[key].(float64); ok && v > 0 {
		return int(v)
	}
	return def
}

func argBool(args map[string]any, key string) bool {
	v, _ := args[key].(bool)
	return v
}

func argStr(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return v
}

func (a *Server) callTool(name string, args map[string]any) (any, error) {
	switch name {
	case "overview":
		return a.Queries.Totals(argInt(args, "days", 1), argBool(args, "include_qb"), a.Cfg.MgmtPorts)
	case "top_countries":
		return a.Queries.Countries(argInt(args, "days", 7), argBool(args, "include_qb"), argInt(args, "limit", 20))
	case "top_ips":
		return a.Queries.IPs(argInt(args, "days", 7), "", argStr(args, "country_code"),
			argStr(args, "class"), argInt(args, "limit", 50))
	case "ip_history":
		ip := argStr(args, "ip")
		if ip == "" {
			return nil, fmt.Errorf("ip is required")
		}
		return a.Queries.IPDetail(ip, argInt(args, "days", 365))
	case "visitors_by_service":
		return a.Queries.Services(argInt(args, "days", 7), a.Cfg.KnownPorts())
	case "upload_daily":
		return a.Queries.UploadDaily(argInt(args, "days", 30))
	case "current_connections":
		return a.Agg.Current(), nil
	}
	return nil, fmt.Errorf("unknown tool: %s", name)
}
