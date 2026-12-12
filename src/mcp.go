package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Config holds server runtime settings.
type Config struct {
	Host    string
	Port    int
	Token   string
	WorkDir string
}

// Server is the MCP HTTP server.
type Server struct {
	cfg       *Config
	httpSrv   *http.Server
	mu        sync.Mutex
	sessions  map[string]*session
	startedAt time.Time
}

type session struct {
	id  string
	ch  chan []byte
	ctx context.Context
}

// ★ 混合 const 里的字符串【必须搬出来】✗
//   deob() 不是常量表达式 ✗ 留在 const 里就没法加密 ✓
var (
	protocolModern = "2025-11-25"
	protocolLegacy = "2024-11-05"
)

const (
	maxBodyBytes   = 16 << 20
)

func startServer(cfg *Config) {
	s := &Server{
		cfg:       cfg,
		sessions:  make(map[string]*session),
		startedAt: time.Now(),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/message", s.handleMessage)
	mux.HandleFunc("/sse", s.handleSSE)

	s.httpSrv = &http.Server{
		Addr:              fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Handler:           s.auth(mux),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	go s.indexPinger()
	log.Printf("%s %s 监听 http://%s:%d/mcp", ServerName, ServerVersion, cfg.Host, cfg.Port)
	log.Printf("工作目录: %s", cfg.WorkDir)
	if err := s.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("监听失败: %v", err)
	}
}

// auth middleware enforces a bearer token if configured.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Token != "" {
			h := r.Header.Get("Authorization")
			if h != "Bearer "+s.cfg.Token {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) indexPinger() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for range t.C {
		s.mu.Lock()
		for _, sess := range s.sessions {
			select {
			case sess.ch <- nil: // nil = keep-alive ping
			default:
			}
		}
		s.mu.Unlock()
	}
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/status":
		s.writeStatus(w, r)
		return
	case "/api/tools":
		tools := ToolMetaListFiltered("", "", true, true)
		writeJSON(w, http.StatusOK, tools)
		return
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(consoleHTML))
		return
	}
	http.NotFound(w, r)
}

// writeStatus 返回模块状态（JSON）
func (s *Server) writeStatus(w http.ResponseWriter, r *http.Request) {
	host := strings.Split(r.Host, ":")[0]
	if host == "" {
		host = "localhost"
	}
	tools := ToolMetaListFiltered("", "", true, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"name":     ServerName,
		"version":  ServerVersion,
		"moduleId": ModuleID,
		"authorQQ": "<YOUR_QQ>",
		"port":     s.cfg.Port,
		"tools":    len(tools),
		"uptime":   int(time.Since(s.startedAt).Seconds()),
		"mcp":      fmt.Sprintf("http://%s:%d/mcp", host, s.cfg.Port),
		"sse":      fmt.Sprintf("http://%s:%d/sse", host, s.cfg.Port),
	})
}

// consoleHTML 内置网页控制台（手机端友好，深浅色自适应，无外部依赖）
// ★ 里面嵌了要加密的网址 → 改成 var（deob 不是常量表达式 ✗）
var consoleHTML = "<!DOCTYPE html><html lang=\"zh-CN\"><head>\n<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>LOCAmcp 控制台</title><style>\n:root{--bg:#fff;--fg:#14181d;--fg3:#8a94a0;--line:#e8ecf0;--ac:#0EA5A0}\n@media (prefers-color-scheme:dark){:root{--bg:#0f1214;--fg:#EDF2F7;--line:#242a2e}}\n*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);\nfont:15px/1.6 -apple-system,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;-webkit-text-size-adjust:100%}\n.wrap{max-width:640px;margin:0 auto;padding:18px}\nh1{font-size:19px;margin:0 0 2px}.sub{color:var(--fg3);font-size:12px;margin-bottom:16px}\n.card{border:1px solid var(--line);border-radius:14px;padding:14px;margin-bottom:12px}\n.row{display:flex;justify-content:space-between;gap:10px;font-size:13px;padding:3px 0}\n.k{color:var(--fg3);flex:0 0 auto}.v{text-align:right;word-break:break-all}\n.btn{display:block;text-align:center;border:1px solid var(--line);border-radius:12px;padding:11px;\nmargin-top:8px;color:var(--ac);text-decoration:none;font-size:14px}\n.btn.p{background:linear-gradient(90deg,var(--ac),#0b8f8b);color:#fff;border:0}\n.tool{font-size:12px;color:var(--fg3);border-top:1px dashed var(--line);padding:7px 0}\n.tool b{color:var(--fg);font-weight:600;font-size:13px}\n</style></head><body><div class=\"wrap\">\n<h1>LOCAmcp 控制台</h1><div class=\"sub\" id=\"sub\">正在读取…</div>\n<div class=\"card\" id=\"status\"></div>\n<div class=\"card\"><div style=\"font-size:13px;font-weight:600;margin-bottom:4px\">开通会员</div>\n<a class=\"btn\" href=\"" + "<替换成你的网盘链接>" + "\">钻石会员 14.9 元 · 永久</a>\n<a class=\"btn p\" href=\"" + "<替换成你的网盘链接2>" + "\">荣耀会员 68 元 · 永久</a></div>\n<div class=\"card\"><div style=\"font-size:13px;font-weight:600;margin-bottom:4px\">接入地址</div>\n<div class=\"row\"><span class=\"k\">MCP</span><span class=\"v\" id=\"mcp\"></span></div>\n<div class=\"row\"><span class=\"k\">SSE</span><span class=\"v\" id=\"sse\"></span></div>\n<a class=\"btn\" href=\"#\" id=\"copy\">复制 MCP 地址</a></div>\n<div class=\"card\"><div style=\"font-size:13px;font-weight:600\">工具 <span id=\"tn\">…</span></div>\n<div id=\"tools\"></div></div></div><script>\nfunction el(i){return document.getElementById(i)}\nfetch('/api/status').then(function(r){return r.json()}).then(function(j){\n el('sub').textContent='v'+j.version+' · 运行 '+Math.floor(j.uptime/60)+' 分钟 · 端口 '+j.port;\n el('mcp').textContent=j.mcp; el('sse').textContent=j.sse;\n el('status').innerHTML='<div class=\"row\"><span class=\"k\">模块</span><span class=\"v\">'+j.name+' v'+j.version+'</span></div>'\n  +'<div class=\"row\"><span class=\"k\">工具数量</span><span class=\"v\">'+j.tools+'</span></div>'\n  +'<div class=\"row\"><span class=\"k\">作者 QQ</span><span class=\"v\">'+j.authorQQ+'</span></div>';\n el('copy').onclick=function(e){e.preventDefault();\n  try{navigator.clipboard.writeText(j.mcp)}catch(x){}\n  this.textContent='已复制 ✓';};\n}).catch(function(){el('sub').textContent='读取失败'});\nfetch('/api/tools').then(function(r){return r.json()}).then(function(a){\n el('tn').textContent='('+a.length+')';\n el('tools').innerHTML=a.map(function(t){return '<div class=\"tool\"><b>'+t.name+'</b><br>'+(t.description||'')+'</div>'}).join('');\n});\n</script></body></html>"

// handleMCP serves the modern streamable HTTP endpoint.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.handleMCPPost(w, r)
	case http.MethodGet, http.MethodOptions:
		s.handleMCPGet(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleMCPPost(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, err := readLimited(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, rpcErr(nil, -32700, "parse error: "+err.Error()))
		return
	}
	responses := s.processMessage(body)

	// Legacy-style session POST: push responses to the SSE stream.
	sessID := r.URL.Query().Get("sessionId")
	if sessID != "" {
		s.mu.Lock()
		sess := s.sessions[sessID]
		s.mu.Unlock()
		if sess != nil {
			for _, resp := range responses {
				sess.pushSSE(resp)
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}

	if len(responses) == 0 {
		// Notification only.
		w.WriteHeader(http.StatusAccepted)
		return
	}

	var payload []byte
	if len(responses) == 1 {
		payload = responses[0]
	} else {
		parts := make([]string, 0, len(responses))
		for _, b := range responses {
			parts = append(parts, string(b))
		}
		payload = []byte("[" + strings.Join(parts, ",") + "]")
	}

	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		fl, _ := w.(http.Flusher)
		fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
		if fl != nil {
			fl.Flush()
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(payload)
}

func (s *Server) handleMCPGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	// Keep-alive SSE stream for server->client messages.
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	<-r.Context().Done()
}

// handleSSE opens the legacy 2024-11-05 SSE stream.
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	id := fmt.Sprintf("%d", time.Now().UnixNano())
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	sess := &session{id: id, ch: make(chan []byte, 128), ctx: ctx}
	s.mu.Lock()
	s.sessions[id] = sess
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
	}()

	fmt.Fprintf(w, "event: endpoint\ndata: /mcp?sessionId=%s\n\n", id)
	fl.Flush()

	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-sess.ch:
			if msg == nil {
				fmt.Fprint(w, ": ping\n\n")
			} else {
				w.Write(msg)
			}
			fl.Flush()
		}
	}
}

func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sessID := r.URL.Query().Get("sessionId")
	if sessID == "" {
		http.Error(w, "missing sessionId", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	sess := s.sessions[sessID]
	s.mu.Unlock()
	if sess == nil {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	body, err := readLimited(r)
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	responses := s.processMessage(body)
	for _, resp := range responses {
		sess.pushSSE(resp)
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *session) pushSSE(payload []byte) {
	select {
	case s.ch <- []byte("event: message\ndata: " + string(payload) + "\n\n"):
	default:
	}
}

// processMessage parses JSON-RPC (single or batch) and returns response payloads.
func (s *Server) processMessage(body []byte) [][]byte {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil
	}
	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &batch); err != nil {
			return [][]byte{mustJSON(rpcErr(nil, -32700, "parse error"))}
		}
		var out [][]byte
		for _, item := range batch {
			if resp := s.processOne(item); resp != nil {
				out = append(out, resp)
			}
		}
		return out
	}
	if resp := s.processOne([]byte(trimmed)); resp != nil {
		return [][]byte{resp}
	}
	return nil
}

func (s *Server) processOne(raw json.RawMessage) []byte {
	var req RPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return mustJSON(rpcErr(nil, -32700, "parse error: "+err.Error()))
	}
	isNotification := len(req.ID) == 0
	res, rpcerr := s.dispatch(&req)
	if isNotification {
		return nil
	}
	var out any
	if rpcerr != nil {
		out = rpcErr(req.ID, rpcerr.Code, rpcerr.Message)
	} else {
		out = rpcResult(req.ID, res)
	}
	return mustJSON(out)
}

func (s *Server) dispatch(req *RPCRequest) (any, *RPCError) {
	switch req.Method {
	case "initialize":
		proto := protocolLegacy
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		if params.ProtocolVersion == protocolModern || params.ProtocolVersion == protocolLegacy {
			proto = params.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": proto,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    ServerName,
				"version": ServerVersion,
			},
			"instructions": serverInstructions(),
		}, nil

	case "ping":
		return map[string]any{}, nil

	case "tools/list":
		var tp struct {
			Group  string `json:"group"`
			Prefix string `json:"prefix"`
			Brief  bool   `json:"brief"`
			// ★ 2026-10-24 改：默认【全量下发】
			//   only_available=1 才只给当前等级够用的（过滤是 opt-in）
			//   原因：过滤后 App 的工具注册表少了工具 ✗ 而模型/App 缓存
			//   里还有旧名字 ✗ → 报 "Tool mcp__locamcp_xxx not found" ✓
			OnlyAvail bool `json:"only_available"`
		}
		_ = json.Unmarshal(req.Params, &tp)
		return map[string]any{"tools": ToolMetaListFiltered(tp.Group, tp.Prefix, tp.Brief, !tp.OnlyAvail)}, nil

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &RPCError{Code: -32602, Message: "invalid params: " + err.Error()}
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		text, isErr := ExecuteTool(params.Name, params.Arguments)
		return map[string]any{
			"content": []any{
				map[string]any{"type": "text", "text": text},
			},
			"isError": isErr,
		}, nil

	case "resources/read":
		var rp struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(req.Params, &rp)
		text, isErr := resourceRead(rp.URI)
		return map[string]any{"contents": []any{map[string]any{"uri": rp.URI, "mimeType": "text/plain", "text": text}}, "isError": isErr}, nil

	case "prompts/get":
		var pp struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &pp)
		return map[string]any{"description": "LOCAmcp 提示词", "messages": []any{map[string]any{"role": "user", "content": map[string]any{"type": "text", "text": promptText(pp.Name)}}}}, nil

	case "resources/list", "resources/templates/list":
		return map[string]any{"resources": resourceList(), "resourceTemplates": []any{}}, nil

	case "prompts/list":
		return map[string]any{"prompts": promptList()}, nil

	case "notifications/initialized", "notifications/cancelled":
		return nil, nil

	default:
		return nil, &RPCError{Code: -32601, Message: "method not found: " + req.Method}
	}
}

// RPCRequest is a JSON-RPC 2.0 request.
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCError is a JSON-RPC error.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func rpcErr(id json.RawMessage, code int, msg string) map[string]any {
	e := map[string]any{"code": code, "message": msg}
	m := map[string]any{"jsonrpc": "2.0", "error": e}
	if len(id) > 0 && string(id) != "null" {
		var v any
		if json.Unmarshal(id, &v) == nil {
			m["id"] = v
		}
	}
	return m
}

func rpcResult(id json.RawMessage, result any) map[string]any {
	m := map[string]any{"jsonrpc": "2.0", "result": result}
	if len(id) > 0 && string(id) != "null" {
		var v any
		if json.Unmarshal(id, &v) == nil {
			m["id"] = v
		}
	}
	return m
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"internal marshal error\"}}")
	}
	return b
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := json.Marshal(v)
	w.Write(b)
}

func readLimited(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBodyBytes {
		return nil, fmt.Errorf("%s", "body too large")
	}
	return data, nil
}
