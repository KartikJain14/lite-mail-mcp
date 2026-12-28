package bridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const modernVersion = "2026-07-28"

var legacyVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcParams struct {
	Name            string                     `json:"name"`
	URI             string                     `json:"uri"`
	ProtocolVersion string                     `json:"protocolVersion"`
	Arguments       json.RawMessage            `json:"arguments"`
	RequestID       json.RawMessage            `json:"requestId"`
	Meta            map[string]json.RawMessage `json:"_meta"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   *rpcError       `json:"error,omitempty"`
	Result  any             `json:"result,omitempty"`
}

func rpcFail(w http.ResponseWriter, status int, id json.RawMessage, code int, message string, data any) {
	jsonResponse(w, status, rpcReply{JSONRPC: "2.0", ID: id, Error: &rpcError{code, message, data}})
}

func acceptsJSON(r *http.Request) bool {
	for _, value := range r.Header.Values("Accept") {
		for part := range strings.SplitSeq(value, ",") {
			mt, params, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err == nil && (mt == "application/json" || mt == "application/*" || mt == "*/*") {
				q, err := strconv.ParseFloat(params["q"], 64)
				if params["q"] == "" || err == nil && q > 0 {
					return true
				}
			}
		}
	}
	return len(r.Header.Values("Accept")) == 0
}

func rawObject(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '{'
}

func validID(id json.RawMessage) bool {
	return len(id) == 0 || id[0] == '"' || (id[0] == '-' || id[0] >= '0' && id[0] <= '9') && !bytes.ContainsAny(id, ".eE")
}

func headerName(h string) string {
	if strings.HasPrefix(h, "=?base64?") && strings.HasSuffix(h, "?=") {
		b, err := base64.StdEncoding.Strict().DecodeString(h[len("=?base64?") : len(h)-2])
		if err != nil || !utf8.Valid(b) {
			return ""
		}
		return string(b)
	}
	return h
}

func (a *app) mcp(w http.ResponseWriter, r *http.Request) {
	if origins := r.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || origins[0] != a.base) {
		http.Error(w, "Origin is not allowed.", 403)
		return
	}
	grantID, ok := a.bearer(w, r)
	if !ok {
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Use POST on this Streamable HTTP endpoint.", 405)
		return
	}
	if !contentType(r, "application/json") {
		http.Error(w, "Use Content-Type: application/json.", 415)
		return
	}
	if !acceptsJSON(r) {
		http.Error(w, "The response media type is application/json.", 406)
		return
	}
	select {
	case a.mcpSlots <- struct{}{}:
		defer func() { <-a.mcpSlots }()
	default:
		w.Header().Set("Retry-After", "2")
		http.Error(w, "The server is busy. Retry shortly.", 503)
		return
	}
	var l limits
	a.store.view(func(d database) { l = d.Limits })
	r.Body = http.MaxBytesReader(w, r.Body, int64(l.RequestMiB)<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var size *http.MaxBytesError
		if errors.As(err, &size) {
			http.Error(w, "The request exceeds the configured size limit.", 413)
		} else {
			http.Error(w, "Could not read the request body.", 400)
		}
		return
	}
	if !utf8.Valid(body) || !json.Valid(body) {
		rpcFail(w, 400, nil, -32700, "Parse error", nil)
		return
	}
	var req rpcRequest
	if !rawObject(bytes.TrimSpace(body)) || json.Unmarshal(body, &req) != nil || req.JSONRPC != "2.0" || req.Method == "" || !validID(req.ID) {
		rpcFail(w, 400, nil, -32600, "Invalid request", nil)
		return
	}
	var p rpcParams
	if len(req.Params) > 0 && (!rawObject(req.Params) || json.Unmarshal(req.Params, &p) != nil) {
		rpcFail(w, 400, req.ID, -32602, "Invalid params", nil)
		return
	}
	protocol := r.Header.Get("MCP-Protocol-Version")
	var bodyVersion string
	_ = json.Unmarshal(p.Meta["io.modelcontextprotocol/protocolVersion"], &bodyVersion)
	modern := protocol == modernVersion || bodyVersion != "" || protocol == "" && r.Header.Get("Mcp-Method") != ""
	if protocol != "" && protocol != modernVersion && !slices.Contains(legacyVersions, protocol) {
		if modern || r.Header.Get("Mcp-Method") != "" {
			rpcFail(w, 400, req.ID, -32022, "Unsupported protocol version", map[string]any{"supported": []string{modernVersion}, "requested": protocol})
		} else {
			rpcFail(w, 400, req.ID, -32600, "Unsupported MCP-Protocol-Version header", nil)
		}
		return
	}
	if modern {
		if protocol == "" || bodyVersion != protocol || r.Header.Get("Mcp-Method") != req.Method ||
			len(r.Header.Values("MCP-Protocol-Version")) != 1 || len(r.Header.Values("Mcp-Method")) != 1 {
			rpcFail(w, 400, req.ID, -32020, "MCP request headers do not match the message", nil)
			return
		}
		if protocol != modernVersion {
			rpcFail(w, 400, req.ID, -32022, "Unsupported protocol version", map[string]any{"supported": []string{modernVersion}, "requested": protocol})
			return
		}
		expected := ""
		switch req.Method {
		case "tools/call", "prompts/get":
			expected = p.Name
		case "resources/read":
			expected = p.URI
		}
		if (expected != "" || req.Method == "tools/call" || req.Method == "prompts/get" || req.Method == "resources/read") &&
			(expected == "" || len(r.Header.Values("Mcp-Name")) != 1 || headerName(r.Header.Get("Mcp-Name")) != expected) {
			rpcFail(w, 400, req.ID, -32020, "Mcp-Name is missing or does not match the message", nil)
			return
		}
		if !rawObject(p.Meta["io.modelcontextprotocol/clientCapabilities"]) {
			rpcFail(w, 400, req.ID, -32602, "Modern requests require client capabilities in params._meta", nil)
			return
		}
		w.Header().Set("MCP-Protocol-Version", modernVersion)
	}
	if len(req.ID) == 0 {
		switch req.Method {
		case "notifications/initialized":
			if !modern {
				w.WriteHeader(202)
				return
			}
		case "notifications/cancelled":
			if !modern {
				a.cancelMCP(grantID, p.RequestID)
				w.WriteHeader(202)
				return
			}
		}
		rpcFail(w, 400, nil, -32600, "Expected a JSON-RPC request ID", nil)
		return
	}
	capabilities := map[string]any{"tools": map[string]any{"listChanged": false}}
	identity := map[string]string{"name": "lite-mail-mcp", "title": "Lite Mail MCP", "version": version}
	result := map[string]any{}
	switch req.Method {
	case "server/discover":
		if !modern {
			rpcFail(w, 200, req.ID, -32601, "Method not found", nil)
			return
		}
		result["supportedVersions"] = []string{modernVersion}
		result["capabilities"] = capabilities
	case "initialize":
		if modern {
			rpcFail(w, 404, req.ID, -32601, "Method not found", nil)
			return
		}
		if p.ProtocolVersion == "" {
			rpcFail(w, 200, req.ID, -32602, "initialize requires protocolVersion", nil)
			return
		}
		chosen := p.ProtocolVersion
		if !slices.Contains(legacyVersions, chosen) {
			chosen = legacyVersions[0]
		}
		result = map[string]any{"protocolVersion": chosen, "capabilities": capabilities, "serverInfo": identity}
	case "ping":
	case "tools/list":
		result["tools"] = toolDefinitions(l)
	case "tools/call":
		if p.Name != "send_email" && p.Name != "send_batch_emails" && p.Name != "get_status" {
			rpcFail(w, 200, req.ID, -32602, "Unknown tool name", nil)
			return
		}
		ctx, cancel := a.toolContext(r, modern, grantID, req.ID)
		defer cancel()
		result = a.callTool(ctx, grantID, p, l)
	default:
		status := 200
		if modern {
			status = 404
		}
		rpcFail(w, status, req.ID, -32601, "Method not found", nil)
		return
	}
	if modern {
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{"io.modelcontextprotocol/serverInfo": identity}
	}
	jsonResponse(w, 200, rpcReply{JSONRPC: "2.0", ID: req.ID, Result: result})
}

func (a *app) toolContext(r *http.Request, modern bool, grantID string, id json.RawMessage) (context.Context, func()) {
	if modern {
		return context.WithTimeout(r.Context(), 75*time.Second)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 75*time.Second)
	key := grantID + string(id)
	a.controlsMu.Lock()
	if a.cancellations == nil {
		a.cancellations = map[string]context.CancelFunc{}
	}
	_, exists := a.cancellations[key]
	if !exists {
		a.cancellations[key] = cancel
	}
	a.controlsMu.Unlock()
	return ctx, func() {
		cancel()
		if !exists {
			a.controlsMu.Lock()
			delete(a.cancellations, key)
			a.controlsMu.Unlock()
		}
	}
}

func (a *app) cancelMCP(grantID string, id json.RawMessage) {
	a.controlsMu.Lock()
	cancel := a.cancellations[grantID+string(id)]
	a.controlsMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (a *app) callTool(ctx context.Context, grantID string, p rpcParams, l limits) map[string]any {
	if p.Name == "get_status" {
		if len(p.Arguments) > 0 && (!rawObject(p.Arguments) || strictJSON(bytes.NewReader(p.Arguments), &struct{}{}) != nil) {
			return map[string]any{
				"content": []map[string]string{{"type": "text", "text": "get_status accepts no arguments."}},
				"isError": true,
			}
		}
		result := a.mcpStatus(ctx)
		return toolResult(result, result.Status != "ok")
	}
	var data any
	var failed bool
	if p.Name == "send_email" {
		res := a.sendOne(ctx, grantID, p.Arguments, l)
		data, failed = res, res.Status != "accepted"
	} else {
		var batch struct {
			Messages []json.RawMessage `json:"messages"`
		}
		if !rawObject(p.Arguments) || strictJSON(bytes.NewReader(p.Arguments), &batch) != nil ||
			len(batch.Messages) == 0 || len(batch.Messages) > l.Batch {
			res := sendError("validation", "Provide a messages array with 1 to "+strconv.Itoa(l.Batch)+" independently specified emails.")
			return toolResult(map[string]any{"results": []sendResult{}, "error": res.Message}, true)
		}
		results := a.sendBatch(ctx, grantID, batch.Messages, l)
		successes := 0
		for _, v := range results {
			if v.Status == "accepted" || v.Status == "partial" {
				successes++
			}
		}
		data, failed = map[string]any{"results": results}, successes == 0
	}
	return toolResult(data, failed)
}

func toolResult(data any, failed bool) map[string]any {
	raw, _ := json.Marshal(data)
	return map[string]any{"content": []map[string]string{{"type": "text", "text": string(raw)}},
		"structuredContent": data, "isError": failed}
}

type schema map[string]any

func textSchema(description string) schema {
	return schema{"type": "string", "description": description}
}

func objectSchema(properties schema, required ...string) schema {
	return schema{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

func toolDefinitions(l limits) []map[string]any {
	arrayOfAddresses := schema{"type": "array", "items": textSchema("A mailbox address with an optional display name."), "maxItems": 100}
	attachmentItem := objectSchema(schema{
		"filename":       textSchema("Attachment filename, including extension."),
		"mime_type":      textSchema("MIME type, for example application/pdf."),
		"content_base64": textSchema("Standard padded base64 file contents. Pass an empty string for an empty file."),
	}, "filename", "mime_type", "content_base64")
	message := objectSchema(schema{
		"to": arrayOfAddresses, "cc": arrayOfAddresses, "bcc": arrayOfAddresses,
		"reply_to":        textSchema("An optional Reply-To mailbox."),
		"subject":         schema{"type": "string", "maxLength": 500, "description": "A single-line subject."},
		"text":            textSchema("Plain-text body. Supply text, html, or both."),
		"html":            textSchema("HTML body. Supply text too to include a plain-text alternative."),
		"attachments":     schema{"type": "array", "items": attachmentItem, "maxItems": 20},
		"idempotency_key": schema{"type": "string", "maxLength": 128, "description": "Set a unique key per intended send. Reuse that key for retries of the same message."},
	}, "subject")
	message["allOf"] = []schema{
		{"anyOf": []schema{{"required": []string{"to"}, "properties": schema{"to": schema{"minItems": 1}}},
			{"required": []string{"cc"}, "properties": schema{"cc": schema{"minItems": 1}}},
			{"required": []string{"bcc"}, "properties": schema{"bcc": schema{"minItems": 1}}}}},
		{"anyOf": []schema{{"required": []string{"text"}, "properties": schema{"text": schema{"minLength": 1}}},
			{"required": []string{"html"}, "properties": schema{"html": schema{"minLength": 1}}}}},
	}
	result := objectSchema(schema{
		"status": schema{"type": "string", "enum": []string{"accepted", "partial", "failed", "unknown"}},
		"stage":  schema{"type": "string"}, "smtp_code": schema{"type": "integer"}, "error": schema{"type": "string"},
		"message_id": schema{"type": "string"}, "accepted_recipients": schema{"type": "integer"},
		"rejected_recipients": schema{"type": "array", "items": objectSchema(schema{
			"field": schema{"type": "string"}, "index": schema{"type": "integer"}, "smtp_code": schema{"type": "integer"},
		}, "field", "index", "smtp_code")},
		"duplicate": schema{"type": "boolean"}, "retry_after_seconds": schema{"type": "integer"},
		"archive": objectSchema(schema{
			"status": schema{"type": "string"}, "folder": schema{"type": "string"},
			"uid": schema{"type": "integer"}, "stage": schema{"type": "string"},
		}, "status"),
	}, "status", "accepted_recipients")
	statusOutput := objectSchema(schema{
		"status":               schema{"type": "string", "enum": []string{"ok", "failed", "unconfigured"}},
		"configured_sender":    textSchema("The configured From address, or an empty string if unavailable."),
		"smtp_connected":       schema{"type": "boolean", "description": "SMTP accepted the connection and authenticated if configured."},
		"imap_connected":       schema{"type": "boolean", "description": "IMAP accepted the connection and authenticated."},
		"sent_archive_enabled": schema{"type": "boolean", "description": "The configuration enables Sent archiving."},
		"sent_folder":          textSchema("The configured or discovered Sent folder, or an empty string if unknown."),
		"checked_at":           schema{"type": "string", "format": "date-time"},
		"error":                textSchema("A sanitized explanation when the check fails."),
	}, "status", "configured_sender", "smtp_connected", "imap_connected", "sent_archive_enabled", "sent_folder", "checked_at")
	annotations := map[string]bool{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true}
	return []map[string]any{
		{"name": "get_status", "title": "Get mail connection status",
			"description": "Check the configured sender, SMTP and IMAP connections, and Sent folder without sending mail or returning mailbox contents.",
			"inputSchema": schema{"type": "object", "properties": schema{}, "additionalProperties": false}, "outputSchema": statusOutput,
			"annotations": map[string]bool{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true}},
		{"name": "send_email", "title": "Send email", "description": "Send one email immediately via the configured SMTP provider. Reports SMTP acceptance and Sent archive status separately. SMTP acceptance does not confirm inbox delivery.", "inputSchema": message, "outputSchema": result, "annotations": annotations},
		{"name": "send_batch_emails", "title": "Send a batch of emails", "description": "Send independent, personalized emails. Results are in input order. Review per-message status before retrying.", "inputSchema": objectSchema(schema{
			"messages": schema{"type": "array", "items": message, "minItems": 1, "maxItems": l.Batch},
		}, "messages"), "outputSchema": objectSchema(schema{"results": schema{"type": "array", "items": result}, "error": schema{"type": "string"}}, "results"), "annotations": annotations},
	}
}
