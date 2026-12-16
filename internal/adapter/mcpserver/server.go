// Package mcpserver exposes Synapse's agent tool catalog to external AI clients over the Model
// Context Protocol. It is a hand-rolled MCP core – JSON-RPC 2.0 over the
// Streamable-HTTP transport (a single POST endpoint) implementing initialize / tools/list /
// tools/call – so it needs no third-party SDK and is fully testable offline. (The SDK can be
// swapped in later behind the same Catalog seam.)
//
// Safety: the server is bearer-locked (role "mcp") and pinned to ONE engagement, so it can
// never reach another engagement's data (the catalog is engagement-locked per session and an
// engagement id is never accepted from the client). It dispatches through the SAME
// agenttools.Catalog the in-process orchestrator uses, so read tools return data and an
// execute proposal (start_recon) is returned as an approval-required envelope – the MCP path
// has no executor and no gate, so it can never RUN a tool (it can only read + propose). All
// dispatches are audited by the catalog under the agent id.
package mcpserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/agenttools"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// protocolVersion is the MCP revision this server speaks.
const protocolVersion = "2024-11-05"

// Server is an MCP endpoint over a fixed engagement.
type Server struct {
	catalog      *agenttools.Catalog
	engagementID shared.ID
	tenantID     shared.ID // the pinned engagement's recorded owner, bound to every dispatch
	sessionID    shared.ID // synthetic session id used for catalog dispatch + audit attribution
	token        string    // bearer token (role-locked "mcp"); never logged
	serverName   string
	version      string
	log          *slog.Logger
}

// Option configures a Server at construction.
type Option func(*Server)

// WithTenant binds every tool call to tenantID, the owner recorded on the pinned engagement.
// Tenant-scoped stores (PostgreSQL row-level security) read nothing without a bound tenant, so the
// composition root resolves the engagement's owner and passes it here. Without this option the
// server binds shared.DefaultTenant, the single-tenant default.
func WithTenant(tenantID shared.ID) Option {
	return func(s *Server) { s.tenantID = shared.TenantOrDefault(tenantID) }
}

// New validates dependencies and returns an MCP server bound to one engagement.
func New(catalog *agenttools.Catalog, engagementID shared.ID, token, version string, log *slog.Logger, opts ...Option) (*Server, error) {
	if catalog == nil {
		return nil, fmt.Errorf("%w: mcp server needs a catalog", shared.ErrValidation)
	}
	if engagementID == "" {
		return nil, fmt.Errorf("%w: mcp server needs an engagement id (SYNAPSE_MCP_ENGAGEMENT_ID)", shared.ErrValidation)
	}
	if token == "" {
		return nil, fmt.Errorf("%w: mcp server needs a bearer token (SYNAPSE_MCP_TOKEN)", shared.ErrValidation)
	}
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		catalog: catalog, engagementID: engagementID, tenantID: shared.DefaultTenant,
		sessionID: shared.ID("mcp-" + engagementID.String()),
		token:     token, serverName: "synapse-mcp", version: version, log: log,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// --- JSON-RPC 2.0 wire types ---

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"` // absent ⇒ notification
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// JSON-RPC error codes (subset).
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
)

// Handler returns the MCP HTTP handler. Bearer-token auth gates every request.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "synapse-mcp"})
	})
	mux.HandleFunc("POST /mcp", s.authed(s.handleRPC))
	return mux
}

// authed enforces the bearer token (constant-time) before the handler runs.
func (s *Server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		h := r.Header.Get("Authorization")
		tok := ""
		if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
			tok = strings.TrimSpace(h[len(prefix):])
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or invalid MCP token"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleRPC(w http.ResponseWriter, r *http.Request) {
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusOK, errResp(nil, codeParseError, "parse error"))
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeJSON(w, http.StatusOK, errResp(req.ID, codeInvalidRequest, "invalid JSON-RPC request"))
		return
	}
	// Notifications (no id) get no response body.
	if len(req.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		writeJSON(w, http.StatusOK, okResp(req.ID, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": s.serverName, "version": s.version},
		}))
	case "tools/list":
		writeJSON(w, http.StatusOK, okResp(req.ID, map[string]any{"tools": s.toolDescriptors()}))
	case "tools/call":
		s.handleToolCall(r.Context(), w, req)
	default:
		writeJSON(w, http.StatusOK, errResp(req.ID, codeMethodNotFound, "method not found: "+req.Method))
	}
}

// mcpTool is an MCP tool descriptor (name + JSON-Schema input).
type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

func (s *Server) toolDescriptors() []mcpTool {
	schemas := s.catalog.Tools()
	out := make([]mcpTool, 0, len(schemas))
	for _, t := range schemas {
		out = append(out, mcpTool{Name: t.Name, Description: t.Description, InputSchema: t.Parameters})
	}
	return out
}

func (s *Server) handleToolCall(ctx context.Context, w http.ResponseWriter, req rpcRequest) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
		writeJSON(w, http.StatusOK, errResp(req.ID, codeInvalidRequest, "tools/call needs a tool name"))
		return
	}
	sess := agent.Session{ID: s.sessionID, TenantID: s.tenantID, EngagementID: s.engagementID, InitiatedBy: "mcp"}
	res, err := s.catalog.Dispatch(shared.WithTenant(ctx, s.tenantID), sess, agent.ToolCall{ID: "mcp", Name: p.Name, Arguments: p.Arguments})
	if err != nil {
		// A tool/argument error is reported as an MCP tool error (isError), not a transport error.
		writeJSON(w, http.StatusOK, okResp(req.ID, toolResult(s.toolErrorText(p.Name, err), true)))
		return
	}
	var text string
	switch {
	case res.Proposal != nil:
		// An execute proposal is NOT run over MCP (no gate/executor here). Return the envelope so
		// the client sees the diff-before-run; execution requires the orchestrator + HITL.
		env, _ := json.Marshal(map[string]any{
			"proposal_requires_human_approval": true,
			"tool":                             res.Proposal.Tool,
			"action":                           res.Proposal.Action,
			"target":                           res.Proposal.Target.Value,
			"argv":                             res.Proposal.Argv,
			"risk":                             string(res.Proposal.Risk),
		})
		text = string(env)
	default:
		text = string(res.Data)
	}
	writeJSON(w, http.StatusOK, okResp(req.ID, toolResult(text, false)))
}

// unavailableText is the tool error for a read the backing store could not complete. It is fixed
// text, so a client can tell a failed read from a successful empty list (a normal result with a
// zero total) without seeing driver errors, hosts or SQL.
const unavailableText = "engagement data is temporarily unavailable: the read did not complete; retry later"

// outcomeUnknownText is the tool error for a proposal whose commit status is uncertain. The record
// may already be saved (for example when the audit write after the save failed), so a retry could
// create a second proposal with a new id. It is fixed text, like unavailableText.
const outcomeUnknownText = "the proposal outcome is unknown: it may have been recorded before the failure; check the engagement's proposals before submitting it again"

// toolErrorText returns the client-facing text for a failed dispatch. A partial write (a record
// saved before a follow-up such as its audit failed) always reports an unknown outcome, even when
// the follow-up error wraps a domain sentinel, because the client must not read it as a refusal
// and retry. Domain refusals (bad arguments, an unknown record, an out-of-scope request, a
// conflict) carry their own message. Anything else is an infrastructure failure, logged here. A
// read-only tool reports it as a read that did not complete and may be retried; any other tool
// reports an unknown outcome, because a proposal may have committed before the failure.
func (s *Server) toolErrorText(tool string, err error) string {
	var partial *ports.PartialWriteError
	if errors.As(err, &partial) {
		s.log.Error("mcp tool write outcome unknown", "tool", tool, "engagement", s.engagementID.String(), "err", err)
		return outcomeUnknownText
	}
	for _, domain := range []error{shared.ErrValidation, shared.ErrNotFound, shared.ErrForbidden, shared.ErrConflict} {
		if errors.Is(err, domain) {
			return err.Error()
		}
	}
	if agenttools.IsReadOnlyTool(tool) {
		s.log.Error("mcp tool read unavailable", "tool", tool, "engagement", s.engagementID.String(), "err", err)
		return unavailableText
	}
	s.log.Error("mcp tool write outcome unknown", "tool", tool, "engagement", s.engagementID.String(), "err", err)
	return outcomeUnknownText
}

// toolResult builds an MCP tools/call result (a single text content block).
func toolResult(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

func okResp(id json.RawMessage, result any) rpcResponse {
	return rpcResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func errResp(id json.RawMessage, code int, msg string) rpcResponse {
	return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
