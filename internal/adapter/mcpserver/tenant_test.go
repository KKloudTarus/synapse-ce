package mcpserver_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/mcpserver"
	devidence "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	dfinding "github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/agenttools"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// tenantScopedStore mirrors a row-level-security store: a read without a bound tenant fails, and a
// read under a tenant sees only that tenant's rows. It records the tenant each read ran under.
type tenantScopedStore struct {
	mu       sync.Mutex
	findings map[shared.ID][]dfinding.Finding
	evidence map[shared.ID][]devidence.Evidence
	fail     error
	seen     []shared.ID
}

func (s *tenantScopedStore) tenant(ctx context.Context) (shared.ID, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	s.mu.Lock()
	s.seen = append(s.seen, tenantID)
	s.mu.Unlock()
	if s.fail != nil {
		return "", s.fail
	}
	if !ok {
		return "", fmt.Errorf("%w: tenant context is required", shared.ErrValidation)
	}
	return tenantID, nil
}

func (s *tenantScopedStore) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]dfinding.Finding, error) {
	tenantID, err := s.tenant(ctx)
	if err != nil {
		return nil, err
	}
	var out []dfinding.Finding
	for _, f := range s.findings[tenantID] {
		if f.EngagementID == engagementID {
			out = append(out, f)
		}
	}
	return out, nil
}

type tenantScopedEvidence struct{ store *tenantScopedStore }

func (e tenantScopedEvidence) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]devidence.Evidence, error) {
	tenantID, err := e.store.tenant(ctx)
	if err != nil {
		return nil, err
	}
	var out []devidence.Evidence
	for _, item := range e.store.evidence[tenantID] {
		if item.EngagementID == engagementID {
			out = append(out, item)
		}
	}
	return out, nil
}

func toolCall(name, args string) string {
	if args == "" {
		args = "{}"
	}
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
}

// toolText returns a tools/call result's text and isError flag.
func toolText(t *testing.T, out map[string]any) (string, bool) {
	t.Helper()
	res, ok := out["result"].(map[string]any)
	if !ok {
		t.Fatalf("no tools/call result: %v", out)
	}
	content, _ := res["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("content blocks = %d, want 1", len(content))
	}
	block, _ := content[0].(map[string]any)
	text, _ := block["text"].(string)
	isErr, _ := res["isError"].(bool)
	return text, isErr
}

func TestMCPToolCallsReadUnderTheEngagementOwner(t *testing.T) {
	const engagement = shared.ID("eng-owned")
	store := &tenantScopedStore{
		findings: map[shared.ID][]dfinding.Finding{
			"acme":               {{ID: "f-acme", EngagementID: engagement, Title: "acme finding", Severity: shared.SeverityHigh}},
			shared.DefaultTenant: {{ID: "f-default", EngagementID: engagement, Title: "default finding", Severity: shared.SeverityLow}},
		},
		evidence: map[shared.ID][]devidence.Evidence{
			"acme": {{ID: "ev-acme", EngagementID: engagement, Kind: "recon", Hash: "h1"}},
		},
	}
	for _, tc := range []struct {
		name        string
		opts        []mcpserver.Option
		wantTenant  shared.ID
		wantFinding string
		wantEvTotal string
	}{
		{"recorded owner is bound", []mcpserver.Option{mcpserver.WithTenant("acme")}, "acme", `"id":"f-acme"`, `"total":1`},
		{"no option binds the default tenant", nil, shared.DefaultTenant, `"id":"f-default"`, `"total":0`},
		{"empty owner binds the default tenant", []mcpserver.Option{mcpserver.WithTenant("")}, shared.DefaultTenant, `"id":"f-default"`, `"total":0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store.seen = nil
			cat, err := agenttools.New(store, tenantScopedEvidence{store}, nil, noAudit{}, idgen.SystemClock{}, idgen.RandomID{})
			if err != nil {
				t.Fatal(err)
			}
			srv, err := mcpserver.New(cat, engagement, "secret-token", "test", nil, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}
			h := srv.Handler()
			_, out := rpc(t, h, "secret-token", toolCall("list_findings", ""))
			text, isErr := toolText(t, out)
			if isErr || !strings.Contains(text, tc.wantFinding) {
				t.Fatalf("list_findings isError=%v text=%s, want %s", isErr, text, tc.wantFinding)
			}
			_, out = rpc(t, h, "secret-token", toolCall("list_evidence", ""))
			text, isErr = toolText(t, out)
			if isErr || !strings.Contains(text, tc.wantEvTotal) {
				t.Fatalf("list_evidence isError=%v text=%s, want %s", isErr, text, tc.wantEvTotal)
			}
			for _, got := range store.seen {
				if got != tc.wantTenant {
					t.Fatalf("a read ran under tenant %q, want %q (all reads: %v)", got, tc.wantTenant, store.seen)
				}
			}
			if len(store.seen) != 2 {
				t.Fatalf("reads = %d, want 2", len(store.seen))
			}
		})
	}
}

func TestMCPDistinguishesEmptyFromUnavailableReads(t *testing.T) {
	const engagement = shared.ID("eng-1")
	const leak = "10.9.8.7:5432"
	for _, tc := range []struct {
		name      string
		fail      error
		call      string
		wantErr   bool
		wantText  string
		forbidden []string
	}{
		{"empty engagement is a normal result", nil, toolCall("list_findings", ""), false, `"total":0`, nil},
		{"empty evidence is a normal result", nil, toolCall("list_evidence", ""), false, `"total":0`, nil},
		{
			"store failure is unavailable without internals",
			errors.New("rls: begin tx: dial tcp " + leak + ": connect: connection refused"),
			toolCall("list_findings", ""), true, "temporarily unavailable",
			[]string{leak, "dial", "rls", "connection refused"},
		},
		{
			"evidence store failure is unavailable without internals",
			errors.New("select evidence: pq: relation \"evidence\" does not exist"),
			toolCall("list_evidence", ""), true, "temporarily unavailable",
			[]string{"relation", "select evidence"},
		},
		{
			"domain refusal keeps its message",
			nil, toolCall("get_finding_detail", `{"finding_id":"  "}`), true, "finding_id is required", nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &tenantScopedStore{fail: tc.fail}
			cat, err := agenttools.New(store, tenantScopedEvidence{store}, nil, noAudit{}, idgen.SystemClock{}, idgen.RandomID{})
			if err != nil {
				t.Fatal(err)
			}
			srv, err := mcpserver.New(cat, engagement, "secret-token", "test", nil, mcpserver.WithTenant("acme"))
			if err != nil {
				t.Fatal(err)
			}
			_, out := rpc(t, srv.Handler(), "secret-token", tc.call)
			text, isErr := toolText(t, out)
			if isErr != tc.wantErr || !strings.Contains(text, tc.wantText) {
				t.Fatalf("isError=%v text=%q, want isError=%v containing %q", isErr, text, tc.wantErr, tc.wantText)
			}
			for _, f := range tc.forbidden {
				if strings.Contains(text, f) {
					t.Fatalf("tool error exposes %q: %q", f, text)
				}
			}
		})
	}
}

// scriptedProposer stands in for the analysis service and returns err from every Propose call.
type scriptedProposer struct {
	mu    sync.Mutex
	err   error
	calls int
}

func (p *scriptedProposer) Propose(_ context.Context, _ string, _ shared.ID, _ judgment.Capability, _ judgment.SubjectKind, _ shared.ID, _ judgment.Claim) (judgment.Judgment, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	return judgment.Judgment{}, p.err
}

// A proposal that may have committed must not be described as a read to retry, and must not be
// described as a refusal either: a retry could create a second judgment with a new id. The client
// gets a fixed outcome-unknown text, also when the post-save audit error wraps a domain sentinel.
// A refusal raised before anything is written keeps its own message.
func TestMCPWriteWithUncertainCommitReportsUnknownOutcome(t *testing.T) {
	const marker = "inert-private-marker-51c2"
	saved := shared.ID("judgment-1")
	for _, tc := range []struct {
		name      string
		err       error
		want      string
		forbidden []string
	}{
		{
			name:      "infrastructure error after the save",
			err:       &ports.PartialWriteError{Operation: "judgment proposal", IDs: []shared.ID{saved}, Err: errors.New("deliver judgment proposal audit: dial tcp 10.0.0.1:5432: connection reset by peer")},
			want:      "outcome is unknown",
			forbidden: []string{"retry later", "temporarily unavailable", "10.0.0.1", "dial tcp", "deliver judgment"},
		},
		{
			name:      "post-save audit error wrapping a conflict",
			err:       &ports.PartialWriteError{Operation: "judgment proposal", IDs: []shared.ID{saved}, Err: fmt.Errorf("deliver judgment proposal audit: %w", errors.Join(errors.New(marker), shared.ErrConflict))},
			want:      "outcome is unknown",
			forbidden: []string{marker, "conflict", "retry later", "deliver judgment"},
		},
		{
			name:      "post-save audit error wrapping a validation refusal",
			err:       &ports.PartialWriteError{Operation: "judgment proposal", IDs: []shared.ID{saved}, Err: fmt.Errorf("%w: %s", shared.ErrValidation, marker)},
			want:      "outcome is unknown",
			forbidden: []string{marker, "validation error"},
		},
		{
			name:      "unclassified error from a write",
			err:       errors.New("persist judgment proposal: dial tcp 10.0.0.1:5432: i/o timeout"),
			want:      "outcome is unknown",
			forbidden: []string{"10.0.0.1", "retry later"},
		},
		{
			name:      "refusal before any write",
			err:       fmt.Errorf("%w: proposer is required", shared.ErrValidation),
			want:      "validation error: proposer is required",
			forbidden: []string{"outcome is unknown"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &tenantScopedStore{}
			cat, err := agenttools.New(store, tenantScopedEvidence{store}, nil, noAudit{}, idgen.SystemClock{}, idgen.RandomID{})
			if err != nil {
				t.Fatal(err)
			}
			proposer := &scriptedProposer{err: tc.err}
			cat.EnableJudgments(proposer)
			srv, err := mcpserver.New(cat, "eng-1", "secret-token", "test", nil, mcpserver.WithTenant("acme"))
			if err != nil {
				t.Fatal(err)
			}
			args := `{"subject_id":"f-1","verdict":"refuted","driver":"input_sanitized","confidence":80}`
			_, out := rpc(t, srv.Handler(), "secret-token", toolCall("propose_critique", args))
			text, isErr := toolText(t, out)
			if !isErr || !strings.Contains(text, tc.want) {
				t.Fatalf("isError=%v text=%q, want a tool error containing %q", isErr, text, tc.want)
			}
			for _, forbidden := range tc.forbidden {
				if strings.Contains(text, forbidden) {
					t.Fatalf("tool error contains %q: %q", forbidden, text)
				}
			}
			if proposer.calls != 1 {
				t.Fatalf("proposer called %d times, want 1", proposer.calls)
			}
		})
	}
}
