package agenttools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// syntheticMarker is a benign stand-in for private text embedded in a link's userinfo. It is not a
// real credential; failures report only whether it appeared, never the rendered text.
const syntheticMarker = "synthetic-marker-7f3a"

const sastEnvelope = "AppSec validation envelope:\n- OWASP/CWE mapping: A01:2025 Broken Access Control / CWE-918\n- Source: HTTP query parameter\n- Sink/control: server-side outbound request sink\n- Dataflow confidence: propagated\n- Validation receipt: static-code-understanding / needs-runtime-proof\n- Counterevidence: none observed in bounded local context"

// findingTitleProjections runs every MCP tool that projects a finding title and returns the titles
// keyed by tool, plus the detail description.
func findingTitleProjections(t *testing.T, f finding.Finding) (map[string]string, string) {
	t.Helper()
	c, _ := newCatalog(t, []finding.Finding{f}, []evidence.Evidence{{ID: "e1", EngagementID: "eng-1", FindingID: f.ID, Kind: "sast_validation", Content: []byte("raw evidence"), CreatedBy: "system"}}, subfinder())
	call := func(name, args string) []byte {
		t.Helper()
		tc := agent.ToolCall{Name: name}
		if args != "" {
			tc.Arguments = json.RawMessage(args)
		}
		res, err := c.Dispatch(context.Background(), session(), tc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return res.Data
	}
	byID := `{"finding_id":"` + f.ID.String() + `"}`
	titles := map[string]string{}

	var list struct {
		Findings []findingView `json:"findings"`
	}
	if err := json.Unmarshal(call(ToolListFindings, ""), &list); err != nil || len(list.Findings) != 1 {
		t.Fatalf("list_findings payload: err=%v rows=%d", err, len(list.Findings))
	}
	titles[ToolListFindings] = list.Findings[0].Title

	var detail findingDetailView
	if err := json.Unmarshal(call(ToolGetFindingDetail, byID), &detail); err != nil {
		t.Fatalf("get_finding_detail payload: %v", err)
	}
	titles[ToolGetFindingDetail] = detail.Title

	var sast struct {
		Rows []sastValidationRow `json:"sast_validation"`
	}
	if err := json.Unmarshal(call(ToolListSASTValidation, ""), &sast); err != nil || len(sast.Rows) != 1 {
		t.Fatalf("list_sast_validation payload: err=%v rows=%d", err, len(sast.Rows))
	}
	titles[ToolListSASTValidation] = sast.Rows[0].Title

	var plan struct {
		Plan runtimeVerificationPlan `json:"runtime_verification_plan"`
	}
	if err := json.Unmarshal(call(ToolPlanRuntimeVerification, byID), &plan); err != nil {
		t.Fatalf("plan_runtime_verification payload: %v", err)
	}
	titles[ToolPlanRuntimeVerification] = plan.Plan.Title
	return titles, detail.Description
}

// TestFindingTitleProjectionsApplySharedRedaction covers the MCP list title, detail title and
// description, and the two SAST views that project the same title: each applies the shared
// redaction policy before serialization, keeps ordinary text, and leaves the stored finding as is.
func TestFindingTitleProjectionsApplySharedRedaction(t *testing.T) {
	for _, tc := range []struct {
		name      string
		title     string
		desc      string
		wantTitle string
		keep      []string // ordinary text the description must still carry
	}{
		{
			name:      "marker in a link is redacted in titles and description",
			title:     "SSRF via https://ops:" + syntheticMarker + "@internal.example/hook callback",
			desc:      sastEnvelope + "\n- Callback https://ops:" + syntheticMarker + "@internal.example/hook",
			wantTitle: "SSRF via https://***@internal.example/hook callback",
			keep:      []string{"Callback https://***@internal.example/hook", "server-side outbound request sink"},
		},
		{
			name:      "token-only userinfo is redacted",
			title:     "Webhook https://" + syntheticMarker + "@hooks.example/x leaks",
			desc:      sastEnvelope,
			wantTitle: "Webhook https://***@hooks.example/x leaks",
			keep:      []string{"server-side outbound request sink"},
		},
		{
			name:      "clean title keeps its content",
			title:     "SSRF in GET /proxy (see https://docs.example/ssrf)",
			desc:      sastEnvelope,
			wantTitle: "SSRF in GET /proxy (see https://docs.example/ssrf)",
			keep:      []string{"HTTP query parameter"},
		},
		{
			name:      "empty title stays empty",
			title:     "",
			desc:      sastEnvelope,
			wantTitle: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := finding.Finding{
				ID: "f-present", Title: tc.title, Description: tc.desc,
				Severity: shared.SeverityHigh, CWE: "CWE-918", Kind: finding.KindSAST, Status: finding.StatusOpen, Priority: 1, Confidence: "high",
			}
			stored := f
			titles, desc := findingTitleProjections(t, f)
			for tool, got := range titles {
				if strings.Contains(got, syntheticMarker) {
					t.Errorf("%s title retains the synthetic marker", tool)
				}
				if got != tc.wantTitle {
					t.Errorf("%s title differs from the expected redacted text (len %d, want len %d)", tool, len(got), len(tc.wantTitle))
				}
			}
			if strings.Contains(desc, syntheticMarker) {
				t.Error("detail description retains the synthetic marker")
			}
			for i, k := range tc.keep {
				if !strings.Contains(desc, k) {
					t.Errorf("detail description lost ordinary text #%d", i)
				}
			}
			if f.Title != stored.Title || f.Description != stored.Description {
				t.Error("projection modified the stored finding")
			}
		})
	}
}

// TestFindingTitleRedactionIsIdempotent applies the projection to its own output: a second pass must
// not accumulate placeholder text, so a title redacted at write time renders the same at read time.
func TestFindingTitleRedactionIsIdempotent(t *testing.T) {
	first, _ := findingTitleProjections(t, finding.Finding{
		ID: "f-idem", Title: "SSRF via https://ops:" + syntheticMarker + "@internal.example/hook", Description: sastEnvelope,
		Severity: shared.SeverityHigh, CWE: "CWE-918", Kind: finding.KindSAST, Status: finding.StatusOpen,
	})
	once := first[ToolListFindings]
	second, _ := findingTitleProjections(t, finding.Finding{
		ID: "f-idem", Title: once, Description: sastEnvelope,
		Severity: shared.SeverityHigh, CWE: "CWE-918", Kind: finding.KindSAST, Status: finding.StatusOpen,
	})
	for tool, got := range second {
		if got != once {
			t.Errorf("%s: a second redaction pass changed the title (len %d, want len %d)", tool, len(got), len(once))
		}
	}
}
