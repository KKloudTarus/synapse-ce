package main

import (
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/file"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/agenttools"
)

// A client must not read a DAST finding as confirmed when no stored proof supports it.
func TestCatalogListsReviewedDASTFindings(t *testing.T) {
	scan, err := finding.NewDAST("f1", "eng", finding.DASTInput{CWE: "CWE-79", Location: "https://app.test/", Rule: "xss", Source: "first_party", Fingerprint: "fp"}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	findings := memory.NewFindingRepository()
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	if err := findings.Upsert(ctx, []finding.Finding{scan}); err != nil {
		t.Fatal(err)
	}
	catalog, _, err := buildCatalog(findings, memory.NewEvidenceStore(), file.NewAuditLog(t.TempDir()+"/audit.log"), memory.NewJudgmentStore(), idgen.SystemClock{}, idgen.RandomID{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := catalog.Dispatch(ctx, agent.Session{ID: "s", TenantID: shared.DefaultTenant, EngagementID: "eng", InitiatedBy: "alice"}, agent.ToolCall{Name: agenttools.ToolListFindings})
	if err != nil || !strings.Contains(string(got.Data), "Proof not available: xss") || strings.Contains(string(got.Data), "Runtime-confirmed") {
		t.Errorf("list_findings = %s, %v", got.Data, err)
	}
}
