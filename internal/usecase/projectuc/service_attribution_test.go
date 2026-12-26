package projectuc

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestRecordProjectAnalysisIssueAttribution(t *testing.T) {
	ctx := context.Background()
	projects := memory.NewProjectRepository()
	engagements := memory.NewEngagementRepository()
	analyses := memory.NewProjectAnalysisStore()
	svc := NewService(projects, engagements, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	svc.SetAnalysisStore(analyses)
	svc.SetRuleCatalog(projectRuleCatalog{rules: map[rule.Key]rule.Rule{
		"code-smell": {Key: "code-smell", Type: rule.TypeCodeSmell, Qualities: []rule.Quality{rule.QualityMaintainability}, RemediationEffort: 5},
	}})

	p, err := svc.Create(ctx, CreateInput{TenantID: "tenant", CreatedBy: "alice", Name: "Project", Key: "project", SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: "/repo"}})
	if err != nil {
		t.Fatal(err)
	}
	e, err := engagements.GetByProjectID(ctx, p.TenantID, p.ID)
	if err != nil {
		t.Fatal(err)
	}

	result := &scauc.ScanResult{
		CodeQuality: &codequality.Report{
			Inventory: measure.Inventory{
				Files: []measure.FileInventory{
					{Path: "src/main.go", Language: "go", CodeLines: 100},
				},
			},
			Findings: []finding.Finding{
				// Issue 1 in src/main.go
				{ID: "q1", DedupKey: "quality:code-smell:src/main.go:10", RuleKey: "code-smell", Kind: finding.KindQuality, Severity: shared.SeverityMedium, Status: finding.StatusOpen},
				// Issue 2 in src/main.go
				{ID: "q2", DedupKey: "quality:code-smell:src/main.go:20", RuleKey: "code-smell", Kind: finding.KindQuality, Severity: shared.SeverityMedium, Status: finding.StatusOpen},
				// Issue 3 malformed path fallback to root
				{ID: "q3", DedupKey: "quality:code-smell:unknown.go:10", RuleKey: "code-smell", Kind: finding.KindQuality, Severity: shared.SeverityMedium, Status: finding.StatusOpen},
			},
		},
	}

	if err := svc.RecordProjectAnalysis(ctx, e.ID, "job-1", time.Unix(1, 0), result); err != nil {
		t.Fatal(err)
	}

	list, _, err := analyses.List(ctx, p.TenantID, p.ID, "", 1, time.Time{}, "")
	if err != nil || len(list) != 1 {
		t.Fatalf("analysis=%+v err=%v", list, err)
	}
	analysis := list[0]
	snapshot := analysis.Snapshot

	if len(snapshot.Nodes) != 3 {
		t.Fatalf("expected 3 nodes (root, src, src/main.go), got %d", len(snapshot.Nodes))
	}

	var root, src, file *measure.Node
	for i := range snapshot.Nodes {
		n := &snapshot.Nodes[i]
		if n.Path == "" {
			root = n
		} else if n.Path == "src" {
			src = n
		} else if n.Path == "src/main.go" {
			file = n
		}
	}

	// 1. Root level rolls up all 3 issues (3 * 5 = 15 mins)
	if root.Counters.IssuesByType[string(rule.TypeCodeSmell)] != 3 {
		t.Errorf("root issues by type = %d, want 3", root.Counters.IssuesByType[string(rule.TypeCodeSmell)])
	}
	if root.Counters.RemediationEffortMinutes != 15 {
		t.Errorf("root remediation = %d, want 15", root.Counters.RemediationEffortMinutes)
	}
	// Root should have AttributionAvailable = false because one issue lacked a valid inventory path
	if root.AttributionAvailable {
		t.Errorf("root AttributionAvailable should be false")
	}

	// 2. Directory level rolls up 2 issues from file (2 * 5 = 10 mins)
	if src.Counters.IssuesByType[string(rule.TypeCodeSmell)] != 2 {
		t.Errorf("src issues by type = %d, want 2", src.Counters.IssuesByType[string(rule.TypeCodeSmell)])
	}
	if src.Counters.RemediationEffortMinutes != 10 {
		t.Errorf("src remediation = %d, want 10", src.Counters.RemediationEffortMinutes)
	}
	// Note: snapshot logic propagates AttributionAvailable=false to ALL nodes if one fails.
	if src.AttributionAvailable {
		t.Errorf("src AttributionAvailable should be false")
	}

	// 3. File level rolls up 2 issues (2 * 5 = 10 mins)
	if file.Counters.IssuesByType[string(rule.TypeCodeSmell)] != 2 {
		t.Errorf("file issues by type = %d, want 2", file.Counters.IssuesByType[string(rule.TypeCodeSmell)])
	}
	if file.Counters.RemediationEffortMinutes != 10 {
		t.Errorf("file remediation = %d, want 10", file.Counters.RemediationEffortMinutes)
	}
}

// The measures must agree with the issue summary of the same analysis, whichever finding list carries an issue.
func TestRecordProjectAnalysisMeasuresCountEachIssueOnce(t *testing.T) {
	at := func(key, ruleKey string, kind finding.Kind, severity shared.Severity, line int) finding.Finding {
		return finding.Finding{
			DedupKey: fmt.Sprintf("%s:src/main.go:%d", key, line), RuleKey: ruleKey, Kind: kind, Severity: severity, Status: finding.StatusOpen,
			SourceLocation: &finding.SourceLocation{File: "src/main.go", StartLine: line, EndLine: line},
		}
	}
	bug := at("cq:quality:bug", "bug", finding.KindQuality, shared.SeverityHigh, 10)
	sameRuleNextLine := at("cq:quality:bug", "bug", finding.KindQuality, shared.SeverityHigh, 11)
	smell := at("cq:quality:smell", "smell", finding.KindQuality, shared.SeverityLow, 10)
	hotspot := at("sast:hotspot", "hotspot", finding.KindSAST, shared.SeverityMedium, 12)
	issues := []finding.Finding{bug, sameRuleNextLine, smell}

	for _, tc := range []struct {
		name              string
		findings, quality []finding.Finding
	}{
		{"both lists", append([]finding.Finding{hotspot}, issues...), append([]finding.Finding{hotspot}, issues...)},
		{"scan findings only", append([]finding.Finding{hotspot}, issues...), nil},
		{"code-quality report only", []finding.Finding{hotspot}, issues},
		{"copies with different severities", append([]finding.Finding{hotspot}, issues...), []finding.Finding{at("cq:quality:bug", "bug", finding.KindQuality, shared.SeverityLow, 10)}},
		{"split between the lists", []finding.Finding{hotspot, bug, smell}, []finding.Finding{bug, sameRuleNextLine}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			engagements, analyses := memory.NewEngagementRepository(), memory.NewProjectAnalysisStore()
			svc := NewService(memory.NewProjectRepository(), engagements, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
			svc.SetAnalysisStore(analyses)
			svc.SetRuleCatalog(projectRuleCatalog{rules: map[rule.Key]rule.Rule{
				"bug":     {Key: "bug", Type: rule.TypeBug, Qualities: []rule.Quality{rule.QualityReliability}, RemediationEffort: 20},
				"smell":   {Key: "smell", Type: rule.TypeCodeSmell, Qualities: []rule.Quality{rule.QualityMaintainability}, RemediationEffort: 5},
				"hotspot": {Key: "hotspot", Type: rule.TypeSecurityHotspot, Qualities: []rule.Quality{rule.QualitySecurity}},
			}})
			p, err := svc.Create(ctx, CreateInput{TenantID: "tenant", CreatedBy: "alice", Name: "Project", Key: "project", SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: "/repo"}})
			if err != nil {
				t.Fatal(err)
			}
			e, err := engagements.GetByProjectID(ctx, p.TenantID, p.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.RecordProjectAnalysis(ctx, e.ID, "job-1", time.Unix(1, 0), &scauc.ScanResult{
				Findings: tc.findings,
				CodeQuality: &codequality.Report{
					Inventory: measure.Inventory{Files: []measure.FileInventory{{Path: "src/main.go", Language: "go", CodeLines: 100}}},
					Findings:  tc.quality,
				},
			}); err != nil {
				t.Fatal(err)
			}
			list, _, err := analyses.List(ctx, p.TenantID, p.ID, "", 1, time.Time{}, "")
			if err != nil || len(list) != 1 {
				t.Fatalf("analysis=%+v err=%v", list, err)
			}
			if got := list[0].Issues; got.Total != 3 || got.BySeverity["high"] != 2 || got.BySeverity["low"] != 1 {
				t.Fatalf("issue summary = %+v, want 2 high and 1 low", got)
			}
			if len(list[0].Snapshot.Nodes) != 3 {
				t.Fatalf("got %d nodes, want the project, src and src/main.go", len(list[0].Snapshot.Nodes))
			}
			for _, node := range list[0].Snapshot.Nodes {
				c := node.Counters
				wantType := map[string]int{"bug": 2, "code_smell": 1, "security_hotspot": 1}
				wantSeverity := map[string]int{"high": 2, "low": 1, "medium": 1} // the hotspot is the medium one
				if !maps.Equal(c.IssuesByType, wantType) || !maps.Equal(c.IssuesBySeverity, wantSeverity) || c.RemediationEffortMinutes != 45 {
					t.Errorf("%q measures: types %v, severities %v, effort %d; want %v, %v, 45", node.Path, c.IssuesByType, c.IssuesBySeverity, c.RemediationEffortMinutes, wantType, wantSeverity)
				}
			}
		})
	}
}
