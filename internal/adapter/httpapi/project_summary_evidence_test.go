package httpapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	projectuc "github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
)

type portfolioEvidenceStub struct {
	projectService
	analysis projectanalysis.Analysis
	types    map[rule.Type]int
}

func (s portfolioEvidenceStub) ListSummaries(context.Context, shared.ID) ([]projectuc.ProjectSummary, error) {
	return []projectuc.ProjectSummary{{Project: &project.Project{}, LatestAnalysis: &s.analysis, IssueTypes: s.types}}, nil
}

func TestProjectSummaryUsesOverviewDecisionEvidence(t *testing.T) {
	a := projectanalysis.Analysis{
		Issues: projectanalysis.Counts{Total: 28, ByKind: map[string]int{"misconfig": 16, "reliability": 4, "quality": 8}},
		Gate:   qualitygate.Result{Incomplete: true},
		Rating: rating.Report{Security: rating.GradeA, Reliability: rating.GradeA, Maintainability: rating.GradeB,
			Gaps: []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckFailed}}}}},
	}
	rt := &Router{log: discardLog(), projects: portfolioEvidenceStub{analysis: a, types: map[rule.Type]int{rule.TypeVulnerability: 10, rule.TypeBug: 10, rule.TypeCodeSmell: 8}}}
	w := httptest.NewRecorder()
	rt.listProjects(w, httptest.NewRequest("GET", "/projects", nil))
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	var rows []struct {
		Latest struct {
			GateStatus    string            `json:"gate_status"`
			QualityCounts map[string]int    `json:"quality_counts"`
			Rating        map[string]string `json:"rating"`
		} `json:"latest_analysis"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Latest.GateStatus != "incomplete" || rows[0].Latest.Rating["reliability"] != "?" || rows[0].Latest.Rating["security"] != "A" || rows[0].Latest.Rating["maintainability"] != "B" {
		t.Fatalf("portfolio decision differs from Overview: %s", w.Body)
	}
	if got := rows[0].Latest.QualityCounts; len(got) != 3 || got["security"] != 10 || got["reliability"] != 10 || got["maintainability"] != 8 {
		t.Fatalf("quality counts = %v, want the stored issue types", got)
	}
}

func TestQualityCountsKeepMissingApartFromZero(t *testing.T) {
	if qualityCounts(nil) != nil {
		t.Fatal("missing counts must stay missing")
	}
	if got := qualityCounts(map[rule.Type]int{}); len(got) != 3 || got[rating.Security] != 0 {
		t.Fatalf("counts of an analysis without issues = %v, want three zeros", got)
	}
}
