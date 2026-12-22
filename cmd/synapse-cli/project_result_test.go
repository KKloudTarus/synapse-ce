package main

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestProjectResultSaysWhatWasRecorded(t *testing.T) {
	scoped := []finding.Finding{{DedupKey: "changed"}}
	full := []finding.Finding{{DedupKey: "changed"}, {DedupKey: "backlog"}}
	res := &scauc.ScanResult{Findings: scoped, CodeQuality: &codequality.Report{
		Duplication: &measure.DuplicationReport{}, Findings: full,
		Rating: rating.Report{Gaps: []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckNotRequested}}}}},
	}}

	if got := projectResult(res, nil, false); len(got.Findings) != 1 || got.CodeQuality.Rating.ChangedLinesOnly() {
		t.Fatalf("an unscoped scan must be recorded as it is: %+v", got.CodeQuality.Rating)
	}
	if got := projectResult(res, full, false); len(got.Findings) != 2 || got.CodeQuality.Rating.ChangedLinesOnly() {
		t.Fatalf("a base the CLI found must not limit the recorded findings: %d", len(got.Findings))
	}
	got := projectResult(res, nil, true)
	if len(got.Findings) != 1 || !got.CodeQuality.Rating.ChangedLinesOnly() || len(got.CodeQuality.Rating.Gaps) != 2 || got.CodeQuality.Duplication == nil || got.CodeQuality.Findings != nil {
		t.Fatalf("an explicit --base must mark the result and keep the rest: %+v", got.CodeQuality)
	}
	if res.CodeQuality.Rating.ChangedLinesOnly() || len(res.Findings) != 1 || len(res.CodeQuality.Findings) != 2 {
		t.Fatal("the local result changed")
	}
	if got := projectResult(&scauc.ScanResult{}, nil, true); got.CodeQuality == nil || !got.CodeQuality.Rating.ChangedLinesOnly() {
		t.Fatal("a result without a code-quality report must still carry the mark")
	}
}
