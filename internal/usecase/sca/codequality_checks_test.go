package sca

import (
	"context"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestCodeQualityChecksMissing(t *testing.T) {
	gap := func(status rating.CheckStatus) rating.Report {
		return rating.Report{Gaps: []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: status}}}}}
	}
	cases := []struct {
		name string
		rep  rating.Report
		want bool
	}{
		{name: "no gaps", rep: rating.Report{}, want: false},
		{name: "not requested keeps coverage complete", rep: gap(rating.CheckNotRequested), want: false},
		{name: "unavailable lowers coverage", rep: gap(rating.CheckUnavailable), want: true},
		{name: "failed lowers coverage", rep: gap(rating.CheckFailed), want: true},
	}
	for _, tc := range cases {
		if got := codeQualityChecksMissing(tc.rep); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCodeQualityUnavailableCheckMakesSelectedEnginePartial(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	unavailable := rating.Report{Gaps: []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckUnavailable, Reason: "confined_tool_runner_unavailable"}}}}}
	svc.SetCodeQuality(&countingCodeQuality{report: codequality.Report{Rating: unavailable}})
	result, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	outcome, ok := result.engineOutcome("code_quality")
	if !ok || !outcome.Required || outcome.Coverage != scanrun.CoveragePartial || outcome.Reason != scanrun.ReasonUnavailable {
		t.Fatalf("code quality outcome=%+v", outcome)
	}
}

// The Project analysis reads these two outcomes to qualify the grades of a code-quality engine that ran
// none of its checks; keep their shape stable.
func TestCodeQualityDeadlineOutcomes(t *testing.T) {
	opts := ScanOptions{Mode: ScanModeFull, CodeQuality: true}
	t.Run("timed out", func(t *testing.T) {
		svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
		svc.SetCodeQuality(&countingCodeQuality{err: context.DeadlineExceeded})
		result, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, opts)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		outcome, _ := result.engineOutcome("code_quality")
		if outcome.Execution != scanrun.EngineTimedOut || outcome.Reason != scanrun.ReasonDeadlineExceeded || outcome.Coverage != scanrun.CoveragePartial {
			t.Fatalf("code quality outcome=%+v", outcome)
		}
	})
	t.Run("skipped", func(t *testing.T) {
		svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
		quality := &countingCodeQuality{}
		svc.SetSASTAnalyzer(&deadlineSAST{})
		svc.SetCodeQuality(quality)
		svc.timeout = scanBudgetForDeadlineTests
		result, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, opts)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		outcome, _ := result.engineOutcome("code_quality")
		if quality.calls != 0 || outcome.Execution != scanrun.EngineNotRun || outcome.Reason != scanrun.ReasonBudgetExhausted || outcome.Coverage == scanrun.CoverageComplete {
			t.Fatalf("calls=%d code quality outcome=%+v", quality.calls, outcome)
		}
	})
}
