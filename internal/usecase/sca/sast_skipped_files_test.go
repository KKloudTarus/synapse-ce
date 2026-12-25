package sca

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestSASTSkippedFilesWarning(t *testing.T) {
	cases := []struct {
		name        string
		skipped     int
		wantWarning string
	}{
		{name: "none skipped", skipped: 0, wantWarning: ""},
		{name: "three skipped", skipped: 3, wantWarning: "static analysis skipped 3 vendored, minified or generated file(s)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
			svc.SetSASTAnalyzer(&reportingSAST{report: ports.SASTSourceReport{SkippedFiles: tc.skipped, SourceBudget: 64 << 20}})
			result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
			if err != nil {
				t.Fatal(err)
			}
			outcome, ok := result.engineOutcome("sast")
			if !ok || outcome.Coverage != scanrun.CoverageComplete {
				t.Fatalf("sast outcome %+v, want complete coverage", outcome)
			}
			if got := outcome.Counts[scanrun.MeasureFilesSkipped]; got != int64(tc.skipped) {
				t.Errorf("MeasureFilesSkipped = %d, want %d", got, tc.skipped)
			}
			if tc.wantWarning != "" {
				if !slices.Contains(result.SourceWarnings, tc.wantWarning) {
					t.Errorf("SourceWarnings = %q, want %q", result.SourceWarnings, tc.wantWarning)
				}
			} else if len(result.SourceWarnings) != 0 {
				t.Errorf("SourceWarnings = %q, want none", result.SourceWarnings)
			}
		})
	}
}
