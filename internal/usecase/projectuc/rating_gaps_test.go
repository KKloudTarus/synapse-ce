package projectuc

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// A code-quality engine the scan budget stopped or skipped ran no structural, bug or duplication check,
// so the analysis must not grade the Project as if those checks found nothing.
func TestRecordProjectAnalysisQualifiesGradesWhenCodeQualityMissedTheDeadline(t *testing.T) {
	unavailable := func(check string, reason scanrun.EngineReason) rating.CheckOutcome {
		return rating.CheckOutcome{Check: check, Status: rating.CheckUnavailable, Reason: string(reason)}
	}
	gapsFor := func(reason scanrun.EngineReason) []rating.Gap {
		return []rating.Gap{
			{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{unavailable("duplication", reason), unavailable("structural", reason)}},
			{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{unavailable("bugs", reason), unavailable("structural", reason)}},
			{Dimension: rating.Security, Missing: []rating.CheckOutcome{unavailable("structural", reason)}},
		}
	}
	cases := []struct {
		name           string
		outcome        scanrun.EngineOutcome
		report         *codequality.Report
		wantGaps       []rating.Gap
		wantIncomplete bool
	}{
		{
			name:           "engine timed out",
			outcome:        scanrun.EngineOutcome{Engine: "code_quality", Execution: scanrun.EngineTimedOut, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonDeadlineExceeded, Required: true},
			report:         &codequality.Report{},
			wantGaps:       gapsFor(scanrun.ReasonDeadlineExceeded),
			wantIncomplete: true,
		},
		{
			name:           "engine skipped after the budget expired",
			outcome:        scanrun.EngineOutcome{Engine: "code_quality", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageUnknown, Reason: scanrun.ReasonBudgetExhausted, Required: true},
			wantGaps:       gapsFor(scanrun.ReasonBudgetExhausted),
			wantIncomplete: true,
		},
		{
			name:    "engine completed",
			outcome: scanrun.EngineOutcome{Engine: "code_quality", Execution: scanrun.EngineCompleted, Coverage: scanrun.CoverageComplete, Required: true},
			report:  &codequality.Report{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			engagements := memory.NewEngagementRepository()
			analyses := memory.NewProjectAnalysisStore()
			svc := NewService(memory.NewProjectRepository(), engagements, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
			svc.SetAnalysisStore(analyses)
			svc.SetRuleCatalog(projectRuleCatalog{})
			p, err := svc.Create(ctx, CreateInput{TenantID: "tenant", CreatedBy: "alice", Name: "Project", Key: "project", SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: "/repo"}})
			if err != nil {
				t.Fatal(err)
			}
			e, err := engagements.GetByProjectID(ctx, p.TenantID, p.ID)
			if err != nil {
				t.Fatal(err)
			}
			result := &scauc.ScanResult{
				CodeQuality:    tc.report,
				EngineOutcomes: []scanrun.EngineOutcome{tc.outcome},
				Gate:           qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricReliability, Op: qualitygate.OpLE, Threshold: 1}}},
			}
			if err := svc.RecordProjectAnalysis(ctx, e.ID, "job-1", time.Unix(1, 0), result); err != nil {
				t.Fatal(err)
			}
			list, _, err := analyses.List(ctx, p.TenantID, p.ID, "", 1, time.Time{}, "")
			if err != nil || len(list) != 1 {
				t.Fatalf("analysis=%+v err=%v", list, err)
			}
			if !reflect.DeepEqual(list[0].Rating.Gaps, tc.wantGaps) {
				t.Fatalf("gaps = %+v, want %+v", list[0].Rating.Gaps, tc.wantGaps)
			}
			if gate := list[0].Gate; gate.Incomplete != tc.wantIncomplete || gate.Passed == tc.wantIncomplete {
				t.Fatalf("gate = %+v, want incomplete=%v", gate, tc.wantIncomplete)
			}
		})
	}
}
