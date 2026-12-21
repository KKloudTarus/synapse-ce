package projectanalysis

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
)

func TestRatingGapsQualifyTheGradeAndTheGate(t *testing.T) {
	unavailable := []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{
		{Check: "bugs", Status: rating.CheckUnavailable, Reason: "confined_tool_runner_unavailable"},
	}}}
	notRequested := []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{
		{Check: "bugs", Status: rating.CheckNotRequested},
	}}}
	coverageOnly := qualitygate.Gate{Name: "Coverage", Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricNewCritical, Op: qualitygate.OpLE, Threshold: 0}}}
	cases := []struct {
		name           string
		gaps           []rating.Gap
		gate           qualitygate.Gate
		wantPassed     bool
		wantIncomplete bool
	}{
		{name: "every check ran", wantPassed: true},
		{name: "unavailable check under a reliability condition", gaps: unavailable, wantIncomplete: true},
		{name: "unavailable check outside the gate's conditions", gaps: unavailable, gate: coverageOnly, wantPassed: true},
		{name: "unrequested check qualifies the grade only", gaps: notRequested, wantPassed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			analysis, err := Build(Input{
				ID: "a1", TenantID: "tenant", ProjectID: "project", ProjectKey: "demo", CreatedAt: time.Now(), LinesOfCode: 100,
				Gate: tc.gate, RatingGaps: tc.gaps,
			})
			if err != nil {
				t.Fatal(err)
			}
			if analysis.Gate.Passed != tc.wantPassed || analysis.Gate.Incomplete != tc.wantIncomplete {
				t.Fatalf("gate passed=%v incomplete=%v", analysis.Gate.Passed, analysis.Gate.Incomplete)
			}
			if analysis.Rating.Reliability != rating.GradeA {
				t.Fatalf("grade changed: %+v", analysis.Rating)
			}
			if analysis.Rating.Qualified(rating.Reliability) != (len(tc.gaps) == 0) {
				t.Fatalf("reliability gaps not carried: %+v", analysis.Rating.Gaps)
			}
			data, err := json.Marshal(analysis)
			if err != nil {
				t.Fatal(err)
			}
			var decoded Analysis
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Rating.Qualified(rating.Reliability) != analysis.Rating.Qualified(rating.Reliability) ||
				decoded.Rating.Unsupported(rating.Reliability) != analysis.Rating.Unsupported(rating.Reliability) {
				t.Fatalf("gaps lost across a store round trip: %+v", decoded.Rating.Gaps)
			}
		})
	}
}

func TestRatingGapsAreCopied(t *testing.T) {
	gaps := []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckFailed}}}}
	analysis, err := Build(Input{ID: "a1", TenantID: "tenant", ProjectID: "project", ProjectKey: "demo", CreatedAt: time.Now(), RatingGaps: gaps})
	if err != nil {
		t.Fatal(err)
	}
	gaps[0].Missing[0].Status = rating.CheckCompleted
	if analysis.Rating.Gaps[0].Missing[0].Status != rating.CheckFailed {
		t.Fatal("analysis shares the caller's gap slice")
	}
}
