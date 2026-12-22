package projectanalysis

import (
	"encoding/json"
	"reflect"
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
	failed := []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{
		{Check: "bugs", Status: rating.CheckFailed, Reason: "analysis_failed"},
	}}}
	structuralUnavailable := []rating.Gap{{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{
		{Check: "structural", Status: rating.CheckUnavailable, Reason: "backend_unavailable"},
	}}}
	newCritical := qualitygate.Gate{Name: "New critical", Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricNewCritical, Op: qualitygate.OpLE, Threshold: 0}}}
	newSecret := qualitygate.Gate{Name: "New secret", Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricNewSecret, Op: qualitygate.OpLE, Threshold: 0}}}
	duplicationUnavailable := []rating.Gap{{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{
		{Check: "duplication", Status: rating.CheckUnavailable, Reason: "backend_unavailable"},
	}}}
	securityOnly := qualitygate.Gate{Name: "Security", Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricSecurityRating, Op: qualitygate.OpLE, Threshold: 1}}}
	maintainabilityOnly := qualitygate.Gate{Name: "Maintainability", Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricMaintainability, Op: qualitygate.OpLE, Threshold: 1}}}
	cases := []struct {
		name           string
		gaps           []rating.Gap
		gate           qualitygate.Gate
		wantPassed     bool
		wantIncomplete bool
	}{
		{name: "every check ran", wantPassed: true},
		{name: "unavailable check under a reliability condition", gaps: unavailable, wantIncomplete: true},
		{name: "unavailable check outside the gate's conditions", gaps: unavailable, gate: newSecret, wantPassed: true},
		{name: "unavailable bug check under a finding count", gaps: unavailable, gate: newCritical, wantIncomplete: true},
		{name: "unrequested bug check under a finding count", gaps: notRequested, gate: newCritical, wantPassed: true},
		{name: "missing duplication walk under a finding count", gaps: duplicationUnavailable, gate: newCritical, wantPassed: true},
		{name: "unrequested check qualifies the grade only", gaps: notRequested, wantPassed: true},
		{name: "failed check under a reliability condition", gaps: failed, wantIncomplete: true},
		{name: "reliability gap under a security-only gate", gaps: unavailable, gate: securityOnly, wantPassed: true},
		{name: "structural gap under a maintainability condition", gaps: structuralUnavailable, gate: maintainabilityOnly, wantIncomplete: true},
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
			if !reflect.DeepEqual(analysis.Rating.Gaps, tc.gaps) {
				t.Fatalf("gaps not carried: %+v", analysis.Rating.Gaps)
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
