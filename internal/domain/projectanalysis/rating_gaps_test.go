package projectanalysis

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/hotspot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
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

// Whatever number a structural finding can change, a gate on that number cannot pass while the check is missing.
func TestEveryGateMetricAStructuralFindingCanChangeNeedsTheCheck(t *testing.T) {
	build := func(findings []finding.Finding, hotspots int, gate qualitygate.Gate, gaps []rating.Gap) Analysis {
		t.Helper()
		summary, err := hotspot.NewSummary(hotspots, 0)
		if err != nil {
			t.Fatal(err)
		}
		analysis, err := Build(Input{ID: "a1", TenantID: "tenant", ProjectID: "project", LinesOfCode: 1, Findings: findings, Hotspots: summary, NewHotspots: summary, Gate: gate, RatingGaps: gaps})
		if err != nil {
			t.Fatal(err)
		}
		return analysis
	}
	clean := build(nil, 0, qualitygate.Gate{}, nil).Measures
	changed := map[string]bool{}
	compare := func(got qualitygate.Snapshot) {
		for metric, value := range got {
			if value != clean[metric] {
				changed[metric] = true
			}
		}
	}
	for _, kind := range []finding.Kind{finding.KindQuality, finding.KindReliability, finding.KindSAST} {
		for _, severity := range []shared.Severity{shared.SeverityCritical, shared.SeverityHigh, shared.SeverityMedium} {
			compare(build([]finding.Finding{{DedupKey: "k", Kind: kind, Severity: severity, Status: finding.StatusOpen}}, 0, qualitygate.Gate{}, nil).Measures)
		}
	}
	compare(build(nil, 1, qualitygate.Gate{}, nil).Measures)
	if len(changed) < 11 {
		t.Fatalf("the findings changed only %v", changed)
	}
	outcomes := []rating.CheckOutcome{{Check: "duplication", Status: rating.CheckCompleted}, {Check: "bugs", Status: rating.CheckCompleted}, {Check: "structural", Status: rating.CheckUnavailable, Reason: "backend_unavailable"}}
	gaps := rating.Qualify(rating.Report{}, outcomes).Gaps
	for metric := range changed {
		gate := qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: metric, Op: qualitygate.OpGE, Threshold: 0}}}
		if got := build(nil, 0, gate, nil).Gate; !got.Passed {
			t.Errorf("%s with every check: %+v", metric, got)
		}
		if got := build(nil, 0, gate, gaps).Gate; got.Passed || !got.Incomplete {
			t.Errorf("%s without the structural check: %+v, want incomplete", metric, got)
		}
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

func TestAPushStoredBeforeChecksWereRecordedLackedTheNewChecks(t *testing.T) {
	missing := rating.Qualify(rating.Report{}, []rating.CheckOutcome{{Check: "duplication", Status: rating.CheckCompleted}}).Gaps
	checks := []string{"bugs", "structural"}
	for _, tc := range []struct {
		name           string
		previous       Analysis
		gaps           []rating.Gap
		added, dropped []string
	}{
		{name: "old push, then every check", previous: Analysis{Origin: OriginCI}, added: checks},
		{name: "old push, then the checks are still missing", previous: Analysis{Origin: OriginCI}, gaps: missing},
		{name: "old server scan does not say what ran", previous: Analysis{Origin: OriginServer}},
		{name: "recorded push with every check", previous: Analysis{Origin: OriginCI, ChecksRecorded: true}},
		{name: "recorded push with every check, then missing", previous: Analysis{Origin: OriginCI, ChecksRecorded: true}, gaps: missing, dropped: checks},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Build(Input{ID: "a2", TenantID: "tenant", ProjectID: "project", ProjectKey: "demo", CreatedAt: time.Now(), Origin: OriginCI, Previous: &tc.previous, RatingGaps: tc.gaps})
			if err != nil {
				t.Fatal(err)
			}
			if !got.ChecksRecorded || !reflect.DeepEqual(got.NewCode.AddedChecks, tc.added) || !reflect.DeepEqual(got.NewCode.DroppedChecks, tc.dropped) {
				t.Fatalf("recorded=%v added=%v dropped=%v, want %v and %v", got.ChecksRecorded, got.NewCode.AddedChecks, got.NewCode.DroppedChecks, tc.added, tc.dropped)
			}
		})
	}
}
