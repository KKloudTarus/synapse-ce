package projectanalysis

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/hotspot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestDisabledSecretAndMisconfigScannersGateConditions(t *testing.T) {
	secretOff := []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{
		{Check: "secret_scan", Status: rating.CheckUnavailable, Reason: "not_selected"},
	}}}
	misconfigOff := []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{
		{Check: "misconfig_scan", Status: rating.CheckUnavailable, Reason: "not_selected"},
	}}}
	bothOff := []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{
		{Check: "secret_scan", Status: rating.CheckUnavailable, Reason: "not_selected"},
		{Check: "misconfig_scan", Status: rating.CheckUnavailable, Reason: "not_selected"},
	}}}
	secretNotRequested := []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{
		{Check: "secret_scan", Status: rating.CheckNotRequested},
	}}}

	buildWith := func(t *testing.T, gate qualitygate.Gate, gaps []rating.Gap, findings []finding.Finding) Analysis {
		t.Helper()
		coupling, err := measure.NewCouplingReport(
			[]measure.CouplingModule{{ID: "go:main", Path: "src", Language: "go"}, {ID: "go:lib", Path: "lib", Language: "go"}},
			[]measure.CouplingEdge{{From: "go:main", To: "go:lib"}}, nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		summary, err := hotspot.NewSummary(0, 0)
		if err != nil {
			t.Fatal(err)
		}
		cov := &measure.CoverageReport{
			TotalLines:   10,
			CoveredLines: 10,
			Lines:        measure.LineCoverage{"src/main.go": {1: true}},
		}
		dup := &measure.DuplicationReport{TotalLines: 10, DuplicatedLines: 0}
		changes := []FileChange{{NewPath: "src/main.go", Status: FileStatusModified, Added: []LineRange{{Start: 1, End: 1}}}}
		analysis, err := Build(Input{
			ID: "a1", TenantID: "tenant", ProjectID: "project", ProjectKey: "demo",
			CreatedAt: time.Unix(1, 0), LinesOfCode: 100,
			Findings: findings, Gate: gate, Coverage: cov, Duplication: dup,
			Coupling: &coupling, Hotspots: summary, NewHotspots: summary,
			FileChanges: changes, RatingGaps: gaps,
		})
		if err != nil {
			t.Fatal(err)
		}
		return analysis
	}

	condFor := func(metric string) qualitygate.Gate {
		switch metric {
		case qualitygate.MetricCoveragePct, qualitygate.MetricNewCoverage,
			qualitygate.MetricSecurityHotspotsReviewed, qualitygate.MetricNewSecurityHotspotsReviewed:
			return qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: metric, Op: qualitygate.OpGE, Threshold: 0}}}
		case qualitygate.MetricSecurityRating, qualitygate.MetricReliability, qualitygate.MetricMaintainability:
			return qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: metric, Op: qualitygate.OpLE, Threshold: 1}}}
		default:
			return qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: metric, Op: qualitygate.OpLE, Threshold: 10}}}
		}
	}

	allMetrics := []string{
		qualitygate.MetricNewCritical,
		qualitygate.MetricNewHigh,
		qualitygate.MetricNewMedium,
		qualitygate.MetricNewSecret,
		qualitygate.MetricNewVulnerability,
		qualitygate.MetricNewIssues,
		qualitygate.MetricTotalCritical,
		qualitygate.MetricSecurityRating,
		qualitygate.MetricSecurityHotspotsReviewed,
		qualitygate.MetricNewSecurityHotspotsReviewed,
		qualitygate.MetricReliability,
		qualitygate.MetricMaintainability,
		qualitygate.MetricCoveragePct,
		qualitygate.MetricNewCoverage,
		qualitygate.MetricDuplicationPct,
		qualitygate.MetricNewDuplication,
		qualitygate.MetricMaxEfferentCoupling,
		qualitygate.MetricMaxInstability,
	}

	secretAffected := map[string]bool{
		qualitygate.MetricNewCritical:      true,
		qualitygate.MetricNewHigh:          true,
		qualitygate.MetricNewMedium:        true,
		qualitygate.MetricNewSecret:        true,
		qualitygate.MetricNewVulnerability: true,
		qualitygate.MetricNewIssues:        true,
		qualitygate.MetricTotalCritical:    true,
		qualitygate.MetricSecurityRating:   true,
	}
	misconfigAffected := map[string]bool{
		qualitygate.MetricNewCritical:                 true,
		qualitygate.MetricNewHigh:                     true,
		qualitygate.MetricNewMedium:                   true,
		qualitygate.MetricNewVulnerability:            true,
		qualitygate.MetricNewIssues:                   true,
		qualitygate.MetricTotalCritical:               true,
		qualitygate.MetricSecurityRating:              true,
		qualitygate.MetricSecurityHotspotsReviewed:    true,
		qualitygate.MetricNewSecurityHotspotsReviewed: true,
	}

	for _, metric := range allMetrics {
		gate := condFor(metric)
		if got := buildWith(t, gate, nil, nil).Gate; !got.Passed || got.Incomplete {
			t.Fatalf("all on %s: gate=%+v, want passed", metric, got)
		}
		if got := buildWith(t, gate, secretNotRequested, nil).Gate; !got.Passed || got.Incomplete {
			t.Errorf("not_requested %s: gate=%+v, want passed", metric, got)
		}
		if got := buildWith(t, gate, secretOff, nil).Gate; got.Incomplete != secretAffected[metric] || got.Passed == secretAffected[metric] {
			t.Errorf("secret_scan off on %s: gate=%+v, want incomplete=%v", metric, got, secretAffected[metric])
		}
		if got := buildWith(t, gate, misconfigOff, nil).Gate; got.Incomplete != misconfigAffected[metric] || got.Passed == misconfigAffected[metric] {
			t.Errorf("misconfig_scan off on %s: gate=%+v, want incomplete=%v", metric, got, misconfigAffected[metric])
		}
		wantBoth := secretAffected[metric] || misconfigAffected[metric]
		if got := buildWith(t, gate, bothOff, nil).Gate; got.Incomplete != wantBoth || got.Passed == wantBoth {
			t.Errorf("both off on %s: gate=%+v, want incomplete=%v", metric, got, wantBoth)
		}
	}

	// A finding that already breaks a condition still fails the gate rather than hiding behind incomplete.
	crit := []finding.Finding{{DedupKey: "sast:r:a.go:1", RuleKey: "r", Kind: finding.KindSAST, Severity: shared.SeverityCritical, Status: finding.StatusOpen}}
	for name, gaps := range map[string][]rating.Gap{"secret off": secretOff, "misconfig off": misconfigOff, "both off": bothOff} {
		got := buildWith(t, qualitygate.Default(), gaps, crit).Gate
		if got.Passed || got.Incomplete {
			t.Errorf("proven failure (%s): gate=%+v, want failed (not incomplete)", name, got)
		}
	}

	// Mixed-condition gate: passing unaffected condition + passing affected condition -> incomplete;
	// failing unaffected condition (coverage) + passing affected condition -> proven failure (not incomplete).
	mixedGate := qualitygate.Gate{Conditions: []qualitygate.Condition{
		{Metric: qualitygate.MetricCoveragePct, Op: qualitygate.OpGE, Threshold: 80},
		{Metric: qualitygate.MetricNewSecret, Op: qualitygate.OpLE, Threshold: 0},
	}}
	if got := buildWith(t, mixedGate, secretOff, nil).Gate; got.Passed || !got.Incomplete {
		t.Errorf("mixed gate with secret off and passing coverage: gate=%+v, want incomplete", got)
	}
	lowCov, err := Build(Input{
		ID: "a2", TenantID: "tenant", ProjectID: "project", ProjectKey: "demo",
		CreatedAt: time.Unix(1, 0), LinesOfCode: 100, Gate: mixedGate,
		Coverage: &measure.CoverageReport{TotalLines: 10, CoveredLines: 5}, RatingGaps: secretOff,
	})
	if err != nil {
		t.Fatal(err)
	}
	if lowCov.Gate.Passed || lowCov.Gate.Incomplete {
		t.Errorf("mixed gate with failing coverage and secret off: gate=%+v, want failed (not incomplete)", lowCov.Gate)
	}

	// Security hotspot check with secret_scan unavailable + structural not_requested must stay passed,
	// whereas secret_scan unavailable + structural unavailable must be incomplete.
	hotspotGate := qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricSecurityHotspotsReviewed, Op: qualitygate.OpGE, Threshold: 100}}}
	secretOffStructuralNotReq := []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{
		{Check: "secret_scan", Status: rating.CheckUnavailable, Reason: "not_selected"},
		{Check: "structural", Status: rating.CheckNotRequested},
	}}}
	if got := buildWith(t, hotspotGate, secretOffStructuralNotReq, nil).Gate; !got.Passed || got.Incomplete {
		t.Errorf("hotspot gate with secret off + structural not_requested: gate=%+v, want passed", got)
	}
	secretOffStructuralUnavail := []rating.Gap{
		{Dimension: rating.Security, Missing: []rating.CheckOutcome{{Check: "secret_scan", Status: rating.CheckUnavailable, Reason: "not_selected"}}},
		{Dimension: rating.Security, Missing: []rating.CheckOutcome{{Check: "structural", Status: rating.CheckUnavailable, Reason: "backend_unavailable"}}},
	}
	if got := buildWith(t, hotspotGate, secretOffStructuralUnavail, nil).Gate; got.Passed || !got.Incomplete {
		t.Errorf("hotspot gate with secret off + structural unavailable: gate=%+v, want incomplete", got)
	}
	failed := func(check string) []rating.Gap {
		return []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{
			{Check: check, Status: rating.CheckFailed, Reason: "analysis_failed"},
		}}}
	}
	for _, check := range []string{"misconfig_scan", "static_analysis"} {
		if got := buildWith(t, hotspotGate, failed(check), nil).Gate; got.Passed || !got.Incomplete {
			t.Errorf("hotspot gate with %s failed: gate=%+v, want incomplete", check, got)
		}
	}
	if got := buildWith(t, hotspotGate, failed("secret_scan"), nil).Gate; !got.Passed || got.Incomplete {
		t.Errorf("hotspot gate with secret_scan failed: gate=%+v, want passed", got)
	}
	secretCountGate := qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricNewSecret, Op: qualitygate.OpLE, Threshold: 0}}}
	if got := buildWith(t, secretCountGate, failed("secret_scan"), nil).Gate; got.Passed || !got.Incomplete {
		t.Errorf("new_secret gate with secret_scan failed: gate=%+v, want incomplete", got)
	}

	// JSON round-trip preserves disabled-scanner gaps and incomplete gate.
	built := buildWith(t, qualitygate.Default(), bothOff, nil)
	raw, err := json.Marshal(built)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Analysis
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Gate.Incomplete || decoded.Gate.Passed || !reflect.DeepEqual(decoded.Rating.Gaps, bothOff) {
		t.Fatalf("round-trip mismatch: gate=%+v gaps=%+v", decoded.Gate, decoded.Rating.Gaps)
	}
}

// Every metric that a secret or misconfig finding can change must withhold a pass when that scanner is off.
func TestEveryGateMetricASecretOrMisconfigFindingCanChangeNeedsThatScanner(t *testing.T) {
	build := func(findings []finding.Finding, hotspots int, gate qualitygate.Gate, gaps []rating.Gap) Analysis {
		t.Helper()
		summary, err := hotspot.NewSummary(hotspots, 0)
		if err != nil {
			t.Fatal(err)
		}
		analysis, err := Build(Input{
			ID: "a1", TenantID: "tenant", ProjectID: "project", LinesOfCode: 1,
			Findings: findings, Hotspots: summary, NewHotspots: summary, Gate: gate, RatingGaps: gaps,
		})
		if err != nil {
			t.Fatal(err)
		}
		return analysis
	}
	clean := build(nil, 0, qualitygate.Gate{}, nil).Measures

	cases := []struct {
		name           string
		kind           finding.Kind
		emitsHotspots  bool
		check          string
		wantMinMetrics int
	}{
		{name: "secret_scan", kind: finding.KindSecret, emitsHotspots: false, check: "secret_scan", wantMinMetrics: 8},
		{name: "misconfig_scan", kind: finding.KindMisconfig, emitsHotspots: true, check: "misconfig_scan", wantMinMetrics: 9},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			changed := map[string]bool{}
			compare := func(got qualitygate.Snapshot) {
				for metric, value := range got {
					if value != clean[metric] {
						changed[metric] = true
					}
				}
			}
			for _, severity := range []shared.Severity{shared.SeverityCritical, shared.SeverityHigh, shared.SeverityMedium} {
				compare(build([]finding.Finding{{DedupKey: "k", Kind: tc.kind, Severity: severity, Status: finding.StatusOpen}}, 0, qualitygate.Gate{}, nil).Measures)
			}
			if tc.emitsHotspots {
				compare(build(nil, 1, qualitygate.Gate{}, nil).Measures)
			}
			if len(changed) < tc.wantMinMetrics {
				t.Fatalf("%s findings changed only %d metrics: %v", tc.name, len(changed), changed)
			}
			gaps := []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{
				{Check: tc.check, Status: rating.CheckUnavailable, Reason: "not_selected"},
			}}}
			for metric := range changed {
				gate := qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: metric, Op: qualitygate.OpGE, Threshold: 0}}}
				if got := build(nil, 0, gate, nil).Gate; !got.Passed {
					t.Errorf("%s with all scanners on: %+v", metric, got)
				}
				if got := build(nil, 0, gate, gaps).Gate; got.Passed || !got.Incomplete {
					t.Errorf("%s with %s off: %+v, want incomplete", metric, tc.check, got)
				}
			}
		})
	}
}
