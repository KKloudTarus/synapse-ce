package codequality

import (
	"reflect"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestReportGradesNameTheChecksThatDidNotRun(t *testing.T) {
	unavailable := func(check, reason string) rating.CheckOutcome {
		return rating.CheckOutcome{Check: check, Status: rating.CheckUnavailable, Reason: reason}
	}
	notRequested := func(check string) rating.CheckOutcome {
		return rating.CheckOutcome{Check: check, Status: rating.CheckNotRequested}
	}
	ready := &qualityBackend{}
	cases := []struct {
		name string
		opts []Option
		want []rating.Gap
	}{
		{
			name: "every required check ran",
			opts: []Option{WithDuplication(fakeDup{}), WithStructuralAnalyzer(ready), WithBugs(ready), WithComplexityMetricsOnly(ready)},
		},
		{
			name: "complexity only, as the Project service ran before",
			opts: []Option{WithDuplication(fakeDup{}), WithComplexityMetricsOnly(ready)},
			want: []rating.Gap{
				{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{notRequested("structural")}},
				{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{notRequested("bugs"), notRequested("structural")}},
				{Dimension: rating.Security, Missing: []rating.CheckOutcome{notRequested("structural")}},
			},
		},
		{
			name: "deployment without a confined runner",
			opts: []Option{WithDuplication(fakeDup{}), WithASTChecksUnavailable(" confined_tool_runner_unavailable ")},
			want: []rating.Gap{
				{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{unavailable("structural", "confined_tool_runner_unavailable")}},
				{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{
					unavailable("bugs", "confined_tool_runner_unavailable"),
					unavailable("structural", "confined_tool_runner_unavailable"),
				}},
				{Dimension: rating.Security, Missing: []rating.CheckOutcome{unavailable("structural", "confined_tool_runner_unavailable")}},
			},
		},
		{
			name: "helper reports the structural check unavailable",
			opts: []Option{WithDuplication(fakeDup{}), WithStructuralAnalyzer(&qualityBackend{structural: ports.CodeAnalysisReport{Unavailable: true}}), WithBugs(ready)},
			want: []rating.Gap{
				{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{unavailable("structural", "backend_unavailable")}},
				{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{unavailable("structural", "backend_unavailable")}},
				{Dimension: rating.Security, Missing: []rating.CheckOutcome{unavailable("structural", "backend_unavailable")}},
			},
		},
		{
			name: "no duplication walk",
			opts: []Option{WithStructuralAnalyzer(ready), WithBugs(ready)},
			want: []rating.Gap{{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{notRequested("duplication")}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := New(fakeAnalyzer{}, tc.opts...).BuildReport(t.Context(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(rep.Rating.Gaps, tc.want) {
				t.Fatalf("gaps = %+v, want %+v", rep.Rating.Gaps, tc.want)
			}
		})
	}
}

// domainKind turns whatever a structural rule calls its class into one of these kinds, so a new rule cannot
// reach a grade that does not require the structural check.
func TestEveryGradeAStructuralFindingCanChangeRequiresTheCheck(t *testing.T) {
	grades := func(rep rating.Report) map[rating.Dimension]rating.Grade {
		return map[rating.Dimension]rating.Grade{rating.Security: rep.Security, rating.Reliability: rep.Reliability, rating.Maintainability: rep.Maintainability}
	}
	clean := grades(rating.Compute(nil, 1))
	for raw := range analyzerKinds {
		changed := 0
		for dim, grade := range grades(rating.Compute([]finding.Finding{{Kind: domainKind(raw), Severity: shared.SeverityCritical}}, 1)) {
			if grade == clean[dim] {
				continue
			}
			changed++
			if !slices.Contains(rating.RequiredChecks(dim), "structural") {
				t.Errorf("a structural finding of kind %q changes the %s grade, which does not require the structural check", raw, dim)
			}
		}
		if changed == 0 {
			t.Errorf("a critical finding of kind %q changes no grade", raw)
		}
	}
}

func TestFailedCheckQualifiesItsGradeAndKeepsOtherFindings(t *testing.T) {
	backend := &qualityBackend{bugErr: errFailedCheck}
	rep, err := New(unreadableAnalyzer{}, WithDuplication(fakeDup{}), WithStructuralAnalyzer(backend), WithBugs(backend)).BuildReport(t.Context(), t.TempDir())
	if err == nil {
		t.Fatal("a failed check must still be reported to the caller")
	}
	if byRule(rep.Findings, "reliability-empty-catch") == nil {
		t.Fatal("findings from checks that ran were dropped")
	}
	want := []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckFailed, Reason: "analysis_failed"}}}}
	if !reflect.DeepEqual(rep.Rating.Gaps, want) || !rep.Rating.Unsupported(rating.Reliability) || !rep.Rating.Qualified(rating.Maintainability) {
		t.Fatalf("gaps = %+v", rep.Rating.Gaps)
	}
}

type failedCheck struct{}

func (failedCheck) Error() string { return "check failed" }

var errFailedCheck = failedCheck{}
