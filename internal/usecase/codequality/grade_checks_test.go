package codequality

import (
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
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
			},
		},
		{
			name: "helper reports the structural check unavailable",
			opts: []Option{WithDuplication(fakeDup{}), WithStructuralAnalyzer(&qualityBackend{structural: ports.CodeAnalysisReport{Unavailable: true}}), WithBugs(ready)},
			want: []rating.Gap{
				{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{unavailable("structural", "backend_unavailable")}},
				{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{unavailable("structural", "backend_unavailable")}},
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
