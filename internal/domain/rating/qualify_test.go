package rating

import (
	"reflect"
	"testing"
)

func TestQualifyRecordsGradesWithoutRequiredChecks(t *testing.T) {
	done := func(check string) CheckOutcome { return CheckOutcome{Check: check, Status: CheckCompleted} }
	notRequested := func(check string) CheckOutcome { return CheckOutcome{Check: check, Status: CheckNotRequested} }
	cases := []struct {
		name        string
		outcomes    []CheckOutcome
		want        []Gap
		unsupported map[Dimension]bool
	}{
		{
			name:     "every required check ran",
			outcomes: []CheckOutcome{done("duplication"), done("structural"), done("bugs")},
		},
		{
			name:     "complexity only, as the old Project service ran",
			outcomes: []CheckOutcome{done("duplication"), {Check: "complexity", Status: CheckCompleted}},
			want: []Gap{
				{Dimension: Maintainability, Missing: []CheckOutcome{notRequested("structural")}},
				{Dimension: Reliability, Missing: []CheckOutcome{notRequested("bugs"), notRequested("structural")}},
				{Dimension: Security, Missing: []CheckOutcome{notRequested("structural")}},
			},
		},
		{
			name: "unavailable runner",
			outcomes: []CheckOutcome{
				done("duplication"),
				{Check: "structural", Status: CheckUnavailable, Reason: "confined_tool_runner_unavailable"},
				{Check: "bugs", Status: CheckUnavailable, Reason: "confined_tool_runner_unavailable"},
			},
			want: []Gap{
				{Dimension: Maintainability, Missing: []CheckOutcome{{Check: "structural", Status: CheckUnavailable, Reason: "confined_tool_runner_unavailable"}}},
				{Dimension: Reliability, Missing: []CheckOutcome{
					{Check: "bugs", Status: CheckUnavailable, Reason: "confined_tool_runner_unavailable"},
					{Check: "structural", Status: CheckUnavailable, Reason: "confined_tool_runner_unavailable"},
				}},
				{Dimension: Security, Missing: []CheckOutcome{{Check: "structural", Status: CheckUnavailable, Reason: "confined_tool_runner_unavailable"}}},
			},
			unsupported: map[Dimension]bool{Maintainability: true, Reliability: true, Security: true},
		},
		{
			name:        "failed bug check leaves maintainability qualified",
			outcomes:    []CheckOutcome{done("duplication"), done("structural"), {Check: "bugs", Status: CheckFailed, Reason: "analysis_failed"}},
			want:        []Gap{{Dimension: Reliability, Missing: []CheckOutcome{{Check: "bugs", Status: CheckFailed, Reason: "analysis_failed"}}}},
			unsupported: map[Dimension]bool{Reliability: true},
		},
		{
			name: "scan budget stopped every check",
			outcomes: []CheckOutcome{
				{Check: "duplication", Status: CheckUnavailable, Reason: "deadline_exceeded"},
				{Check: "structural", Status: CheckUnavailable, Reason: "deadline_exceeded"},
				{Check: "bugs", Status: CheckUnavailable, Reason: "deadline_exceeded"},
			},
			want: []Gap{
				{Dimension: Maintainability, Missing: []CheckOutcome{
					{Check: "duplication", Status: CheckUnavailable, Reason: "deadline_exceeded"},
					{Check: "structural", Status: CheckUnavailable, Reason: "deadline_exceeded"},
				}},
				{Dimension: Reliability, Missing: []CheckOutcome{
					{Check: "bugs", Status: CheckUnavailable, Reason: "deadline_exceeded"},
					{Check: "structural", Status: CheckUnavailable, Reason: "deadline_exceeded"},
				}},
				{Dimension: Security, Missing: []CheckOutcome{{Check: "structural", Status: CheckUnavailable, Reason: "deadline_exceeded"}}},
			},
			unsupported: map[Dimension]bool{Maintainability: true, Reliability: true, Security: true},
		},
		{
			name:     "no outcomes counts every required check as not requested",
			outcomes: nil,
			want: []Gap{
				{Dimension: Maintainability, Missing: []CheckOutcome{notRequested("duplication"), notRequested("structural")}},
				{Dimension: Reliability, Missing: []CheckOutcome{notRequested("bugs"), notRequested("structural")}},
				{Dimension: Security, Missing: []CheckOutcome{notRequested("structural")}},
			},
		},
		{
			name:     "unknown status is not trusted as completed",
			outcomes: []CheckOutcome{done("duplication"), done("structural"), {Check: "bugs", Status: "ok"}},
			want:     []Gap{{Dimension: Reliability, Missing: []CheckOutcome{notRequested("bugs")}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := Compute(nil, 100)
			got := Qualify(base, tc.outcomes)
			if !reflect.DeepEqual(got.Gaps, tc.want) {
				t.Fatalf("gaps = %+v, want %+v", got.Gaps, tc.want)
			}
			if got.Security != base.Security || got.Reliability != base.Reliability || got.Maintainability != base.Maintainability {
				t.Fatalf("Qualify changed a grade: %+v", got)
			}
			for _, dim := range []Dimension{Security, Reliability, Maintainability} {
				gapped := false
				for _, g := range tc.want {
					gapped = gapped || g.Dimension == dim
				}
				if got.Qualified(dim) == gapped {
					t.Fatalf("Qualified(%s) = %v with gaps %+v", dim, got.Qualified(dim), got.Gaps)
				}
				if got.Unsupported(dim) != tc.unsupported[dim] {
					t.Fatalf("Unsupported(%s) = %v", dim, got.Unsupported(dim))
				}
			}
		})
	}
}

func TestQualifyReplacesEarlierGaps(t *testing.T) {
	rep := Qualify(Compute(nil, 10), nil)
	rep = Qualify(rep, []CheckOutcome{{Check: "duplication", Status: CheckCompleted}, {Check: "structural", Status: CheckCompleted}, {Check: "bugs", Status: CheckCompleted}})
	if len(rep.Gaps) != 0 {
		t.Fatalf("stale gaps kept: %+v", rep.Gaps)
	}
}

func TestRequiredChecksIsACopy(t *testing.T) {
	got := RequiredChecks(Reliability)
	got[0] = "mutated"
	if RequiredChecks(Reliability)[0] != "bugs" {
		t.Fatal("RequiredChecks exposed its table")
	}
}
