package sca

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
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
