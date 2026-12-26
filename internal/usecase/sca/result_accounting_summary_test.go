package sca

import (
	"strings"
	"testing"
)

// The omission count is a lower bound when the rules stopped early. A lower bound of 0 says nothing, so the
// summary calls the number unknown.
func TestResultAccountingSummaryOmissions(t *testing.T) {
	for _, tc := range []struct {
		row  ResultAccounting
		want string
	}{
		{ResultAccounting{OmissionsExact: true, Complete: true}, "), 0 omitted;"},
		{ResultAccounting{OmissionsExact: true, ResultsOmitted: 7}, "), 7 omitted;"},
		{ResultAccounting{ResultsOmitted: 7}, "), at least 7 omitted;"},
		{ResultAccounting{InputsNotEvaluated: 3}, "), an unknown number omitted;"},
	} {
		if got := tc.row.Summary(); !strings.Contains(got, tc.want) {
			t.Errorf("Summary of %+v = %q, want %q", tc.row, got, tc.want)
		}
	}
}
