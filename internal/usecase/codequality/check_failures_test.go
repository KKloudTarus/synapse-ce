package codequality

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestOnlyCheckFailures(t *testing.T) {
	structural := astFailure{dimension: "structural", cause: errFailedCheck}
	bugs := astFailure{dimension: "bugs", cause: errFailedCheck}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "plain error", err: errors.New("inventory failed"), want: false},
		{name: "cancellation", err: context.Canceled, want: false},
		{name: "one failed check", err: structural, want: true},
		{name: "two failed checks", err: errors.Join(structural, bugs), want: true},
		{name: "nested join", err: errors.Join(errors.Join(structural), bugs), want: true},
		{name: "failed check beside another error", err: errors.Join(structural, errors.New("coupling failed")), want: false},
		{name: "failed check wrapped by a caller", err: fmt.Errorf("analyze: %w", structural), want: false},
		{name: "empty join", err: errors.Join(nil, nil), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := OnlyCheckFailures(tc.err); got != tc.want {
				t.Fatalf("OnlyCheckFailures(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestBuildReportFailedCheckErrorIsOnlyCheckFailures(t *testing.T) {
	backend := &qualityBackend{structErr: errFailedCheck, bugErr: errFailedCheck}
	_, err := New(unreadableAnalyzer{}, WithDuplication(fakeDup{}), WithStructuralAnalyzer(backend), WithBugs(backend)).BuildReport(t.Context(), t.TempDir())
	if !OnlyCheckFailures(err) {
		t.Fatalf("BuildReport error %v must be recognisable as failed checks only", err)
	}
}
