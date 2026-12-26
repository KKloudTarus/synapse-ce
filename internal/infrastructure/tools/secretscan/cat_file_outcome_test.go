package secretscan

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCatFileOutcomeReportsTheRootCause(t *testing.T) {
	parseErr := errors.New("truncated git cat-file header")
	waitErr := errors.New("exit status 128")
	writeErr := errors.New("write |1: broken pipe")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	cases := []struct {
		name                      string
		ctx                       context.Context
		parse, wait, write        error
		wantNil                   bool
		wantIs                    error
		wantContains, wantMissing string
	}{
		{name: "clean run", ctx: context.Background(), wantNil: true},
		{name: "parse failure wins over the writer", ctx: context.Background(), parse: parseErr, wait: waitErr, write: writeErr, wantIs: parseErr},
		{name: "cancellation wins over wait and writer", ctx: cancelled, wait: waitErr, write: writeErr, wantIs: context.Canceled},
		{name: "process failure wins over the writer", ctx: context.Background(), wait: waitErr, write: writeErr, wantIs: waitErr, wantContains: "fatal: bad object", wantMissing: "write object ids"},
		{name: "writer failure alone fails the scan", ctx: context.Background(), write: writeErr, wantIs: writeErr, wantContains: "write object ids"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := catFileOutcome(tc.ctx, "/repo", tc.parse, tc.wait, tc.write, "fatal: bad object")
			if tc.wantNil {
				if got != nil {
					t.Fatalf("catFileOutcome = %v, want nil", got)
				}
				return
			}
			if !errors.Is(got, tc.wantIs) {
				t.Fatalf("catFileOutcome = %v, want it to wrap %v", got, tc.wantIs)
			}
			if tc.wantContains != "" && !strings.Contains(got.Error(), tc.wantContains) {
				t.Fatalf("catFileOutcome = %q, want it to mention %q", got, tc.wantContains)
			}
			if tc.wantMissing != "" && strings.Contains(got.Error(), tc.wantMissing) {
				t.Fatalf("catFileOutcome = %q, want no mention of %q", got, tc.wantMissing)
			}
		})
	}
}
