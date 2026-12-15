package recon

import "testing"

func TestRunValidOutcomeCounts(t *testing.T) {
	n := func(v int) *int { return &v }
	cases := []struct {
		name string
		run  Run
		want bool
	}{
		{"legacy succeeded run without an observed count", Run{Status: StatusSucceeded}, true},
		{"failed run without an observed count", Run{Status: StatusFailed}, true},
		{"succeeded with nothing reported", Run{Status: StatusSucceeded, ObservedCount: n(0)}, true},
		{"succeeded with everything out of scope", Run{Status: StatusSucceeded, ObservedCount: n(4)}, true},
		{"succeeded with every result in scope", Run{Status: StatusSucceeded, ResultCount: 3, ObservedCount: n(3)}, true},
		{"observed below in-scope", Run{Status: StatusSucceeded, ResultCount: 3, ObservedCount: n(2)}, false},
		{"negative observed", Run{Status: StatusSucceeded, ObservedCount: n(-1)}, false},
		{"negative in-scope", Run{Status: StatusSucceeded, ResultCount: -1}, false},
		{"observed on a failed run", Run{Status: StatusFailed, ObservedCount: n(0)}, false},
		{"observed on a running run", Run{Status: StatusRunning, ObservedCount: n(0)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.run.ValidOutcomeCounts(); got != tc.want {
				t.Fatalf("ValidOutcomeCounts() = %v, want %v", got, tc.want)
			}
		})
	}
}
