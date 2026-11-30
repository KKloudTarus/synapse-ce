package benchcore

import "testing"

// TestOrderEffectEdges: a failed first run passes the check to the first completed run, and the ratio
// bound holds a fast first run to the same tolerance as a slow one.
func TestOrderEffectEdges(t *testing.T) {
	run := func(position int, outcome string, wall int64) RunMeasurement {
		return RunMeasurement{OrderPosition: position, Outcome: outcome, Metrics: map[string]int64{MetricWallMillis: wall}}
	}
	cases := []struct {
		name      string
		runs      []RunMeasurement
		tolerance float64
		position  int
		exceeds   bool
	}{
		{"failed first run", []RunMeasurement{run(1, RunFailed, 0), run(2, RunCompleted, 5000), run(3, RunCompleted, 100), run(4, RunCompleted, 100), run(5, RunCompleted, 100)}, 0.2, 2, true},
		{"slow first run within the bound", []RunMeasurement{run(1, RunCompleted, 110), run(2, RunCompleted, 100), run(3, RunCompleted, 100)}, 0.2, 1, false},
		{"fast first run beyond a tolerance of 1", []RunMeasurement{run(1, RunCompleted, 10), run(2, RunCompleted, 100), run(3, RunCompleted, 100)}, 1, 1, true},
		{"fast first run within the bound", []RunMeasurement{run(1, RunCompleted, 90), run(2, RunCompleted, 100), run(3, RunCompleted, 100)}, 0.2, 1, false},
		{"later runs measured zero", []RunMeasurement{run(1, RunCompleted, 3), run(2, RunCompleted, 0), run(3, RunCompleted, 0)}, 0.2, 1, true},
		{"no tolerance decides nothing", []RunMeasurement{run(1, RunCompleted, 5000), run(2, RunCompleted, 100), run(3, RunCompleted, 100)}, 0, 1, false},
	}
	for _, tc := range cases {
		e := orderEffect("cold", MetricWallMillis, tc.runs, tc.tolerance)
		if e.FirstPosition != tc.position || e.Exceeds != tc.exceeds {
			t.Fatalf("%s: %+v", tc.name, e)
		}
	}
	if e := orderEffect("cold", MetricWallMillis, []RunMeasurement{run(1, RunFailed, 0), run(2, RunTimedOut, 0)}, 0.2); e.First != nil || e.Exceeds || e.Note == "" {
		t.Fatalf("no completed run: %+v", e)
	}
}
