package scanequivalence

import (
	"math"
	"strings"
	"testing"
)

func criterion() Criterion {
	return Criterion{Metric: MetricWallSeconds, MaxMedianRatio: 0.9, MinPairs: 3}
}

func ptr(v float64) *float64 { return &v }

// pairs builds n pairs whose candidate takes ratio times the baseline wall time and prints output.
func pairs(t *testing.T, n int, baseWall, ratio float64, candidate func(map[string]any)) []Pair {
	t.Helper()
	out := make([]Pair, 0, n)
	for i := 1; i <= n; i++ {
		cand := loadFixture(t)
		if candidate != nil {
			candidate(cand)
		}
		bw := baseWall + float64(i)/10
		out = append(out, Pair{
			Repetition: i,
			Baseline:   Observation{Completed: true, WallSeconds: bw, CPUSeconds: ptr(bw * 2), Output: encode(t, loadFixture(t))},
			Candidate:  Observation{Completed: true, WallSeconds: bw * ratio, CPUSeconds: ptr(bw * 2 * ratio), Output: encode(t, cand)},
		})
	}
	return out
}

// panelPairs is pairs on a separate panel input: both sides scan another target, so the panel's results
// differ from the original input's.
func panelPairs(t *testing.T, n int, baseWall, ratio float64, candidate func(map[string]any)) []Pair {
	t.Helper()
	const target = "/work/metadata-panel"
	out := pairs(t, n, baseWall, ratio, func(d map[string]any) {
		d["target"] = target
		if candidate != nil {
			candidate(d)
		}
	})
	base := loadFixture(t)
	base["target"] = target
	for i := range out {
		out[i].Baseline.Output = encode(t, base)
	}
	return out
}

func TestAssessClaimsAnEquivalentFasterRunOnBothInputs(t *testing.T) {
	a, err := Assess(Study{Policy: DefaultPolicy(), Criterion: criterion(), Inputs: []Input{
		{ID: "original-metadata", Role: RoleOriginal, Pairs: pairs(t, 3, 5.0, 0.5, nil)},
		{ID: "metadata-panel", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.6, func(d map[string]any) {
			f := list(d, "findings")
			f[0], f[1] = f[1], f[0]
		})},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if a.Decision != DecisionClaimed || len(a.Reasons) != 0 || len(a.ReducedWork) != 0 {
		t.Fatalf("want claimed, got %s %v", a.Decision, a.Reasons)
	}
	if a.PolicyDigest != DefaultPolicy().Digest() || a.CriterionDigest != criterion().Digest() {
		t.Fatal("assessment does not bind the frozen policy and criterion")
	}
	orig := a.Inputs[0]
	if orig.Eligible != 3 || orig.MedianRatio == nil || math.Abs(*orig.MedianRatio-0.5) > 1e-9 {
		t.Fatalf("original input: %+v", orig)
	}
	wall := orig.Differences[0]
	// Baseline wall times are 5.1, 5.2 and 5.3; the candidate takes half, so the deltas are their negated halves.
	if wall.Metric != MetricWallSeconds || wall.N != 3 || math.Abs(wall.Median+2.6) > 1e-9 || math.Abs(wall.Min+2.65) > 1e-9 || math.Abs(wall.Max+2.55) > 1e-9 {
		t.Fatalf("wall spread: %+v", wall)
	}
	metrics := []string{}
	for _, s := range orig.Differences {
		metrics = append(metrics, s.Metric)
	}
	if strings.Join(metrics, ",") != "wall_seconds,cpu_seconds,output_bytes" {
		t.Fatalf("spread metrics = %v", metrics)
	}
	for _, p := range orig.Pairs {
		if p.Baseline.OutputBytes == 0 || p.Candidate.OutputBytes == 0 || p.Equivalence == nil || !p.Equivalence.Equivalent {
			t.Fatalf("pair %d lost its costs or equivalence: %+v", p.Repetition, p)
		}
	}
}

func TestAssessWithholdsTheClaim(t *testing.T) {
	dropOne := func(d map[string]any) { d["findings"] = list(d, "findings")[:2] }
	reduced := func(d map[string]any) {
		delete(d, "analysis_coverage")
		d["result_accounting"] = []any{}
	}
	cases := []struct {
		name        string
		inputs      func(t *testing.T) []Input
		reason      string
		reducedWork int
	}{
		{"one pair dropped a record", func(t *testing.T) []Input {
			p := pairs(t, 3, 5.0, 0.5, nil)
			p[1].Candidate.Output = encode(t, func() map[string]any { d := loadFixture(t); dropOne(d); return d }())
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: p}, {ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.5, nil)}}
		}, "produced different output", 1},
		{"reduced workload is faster", func(t *testing.T) []Input {
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: pairs(t, 3, 5.1, 0.14, reduced)}, {ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.14, reduced)}}
		}, "produced different output", 6},
		{"no panel", func(t *testing.T) []Input {
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: pairs(t, 3, 5.0, 0.5, nil)}}
		}, "no separate panel", 0},
		{"no original input", func(t *testing.T) []Input {
			return []Input{{ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 5.0, 0.5, nil)}}
		}, "no original metadata input", 0},
		{"not fast enough", func(t *testing.T) []Input {
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: pairs(t, 3, 5.0, 0.95, nil)}, {ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.5, nil)}}
		}, "median wall ratio 0.9500 is above 0.9000", 0},
		{"too few pairs", func(t *testing.T) []Input {
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: pairs(t, 2, 5.0, 0.5, nil)}, {ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.5, nil)}}
		}, "2 eligible pair(s), 3 required", 0},
		{"a run did not complete", func(t *testing.T) []Input {
			p := pairs(t, 3, 5.0, 0.5, nil)
			p[2].Candidate.Completed = false
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: p}, {ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.5, nil)}}
		}, "2 eligible pair(s), 3 required", 0},
		{"a run reported no positive wall time", func(t *testing.T) []Input {
			p := pairs(t, 3, 5.0, 0.5, nil)
			p[0].Candidate.WallSeconds = 0
			p[1].Candidate.WallSeconds = -1
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: p}, {ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.5, nil)}}
		}, "1 eligible pair(s), 3 required", 0},
		{"the panel is a copy of the original input", func(t *testing.T) []Input {
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: pairs(t, 3, 5.0, 0.5, nil)}, {ID: "p", Role: RolePanel, Pairs: pairs(t, 3, 2.0, 0.5, nil)}}
		}, "panel p produced the same normalized result as original input o", 0},
		{"results report no engine outcomes", func(t *testing.T) []Input {
			o, p := pairs(t, 3, 5.0, 0.5, nil), panelPairs(t, 3, 2.0, 0.5, nil)
			for i := range o {
				o[i].Baseline.Output, o[i].Candidate.Output = []byte(`{}`), []byte(`{}`)
				p[i].Baseline.Output, p[i].Candidate.Output = []byte(`{"target":"panel"}`), []byte(`{"target":"panel"}`)
			}
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: o}, {ID: "p", Role: RolePanel, Pairs: p}}
		}, "input o: 0 eligible pair(s), 3 required", 0},
		{"results report only unnamed engine outcomes", func(t *testing.T) []Input {
			o, p := pairs(t, 3, 5.0, 0.5, nil), panelPairs(t, 3, 2.0, 0.5, nil)
			for i := range o {
				o[i].Baseline.Output, o[i].Candidate.Output = []byte(`{"engine_outcomes":[{}]}`), []byte(`{"engine_outcomes":[{}]}`)
				p[i].Baseline.Output, p[i].Candidate.Output = []byte(`{"target":"panel","engine_outcomes":[{"engine":" "}]}`), []byte(`{"target":"panel","engine_outcomes":[{"engine":" "}]}`)
			}
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: o}, {ID: "p", Role: RolePanel, Pairs: p}}
		}, "input o: 0 eligible pair(s), 3 required", 0},
		{"a run reported a NaN or infinite wall time", func(t *testing.T) []Input {
			p := pairs(t, 3, 5.0, 0.5, nil)
			p[0].Candidate.WallSeconds = math.NaN()
			p[1].Candidate.WallSeconds = math.Inf(1)
			return []Input{{ID: "o", Role: RoleOriginal, Pairs: p}, {ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.5, nil)}}
		}, "input o: 1 eligible pair(s), 3 required", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := Assess(Study{Policy: DefaultPolicy(), Criterion: criterion(), Inputs: tc.inputs(t)})
			if err != nil {
				t.Fatal(err)
			}
			if a.Decision != DecisionUnmeasured {
				t.Fatalf("want unmeasured, got %s", a.Decision)
			}
			if !strings.Contains(strings.Join(a.Reasons, " | "), tc.reason) {
				t.Fatalf("reasons %v do not mention %q", a.Reasons, tc.reason)
			}
			if len(a.ReducedWork) != tc.reducedWork {
				t.Fatalf("reduced work = %d, want %d", len(a.ReducedWork), tc.reducedWork)
			}
			total := 0
			for _, in := range a.Inputs {
				total += len(in.Pairs)
				for _, p := range in.Pairs {
					if p.Status == PairNotEquivalent && (p.Equivalence == nil || len(p.Equivalence.Differences) == 0) {
						t.Fatalf("a non-equivalent pair lost its differences: %+v", p)
					}
				}
			}
			want := 0
			for _, in := range tc.inputs(t) {
				want += len(in.Pairs)
			}
			if total != want {
				t.Fatalf("assessment kept %d pairs, the study had %d", total, want)
			}
		})
	}
}

func TestAssessKeepsIncompletePairsVisible(t *testing.T) {
	p := pairs(t, 4, 5.0, 0.5, nil)
	p[0].Baseline.Completed = false
	a, err := Assess(Study{Policy: DefaultPolicy(), Criterion: criterion(), Inputs: []Input{{ID: "o", Role: RoleOriginal, Pairs: p}, {ID: "p", Role: RolePanel, Pairs: panelPairs(t, 3, 2.0, 0.5, nil)}}})
	if err != nil {
		t.Fatal(err)
	}
	in := a.Inputs[0]
	if in.Incomplete != 1 || in.Eligible != 3 || in.Pairs[0].Status != PairIncomplete || in.Pairs[0].Reason != "the baseline run did not complete" {
		t.Fatalf("incomplete pair: %+v", in.Pairs[0])
	}
	if a.Decision != DecisionClaimed {
		t.Fatalf("three eligible pairs remain, want claimed, got %v", a.Reasons)
	}
}

func TestAssessRejectsAnInvalidStudy(t *testing.T) {
	good := []Input{{ID: "o", Role: RoleOriginal, Pairs: pairs(t, 3, 5.0, 0.5, nil)}}
	cases := map[string]Study{
		"metric":              {Policy: DefaultPolicy(), Criterion: Criterion{Metric: "cpu_seconds", MaxMedianRatio: 0.9, MinPairs: 3}, Inputs: good},
		"ratio one":           {Policy: DefaultPolicy(), Criterion: Criterion{Metric: MetricWallSeconds, MaxMedianRatio: 1, MinPairs: 3}, Inputs: good},
		"two pairs":           {Policy: DefaultPolicy(), Criterion: Criterion{Metric: MetricWallSeconds, MaxMedianRatio: 0.9, MinPairs: 2}, Inputs: good},
		"no inputs":           {Policy: DefaultPolicy(), Criterion: criterion()},
		"bad role":            {Policy: DefaultPolicy(), Criterion: criterion(), Inputs: []Input{{ID: "o", Role: "reduced"}}},
		"duplicate input":     {Policy: DefaultPolicy(), Criterion: criterion(), Inputs: []Input{good[0], good[0]}},
		"repeated repetition": {Policy: DefaultPolicy(), Criterion: criterion(), Inputs: []Input{{ID: "o", Role: RoleOriginal, Pairs: []Pair{good[0].Pairs[0], good[0].Pairs[0]}}}},
		"bad policy":          {Policy: Policy{}, Criterion: criterion(), Inputs: good},
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Assess(s); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}
