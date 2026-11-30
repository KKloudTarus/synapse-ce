package benchcore

import (
	"strings"
	"testing"
)

// TestRunnerClassConstraintsAreEnforced: each published runner class field refuses a run outside it.
func TestRunnerClassConstraintsAreEnforced(t *testing.T) {
	cases := map[string]RunnerClass{
		"host class": {HostClass: "m7i.large"},
		"cpu model":  {CPUModel: "epyc"},
		"cores":      {Cores: 8},
		"memory":     {MemoryBytes: 1 << 30},
		"os":         {OS: "windows"},
	}
	for name, class := range cases {
		t.Run(name, func(t *testing.T) {
			p := evalProtocol()
			p.RunnerClass = class
			m := opManifest(t, p, "alpha")
			receipt := opReceipt(t, m, "op")
			if _, err := NewMeasurementSet(m, receipt, opRuns(t, m, receipt, "alpha")); err == nil || !strings.Contains(err.Error(), "runner") {
				t.Fatalf("a run outside the runner class was accepted: %v", err)
			}
		})
	}
	p := evalProtocol()
	r := testRunner()
	p.RunnerClass = RunnerClass{HostClass: r.HostClass, CPUModel: r.CPUModel, Cores: r.Cores, MemoryBytes: r.MemoryBytes, OS: r.OS}
	m := opManifest(t, p, "alpha")
	receipt := opReceipt(t, m, "op")
	opSet(t, m, receipt, opRuns(t, m, receipt, "alpha"))
}

// TestTooFewTailResamplesWithholdTheMedianInterval: at 99% over 1000 resamples each tail cuts 5, which
// is below the 10 the interval needs.
func TestTooFewTailResamplesWithholdTheMedianInterval(t *testing.T) {
	if _, _, ok := bootstrapMedian([]int64{1, 2, 3, 4, 5, 6}, OperationalAnalysis{Confidence: 0.99, Resamples: 1000, Seed: 1}); ok {
		t.Fatal("an interval with 5 resamples in each tail was published")
	}
	s := summarize(MetricWallMillis, []int64{1, 2, 3}, OperationalAnalysis{Confidence: 0.99, Resamples: 1000, Seed: 1})
	if s.MedianLower != nil || s.Note == "" {
		t.Fatalf("summary %+v", s)
	}
}

// TestANonCompletedRunAloneBreachesTheBudget: a timed-out run with every completed run inside the
// ceiling still fails budget compliance.
func TestANonCompletedRunAloneBreachesTheBudget(t *testing.T) {
	p := evalProtocol()
	p.Budget = map[string]int64{MetricWallMillis: 1 << 40}
	m := opManifest(t, p, "alpha")
	receipt := opReceipt(t, m, "op")
	runs := opRuns(t, m, receipt, "alpha")
	runs[3].Outcome, runs[3].Failure = RunTimedOut, "killed"
	set := opSet(t, m, receipt, runs)
	r, err := opReport(t, m, receipt, &set)
	if err != nil {
		t.Fatal(err)
	}
	if b := r.Performance.Budget[0]; b.Met || b.Over != 0 || b.NotCompleted != 1 || b.Within != 9 {
		t.Fatalf("budget %+v", b)
	}
}

// TestBuildReportRefusesASetItsRunsDoNotBuild: a measurement set assembled by hand, here without one of
// its scheduled runs, is refused by BuildReport and ValidateReport, never summarized.
func TestBuildReportRefusesASetItsRunsDoNotBuild(t *testing.T) {
	m := opManifest(t, evalProtocol(), "alpha")
	receipt := opReceipt(t, m, "op")
	set := opSet(t, m, receipt, opRuns(t, m, receipt, "alpha"))
	forged := set
	forged.Runs = set.Runs[1:]
	if _, err := opReport(t, m, receipt, &forged); err == nil || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("a set missing a run was summarized: %v", err)
	}
	r, err := opReport(t, m, receipt, &set)
	if err != nil {
		t.Fatal(err)
	}
	perf, err := performance(m.Profiles[0], &forged)
	if err != nil {
		t.Fatal(err)
	}
	r.Measurements, r.Performance = &forged, perf
	r.ID, _ = digestReport(r)
	if err := ValidateReport(m, r); err == nil || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("a report over a set missing a run validated: %v", err)
	}
}

// TestConditionOrderIsPartOfTheProtocol: the fixed and crossover designs run conditions in declared
// order, so reordering them is another protocol with another digest.
func TestConditionOrderIsPartOfTheProtocol(t *testing.T) {
	a, b := evalProtocol(), evalProtocol()
	b.Conditions[0], b.Conditions[1] = b.Conditions[1], b.Conditions[0]
	da, _ := DigestProtocol(*a)
	db, _ := DigestProtocol(*b)
	ma, _ := DigestManifest(opManifest(t, a, "alpha"))
	mb, _ := DigestManifest(opManifest(t, b, "alpha"))
	if da == db || ma == mb {
		t.Fatal("reordering conditions must change the protocol and manifest digests")
	}
}
