package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
)

const manifestV4Path = "../../docs/benchmarks/closure-manifest-v4.json"

func decodeManifest(t *testing.T, path string) benchcore.ClosureManifest {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	m, err := benchcore.DecodeManifest(f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestRevisionFourSucceedsRevisionThree: revision 4 names revision 3's digest, keeps every profile and
// control suite, and publishes an operational protocol with no criteria and no budget.
func TestRevisionFourSucceedsRevisionThree(t *testing.T) {
	v3, v4 := decodeManifest(t, manifestV3Path), decodeManifest(t, manifestV4Path)
	if err := benchcore.ValidateSuccession(v3, v4); err != nil {
		t.Fatal(err)
	}
	p, ok := v4.Profile(profile)
	if !ok || p.Scorer.Version != "4" || p.Operational == nil {
		t.Fatalf("profile %+v", p)
	}
	if p.Operational.CriteriaPublished() || p.Operational.OrderEffectTolerance != 0 || p.Operational.RunnerClass != (benchcore.RunnerClass{}) {
		t.Fatalf("revision 4 must publish no criteria, budget, tolerance or runner constraint: %+v", p.Operational)
	}
	if len(p.Operational.Assets) != 3 || len(p.Operational.Schedule()) != 10 {
		t.Fatalf("protocol %+v", p.Operational)
	}
}

// writeRuns writes one run measurement file per scheduled run of the revision 4 protocol and returns
// their paths in schedule order.
func writeRuns(t *testing.T, dir, receiptPath, engine string, edit func(*benchcore.RunMeasurement)) []string {
	t.Helper()
	m := decodeManifest(t, manifestV4Path)
	p, _ := m.Profile(profile)
	f, err := os.Open(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := benchcore.DecodeReceipt(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := benchcore.DigestReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, s := range p.Operational.Schedule() {
		r := benchcore.RunMeasurement{SchemaVersion: benchcore.RunMeasurementSchemaVersion, RunStartReceiptDigest: digest, ProfileID: profile,
			Engine:            benchcore.MeasuredEngine{EngineID: engine, AdapterID: "scabench-" + engine, ScoredComponentID: engine},
			ToolVersionDigest: "sha256:" + engine + "-binary", WorkloadDigest: p.Operational.Workload.Digest,
			Condition: s.Condition, Repetition: s.Repetition, OrderPosition: s.OrderPosition, Concurrency: s.Concurrency,
			Runner:  benchcore.RunnerIdentity{HostClass: "lab", CPUModel: "cpu", Cores: 4, MemoryBytes: 8 << 30, OS: "linux", Kernel: "6.8.0"},
			Outcome: benchcore.RunCompleted, Metrics: map[string]int64{}}
		for _, a := range p.Operational.Assets {
			r.Assets = append(r.Assets, benchcore.AssetRef{ID: a.ID, Digest: a.Digest})
		}
		for i, metric := range p.Operational.Metrics {
			r.Metrics[metric] = int64(100*(i+1) + s.OrderPosition)
		}
		if edit != nil {
			edit(&r)
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, writeFile(t, dir, fmt.Sprintf("%s-run-%02d.json", engine, s.OrderPosition), raw))
	}
	return paths
}

// TestCLIMeasureAndScorecard: schedule prints the preregistered order; measure builds a set from the
// operator's run files and fails closed on a missing run or asset; scorecard embeds it and grades
// performance no_criteria_published under revision 4; compare checks the runner class.
func TestCLIMeasureAndScorecard(t *testing.T) {
	dir := t.TempDir()
	var sched scheduleReport
	if err := json.Unmarshal(runOK(t, exitOK, "schedule", "-manifest", manifestV4Path, "-profile", profile), &sched); err != nil {
		t.Fatal(err)
	}
	if len(sched.Runs) != 10 || sched.Runs[0].OrderPosition != 1 || sched.ProtocolDigest == "" {
		t.Fatalf("schedule %+v", sched)
	}
	runOK(t, exitError, "schedule", "-manifest", manifestV3Path, "-profile", profile)

	truth := writeFile(t, dir, "truth.json", runOK(t, exitOK, "truth-from-scabench", "-oracle", oraclePath, "-catalog", catalogPath, "-profile", profile, "-version", "oracle@same-sbom-linux-20260922"))
	set := legacySet(t, dir)
	receipt := writeFile(t, dir, "receipt.json", runOK(t, exitOK, "receipt", "-manifest", manifestV4Path, "-profile", profile, "-run-key", "f-test", "-commit", "test", "-runner", "go-test"))
	reports := map[string]string{}
	for _, engine := range []string{"owned", "grype"} {
		obs := writeFile(t, dir, engine+"-obs.json", runOK(t, exitOK, "observe-scabench", "-observations", set, "-manifest", manifestV4Path, "-profile", profile, "-engine", engine))
		var observed []benchcore.Observation
		if err := json.Unmarshal(mustRead(t, obs), &observed); err != nil {
			t.Fatal(err)
		}
		runs := writeRuns(t, dir, receipt, engine, func(r *benchcore.RunMeasurement) {
			r.ToolVersionDigest = observed[0].Engine.BinaryDigest
			if engine == "grype" {
				r.Runner.Cores = 16
			}
		})
		args := append([]string{"measure", "-manifest", manifestV4Path, "-receipt", receipt}, runs...)
		measured := runOK(t, exitOK, args...)
		if again := runOK(t, exitOK, append([]string{"measure", "-manifest", manifestV4Path, "-receipt", receipt}, reverse(runs)...)...); !bytes.Equal(measured, again) {
			t.Fatalf("%s: measure output depends on file order", engine)
		}
		setPath := writeFile(t, dir, engine+"-set.json", measured)
		card := []string{"scorecard", "-manifest", manifestV4Path, "-receipt", receipt, "-truth", truth, "-observations", obs}
		out := runOK(t, exitOK, append(card, "-measurements", setPath)...)
		if again := runOK(t, exitOK, append(card, "-measurements", setPath)...); !bytes.Equal(out, again) {
			t.Fatalf("%s: scorecard output is not deterministic", engine)
		}
		var r benchcore.Report
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatal(err)
		}
		if r.Performance.Status != benchcore.PerformanceMeasured || r.Performance.Grade != benchcore.GradeNoCriteria || r.Performance.Validity.Status != "valid" || len(r.Performance.Conditions) != 2 {
			t.Fatalf("%s performance %+v", engine, r.Performance)
		}
		reports[engine] = writeFile(t, dir, engine+"-report.json", out)
		md := string(runOK(t, exitOK, append(card, "-measurements", setPath, "-format", "markdown")...))
		for _, want := range []string{"## Performance", "Grade: **no_criteria_published**", "| cold | wall_ms | 5 |", "Exceeds tolerance"} {
			if !strings.Contains(md, want) {
				t.Fatalf("%s markdown lacks %q:\n%s", engine, want, md)
			}
		}
		// Without -measurements the report says the protocol was published but nothing was measured.
		var plain benchcore.Report
		if err := json.Unmarshal(runOK(t, exitOK, card...), &plain); err != nil {
			t.Fatal(err)
		}
		if plain.Performance.Status != benchcore.PerformanceNotMeasured || !strings.Contains(plain.Performance.Reason, "no measurement set was supplied") {
			t.Fatalf("%s unmeasured performance %+v", engine, plain.Performance)
		}
	}

	var c benchcore.Comparison
	out := runOK(t, exitIncomplete, "compare", "-manifest", manifestV4Path, "-truth", truth, "-profile", profile, "-mode", "multi-engine", "-engines", "owned,grype", reports["owned"], reports["grype"])
	if err := json.Unmarshal(out, &c); err != nil {
		t.Fatal(err)
	}
	if c.Status != benchcore.ComparisonIncomparable || !strings.Contains(strings.Join(c.Reasons, "; "), "different runner classes") {
		t.Fatalf("comparison %s %v", c.Status, c.Reasons)
	}
}

// TestCLIMeasureFailsClosed: a missing run, a missing asset, an unreadable run file or no run files
// refuse the set; nothing is written to stdout.
func TestCLIMeasureFailsClosed(t *testing.T) {
	dir := t.TempDir()
	receipt := writeFile(t, dir, "receipt.json", runOK(t, exitOK, "receipt", "-manifest", manifestV4Path, "-profile", profile, "-run-key", "f-test", "-commit", "test", "-runner", "go-test"))
	base := []string{"measure", "-manifest", manifestV4Path, "-receipt", receipt}
	runs := writeRuns(t, dir, receipt, "owned", nil)
	runOK(t, exitOK, append(base, runs...)...)

	cases := map[string][]string{
		"missing repetition": runs[1:],
		"unreadable file":    append(append([]string{}, runs[1:]...), filepath.Join(dir, "absent.json")),
	}
	assetDir := filepath.Join(dir, "assets")
	if err := os.Mkdir(assetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cases["missing asset"] = writeRuns(t, assetDir, receipt, "owned", func(r *benchcore.RunMeasurement) {
		if r.OrderPosition == 4 {
			r.Assets = r.Assets[1:]
		}
	})
	for name, files := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(append(append([]string{}, base...), files...), &stdout, &stderr); code != exitError || stdout.Len() != 0 {
			t.Fatalf("%s: exit %d with %d bytes of output, want exit %d and none; stderr %s", name, code, stdout.Len(), exitError, stderr.String())
		}
	}
	runOK(t, exitUsage, base...)
	runOK(t, exitUsage, "measure", "-manifest", manifestV4Path)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func reverse(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[len(in)-1-i] = s
	}
	return out
}
