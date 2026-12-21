package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/enginecompare"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachbench"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sastbench"
)

func TestRunWritesDeterministicJSON(t *testing.T) {
	input := `{"schema_version":"synapse-benchmark-input-v1","metadata":{"environment":"fixture","environment_digest":"env","release":"release","release_digest":"rel","data_digest":"data"},"window":{"duration_milliseconds":1000},"requests":[{"duration_milliseconds":10,"succeeded":true}],"queue":{"delay_milliseconds":[2],"recovery_milliseconds":[3]},"pool":{"acquisition_milliseconds":[4],"saturation_events":0},"evidence":{"database_before_bytes":1,"database_after_bytes":2,"object_before_bytes":3,"object_after_bytes":5},"migration":{"duration_milliseconds":6},"api_failovers":[],"correctness":[]}`
	var stdout bytes.Buffer
	if err := run("throughput", "", "", "", strings.NewReader(input), &stdout); err != nil {
		t.Fatal(err)
	}
	var report benchmark.Report
	if err := jsonUnmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != benchmark.OutputSchemaVersion || report.Throughput.RequestsPerSecond != 1 || report.Requests.Failures != 0 {
		t.Fatalf("report = %+v", report)
	}
}

func TestRunReturnsErrorForInvalidInput(t *testing.T) {
	var stdout bytes.Buffer
	err := run("throughput", "", "", "", strings.NewReader(`{"schema_version":"wrong"}`), &stdout)
	if err == nil || !strings.Contains(err.Error(), "evaluate benchmark input") {
		t.Fatalf("error = %v", err)
	}
}

// TestRunAccuracyMode reduces a detection-accuracy input into a precision/recall report (D8.2 exposure via
// synapse-bench).
func TestRunAccuracyMode(t *testing.T) {
	input := `{"schema_version":"synapse-accuracy-input-v1","observations":[` +
		`{"case":"c1","group":"npm","expected":["pkg|CVE-1"],"produced":["pkg|CVE-1"]},` +
		`{"case":"c2","group":"npm","expected":["pkg|CVE-2"],"produced":["pkg|CVE-2","pkg|CVE-9"]}]}`
	var stdout bytes.Buffer
	if err := run("accuracy", "", "", "", strings.NewReader(input), &stdout); err != nil {
		t.Fatal(err)
	}
	var report benchmark.AccuracyReport
	if err := jsonUnmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != benchmark.AccuracyReportSchemaVersion {
		t.Fatalf("schema = %q", report.SchemaVersion)
	}
	// TP=2 (both CVE-1, CVE-2), FP=1 (CVE-9), FN=0: recall 1.0, precision 2/3.
	if report.Overall.TruePositives != 2 || report.Overall.FalsePositives != 1 || report.Overall.Recall != 1 {
		t.Fatalf("overall = %+v", report.Overall)
	}
}

func TestRunSCAOwnedModeMeasuresEmbeddedCorpus(t *testing.T) {
	var stdout bytes.Buffer
	if err := run("sca-owned", "", "", "", strings.NewReader(""), &stdout); err != nil {
		t.Fatal(err)
	}
	var report benchmark.AccuracyReport
	if err := jsonUnmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != benchmark.AccuracyReportSchemaVersion || report.Cases == 0 || len(report.Groups) == 0 {
		t.Fatalf("owned SCA regression did not measure the embedded corpus: %+v", report)
	}
}

// TestRunReachabilityMode gives owned-engine and OSS-adapter runners the same deterministic reduction
// contract: a scorecard is accepted only when every checked-in corpus case has an explicit label.
func TestRunReachabilityMode(t *testing.T) {
	input := `{"schema_version":"synapse-reachability-input-v1","corpus":{"schema_version":"synapse-reachability-corpus-v1","cases":[` +
		`{"name":"go-hit","language":"go","fixture":"fixture","symbol":"fixture.hit","expected":"reachable"},` +
		`{"name":"go-miss","language":"go","fixture":"fixture","symbol":"fixture.miss","expected":"present_unreached"}]},` +
		`"observations":[{"case":"go-hit","label":"reachable"},{"case":"go-miss","label":"present_unreached"}]}`
	var stdout bytes.Buffer
	if err := run("reachability", "", "", "", strings.NewReader(input), &stdout); err != nil {
		t.Fatal(err)
	}
	report, err := reachbench.LoadReport(&stdout)
	if err != nil {
		t.Fatalf("LoadReport: %v", err)
	}
	if report.SchemaVersion != reachbench.ReportSchemaVersion || report.Cases != 2 || report.Languages[0].PositiveRecall != 1 {
		t.Fatalf("report = %+v", report)
	}
}

func TestRunExternalReachabilityBaselineModes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  string
		input string
	}{
		{
			name:  "osv",
			mode:  "reachability-osv",
			input: `{"results":[{"source":{"path":"go_osv_jsonparser_called/go.mod"},"packages":[{"groups":[{"experimentalAnalysis":{"GO-2026-4514":{"called":true}}}]}]},{"source":{"path":"go_osv_jsonparser_uncalled/go.mod"},"packages":[{"groups":[{"experimentalAnalysis":{"GO-2026-4514":{"called":false}}}]}]}]}`,
		},
		{
			name:  "semgrep",
			mode:  "reachability-semgrep-ce",
			input: `{"results":[{"check_id":"reachbench.go.jsonparser-delete-called","path":"go_osv_jsonparser_called/main.go"}]}`,
		},
		{
			name:  "snyk sample",
			mode:  "reachability-snyk-sample",
			input: `{"observations":[{"evidence_id":"GO-2026-4514-called","label":"reachable"},{"evidence_id":"GO-2026-4514-uncalled","label":"present_unreached"}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout bytes.Buffer
			if err := run(tc.mode, "", "", "", strings.NewReader(tc.input), &stdout); err != nil {
				t.Fatal(err)
			}
			report, err := reachbench.LoadReport(&stdout)
			if err != nil {
				t.Fatal(err)
			}
			if report.Cases != len(reachbench.DefaultCorpus().Cases) || report.SchemaVersion != reachbench.ReportSchemaVersion {
				t.Fatalf("report = %+v", report)
			}
		})
	}
}

func TestRunRejectsUnknownMode(t *testing.T) {
	var stdout bytes.Buffer
	err := run("bogus", "", "", "", strings.NewReader(`{}`), &stdout)
	if err == nil || !strings.Contains(err.Error(), "unknown mode") {
		t.Fatalf("error = %v", err)
	}
}

func TestCLIExitsNonZeroForInvalidInput(t *testing.T) {
	command := exec.Command("go", "run", ".")
	command.Stdin = strings.NewReader(`{"schema_version":"wrong"}`)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Run(); err == nil {
		t.Fatal("CLI succeeded with invalid input")
	}
	if !strings.Contains(stderr.String(), "synapse-bench:") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func jsonUnmarshal(data []byte, value any) error {
	return json.Unmarshal(data, value)
}

// TestRunCompareMode reduces two engines' finding sets into a differential (EPIC #860 D8.3): the candidate
// (owned) matches the baseline (grype) on the shared pair and adds one the baseline missed, so it matches
// baseline recall with one extra find.
func TestRunCompareMode(t *testing.T) {
	input := `{"baseline_name":"grype","candidate_name":"owned",` +
		`"baseline":[{"component":"curl","id":"CVE-1"}],` +
		`"candidate":[{"component":"curl","id":"CVE-1"},{"component":"curl","id":"CVE-2"}]}`
	var stdout bytes.Buffer
	if err := run("compare", "", "", "", strings.NewReader(input), &stdout); err != nil {
		t.Fatal(err)
	}
	var report enginecompare.Report
	if err := jsonUnmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.BaselineName != "grype" || report.CandidateName != "owned" {
		t.Fatalf("names = %q/%q", report.BaselineName, report.CandidateName)
	}
	if report.Both != 1 || len(report.CandidateOnly) != 1 || len(report.BaselineOnly) != 0 || !report.CandidateMatchesBaselineRecall {
		t.Fatalf("differential wrong: %+v", report)
	}
}

// An unknown mode is rejected (the message now lists compare).
func TestRunCompareUnknownMode(t *testing.T) {
	if err := run("bogus", "", "", "", strings.NewReader("{}"), &bytes.Buffer{}); err == nil {
		t.Fatal("unknown mode must error")
	}
}

// The compare input rejects an unknown/mistyped field rather than silently dropping it (which would
// understate a recall gap and overstate the owned engine).
func TestRunCompareRejectsUnknownField(t *testing.T) {
	input := `{"baseline_name":"grype","candidate_name":"owned","baseline":[{"component":"curl","advisory_id":"CVE-1"}],"candidate":[]}`
	if err := run("compare", "", "", "", strings.NewReader(input), &bytes.Buffer{}); err == nil {
		t.Fatal("a mistyped field (advisory_id) must be rejected, not silently dropped")
	}
}

// A case-variant duplicate key ("id" plus "ID") must be rejected, not silently accepted with the later
// value winning (which would drop a finding and overstate the owned engine). Go's default json matches
// field names case-insensitively, so this is validated case-sensitively.
func TestRunCompareRejectsCaseVariantKey(t *testing.T) {
	input := `{"baseline_name":"grype","candidate_name":"owned",` +
		`"baseline":[{"component":"curl","id":"CVE-2024-1","ID":"CVE-2024-2"}],"candidate":[]}`
	if err := run("compare", "", "", "", strings.NewReader(input), &bytes.Buffer{}); err == nil {
		t.Fatal("a case-variant duplicate key must be rejected")
	}
}

// An exact same-case duplicate key must be rejected (encoding/json would otherwise keep the last value and
// silently drop the first finding, overstating recall).
func TestRunCompareRejectsDuplicateKey(t *testing.T) {
	input := `{"baseline_name":"grype","candidate_name":"owned",` +
		`"baseline":[{"component":"curl","id":"CVE-2024-1","id":"CVE-2024-2"}],"candidate":[]}`
	if err := run("compare", "", "", "", strings.NewReader(input), &bytes.Buffer{}); err == nil {
		t.Fatal("a same-case duplicate key must be rejected")
	}
}

// rejectDuplicateJSONKeys errors on a repeat within one object, at any depth, but allows the same key name in
// DIFFERENT objects (and in array elements) so well-formed input is never falsely rejected.
func TestRejectDuplicateJSONKeys(t *testing.T) {
	bad := []string{
		`{"a":1,"a":2}`,
		`{"x":{"b":1,"b":2}}`,
		`{"arr":[{"c":1},{"c":2,"c":3}]}`,
	}
	for _, s := range bad {
		if err := rejectDuplicateJSONKeys([]byte(s)); err == nil {
			t.Errorf("expected duplicate-key error for %s", s)
		}
	}
	ok := []string{
		`{"a":1,"b":2}`,
		`{"arr":[{"c":1},{"c":2}]}`, // same key in different objects is fine
		`{"x":{"a":1},"y":{"a":2}}`, // same key in sibling objects is fine
		`{"component":"curl","id":"CVE-1","aliases":["CVE-2","CVE-3"]}`,
	}
	for _, s := range ok {
		if err := rejectDuplicateJSONKeys([]byte(s)); err != nil {
			t.Errorf("well-formed %s must not be rejected: %v", s, err)
		}
	}
}

// TestRunReachabilityBaselineLanguageFilter scopes a baseline report to one corpus language so its digest
// matches a language-scoped owned report (the parity gate rejects a full-corpus baseline against a
// language-scoped owned report). A python-scoped Semgrep baseline must contain only python cases.
func TestRunReachabilityBaselineLanguageFilter(t *testing.T) {
	base := "internal/infrastructure/tools/astwalk/testdata/reachbench"
	input := `{"results":[{"check_id":"reachbench.py.os-system-call","path":"` + base + `/py_reached/app.py"}]}`
	var stdout bytes.Buffer
	if err := run("reachability-semgrep-ce", "", "", "python", strings.NewReader(input), &stdout); err != nil {
		t.Fatal(err)
	}
	report, err := reachbench.LoadReport(&stdout)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Languages) != 1 || report.Languages[0].Language != "python" {
		t.Fatalf("language-scoped report must contain only python, got %+v", report.Languages)
	}
	pyCases := 0
	for _, c := range reachbench.DefaultCorpus().Cases {
		if c.Language == "python" {
			pyCases++
		}
	}
	if report.Cases != pyCases {
		t.Fatalf("python-scoped report has %d cases, want %d", report.Cases, pyCases)
	}
	// An unknown language fails closed rather than emitting an empty, vacuously-passing baseline.
	if err := run("reachability-semgrep-ce", "", "", "cobol", strings.NewReader(input), &bytes.Buffer{}); err == nil {
		t.Fatal("a language with no corpus cases must error")
	}
}

// TestRunRejectsLanguageForNonBaselineModes: -language only scopes an OSS-baseline report, so it is an error
// on modes that carry their own corpus (or none), never silently ignored.
func TestRunRejectsLanguageForNonBaselineModes(t *testing.T) {
	for _, mode := range []string{"reachability", "throughput", "accuracy", "compare"} {
		if err := run(mode, "", "", "python", strings.NewReader(`{}`), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "-language is only valid") {
			t.Fatalf("mode %q with -language must be rejected, got %v", mode, err)
		}
	}
}

const sastPanelFixture = "../../internal/usecase/sastbench/testdata/panel-replay-synthetic.json"

// TestRunSASTPanelReplayMode replays the synthetic panel through the command and checks each language's
// counts separately, with the label source and both denominators carried into the report.
func TestRunSASTPanelReplayMode(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.json")
	if err := run("sast-panel-replay", sastPanelFixture, out, "", strings.NewReader(""), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report sastbench.PanelReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if report.Schema != sastbench.PanelReportSchemaVersion || len(report.Panels) != 2 {
		t.Fatalf("report = %s", body)
	}
	java, python := report.Panels[0], report.Panels[1]
	if java.Language != "java" || python.Language != "python" {
		t.Fatalf("panels = %q, %q, want java then python", java.Language, python.Language)
	}
	for _, p := range report.Panels {
		if p.LabelSource == "" {
			t.Fatalf("panel %s lost its label source", p.Language)
		}
	}
	py := python.Totals
	if py.TP != 2 || py.FP != 1 || py.FN != 1 || py.TN != 1 || py.Missing != 1 || py.Unsupported != 1 || py.DuplicateDecisions != 1 ||
		py.RecallDenom != 4 || py.PrecisionDenom != 3 {
		t.Fatalf("python totals = %+v", py)
	}
	j := java.Totals
	if j.TP != 1 || j.FP != 2 || j.FN != 0 || j.TN != 1 || j.Unsupported != 1 || j.Missing != 0 || j.RecallDenom != 2 || j.PrecisionDenom != 3 {
		t.Fatalf("java totals = %+v", j)
	}
}

// TestRunSASTPanelReplayRefusesAmbiguousInput keeps the output file untouched when the input could be read
// two ways.
func TestRunSASTPanelReplayRefusesAmbiguousInput(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.json")
	input := `{"schema":"synapse-sast-panel-replay-v1","panels":[{"language":"python","label_source":"x",` +
		`"cases":[{"id":"a","property":"CWE-78","label":"positive"}],` +
		`"decisions":[{"case_id":"a","decision":"flagged","Decision":"not_flagged"}]}]}`
	err := run("sast-panel-replay", "", out, "", strings.NewReader(input), &bytes.Buffer{})
	if !errors.Is(err, sastbench.ErrInvalidPanel) {
		t.Fatalf("err = %v, want ErrInvalidPanel", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatalf("output file exists after a refused input: %v", statErr)
	}
}

// TestCLISASTPanelReplayReportsBothPanels runs the real command on the fixture.
func TestCLISASTPanelReplayReportsBothPanels(t *testing.T) {
	command := exec.Command("go", "run", ".", "-mode", "sast-panel-replay", "-input", sastPanelFixture)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	var report sastbench.PanelReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("stdout is not a panel report: %v\n%s", err, stdout.String())
	}
	if len(report.Panels) != 2 || report.Panels[0].Totals.Cases != 5 || report.Panels[1].Totals.Cases != 7 {
		t.Fatalf("report = %s", stdout.String())
	}

	bad := exec.Command("go", "run", ".", "-mode", "sast-panel-replay")
	bad.Stdin = strings.NewReader(`{"schema":"synapse-sast-panel-replay-v1","panels":[]} {}`)
	stderr.Reset()
	bad.Stderr = &stderr
	if err := bad.Run(); err == nil {
		t.Fatal("CLI accepted trailing data after the replay document")
	}
	if !strings.Contains(stderr.String(), "trailing data") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}
