package httpapi

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
)

type pythonMatch struct {
	Rule string
	Line int
}

// Stage only the labelled inputs so neither analyzer sees the answers or the README.
func python34Panel(t *testing.T) (string, map[string]pythonMatch) {
	t.Helper()
	const src = "../../usecase/cqbench/testdata/python34"
	raw, err := os.ReadFile(filepath.Join(src, "labels.json"))
	if err != nil {
		t.Fatal(err)
	}
	var labels []struct {
		File     string
		Positive bool
		pythonMatch
	}
	if err := json.Unmarshal(raw, &labels); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(src, "*.py"))
	if err != nil || len(files) != 34 || len(labels) != 34 {
		t.Fatalf("want 34 files and labels, got %d files (%v), %d labels", len(files), err, len(labels))
	}
	root := t.TempDir()
	want := make(map[string]pythonMatch)
	controls := make(map[string]string)
	rules := make(map[string]bool)
	for _, label := range labels {
		file := label.File
		suffix := "_control.py"
		if label.Positive {
			suffix = "_positive.py"
		}
		if filepath.Base(file) != file || !strings.HasSuffix(file, suffix) || label.Rule == "" {
			t.Fatalf("invalid label %+v", label)
		}
		data, err := os.ReadFile(filepath.Join(src, file))
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Split(data, []byte("\n"))
		if label.Line < 1 || label.Line > len(lines) || len(bytes.TrimSpace(lines[label.Line-1])) == 0 {
			t.Fatalf("invalid comparison line in %+v", label)
		}
		if err := os.WriteFile(filepath.Join(root, file), data, 0600); err != nil {
			t.Fatal(err)
		}
		if label.Positive {
			want[file] = label.pythonMatch
			rules[label.Rule] = true
		} else {
			controls[strings.TrimSuffix(file, suffix)+"_positive.py"] = label.Rule
		}
	}
	if len(want) != 17 || len(controls) != 17 || len(rules) != 6 {
		t.Fatalf("want 17 pairs across six rules, got %d positives, %d controls and %d rules", len(want), len(controls), len(rules))
	}
	for file, match := range want {
		if controls[file] != match.Rule {
			t.Fatalf("missing matching control for %s (%s)", file, match.Rule)
		}
	}
	return root, want
}

func TestPython34Labels(t *testing.T) { python34Panel(t) }

// CLI and saved Project reports include all three AST outcomes. The direct
// helper's quality subcommand reports only structural findings.
func checkPython34(t *testing.T, source string, coverage []codequality.ASTOutcome, got, want map[string]pythonMatch) {
	t.Helper()
	expected := []codequality.ASTOutcome{
		{Dimension: "structural", Status: "completed"},
		{Dimension: "complexity", Status: "completed"},
		{Dimension: "bugs", Status: "completed"},
	}
	if !slices.Equal(coverage, expected) {
		t.Fatalf("%s: incomplete AST coverage: %+v", source, coverage)
	}
	t.Logf("%s: %+v", source, coverage)
	checkPython34Findings(t, source, got, want)
}

// Score each output independently so a shared miss or an extra result on a
// control cannot pass. Callers reject duplicates before comparing the maps.
func checkPython34Findings(t *testing.T, source string, got, want map[string]pythonMatch) {
	t.Helper()
	for file, match := range got {
		if w, ok := want[file]; !ok || match != w {
			t.Errorf("%s: %s got %+v, expected %+v (positive=%t)", source, file, match, w, ok)
		}
	}
	for file, match := range want {
		if _, ok := got[file]; !ok {
			t.Errorf("%s: %s missing %+v", source, file, match)
		}
	}
	if !t.Failed() {
		t.Logf("%s: 17 exact matches, 17 clean controls", source)
	}
}

// TestPython34CLI scores CLI SARIF and direct CGO helper output on the same
// replacement #2107 panel. The confined Project comparison is separate (#2272).
// From the repository root, set SYNAPSE_CLI_BIN and SYNAPSE_AST_BIN
// to their absolute paths and run go test ./internal/adapter/httpapi -run '^TestPython34CLI$' -count=1 -v.
func TestPython34CLI(t *testing.T) {
	if os.Getenv("SYNAPSE_CLI_BIN") == "" {
		t.Skip("CLI quality #2107: set SYNAPSE_CLI_BIN and SYNAPSE_AST_BIN")
	}
	root, want := runPython34CLI(t)
	cmd := exec.CommandContext(t.Context(), os.Getenv("SYNAPSE_AST_BIN"), "quality", root)
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("synapse-ast quality: %v", err)
	}
	var report struct {
		Findings []struct {
			File string
			pythonMatch
		}
		Truncated bool
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("decode synapse-ast quality: %v", err)
	}
	if report.Truncated {
		t.Fatal("synapse-ast quality truncated its findings")
	}
	got := make(map[string]pythonMatch)
	for _, f := range report.Findings {
		if _, exists := got[f.File]; exists {
			t.Fatalf("multiple synapse-ast findings on %s", f.File)
		}
		got[f.File] = f.pythonMatch
	}
	checkPython34Findings(t, "synapse-ast quality", got, want)
}

func runPython34CLI(t *testing.T) (string, map[string]pythonMatch) {
	t.Helper()
	for _, key := range []string{"SYNAPSE_CLI_BIN", "SYNAPSE_AST_BIN"} {
		if !filepath.IsAbs(os.Getenv(key)) {
			t.Fatalf("%s must be an absolute path", key)
		}
	}
	root, want := python34Panel(t)

	cmd := exec.CommandContext(t.Context(), os.Getenv("SYNAPSE_CLI_BIN"), "quality", root, "--sarif")
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Properties struct {
				Coverage []codequality.ASTOutcome `json:"synapse.astCoverage"`
			}
			Results []exportuc.SARIFResult
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Runs) != 1 {
		t.Fatalf("expected one SARIF run, got %d (%v)", len(doc.Runs), err)
	}
	run := doc.Runs[0]
	got := make(map[string]pythonMatch)
	for _, r := range run.Results {
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation == nil || r.Locations[0].PhysicalLocation.Region == nil {
			t.Fatalf("expected one physical location for %+v", r)
		}
		loc := r.Locations[0].PhysicalLocation
		got[loc.ArtifactLocation.URI] = pythonMatch{r.RuleID, loc.Region.StartLine}
	}
	if len(got) != len(run.Results) {
		t.Fatal("multiple CLI results on the same file")
	}
	checkPython34(t, "CLI", run.Properties.Coverage, got, want)
	return root, want
}
