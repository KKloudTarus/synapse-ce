package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// writeNPMFiles writes a package manifest and lockfile pair into dir.
func writeNPMFiles(t *testing.T, dir, manifest, lockfile string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"package.json": manifest, "package-lock.json": lockfile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// cycloneDXComponentCount decodes stdout as exactly one CycloneDX object and returns its component count.
func cycloneDXComponentCount(t *testing.T, out []byte) int {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(string(out)))
	var bom struct {
		BOMFormat  string            `json:"bomFormat"`
		Components []json.RawMessage `json:"components"`
	}
	if err := dec.Decode(&bom); err != nil {
		t.Fatalf("decode --sbom output: %v\n%.2000s", err, out)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	if dec.More() {
		t.Fatalf("stdout holds more than one JSON value:\n%.2000s", out)
	}
	return len(bom.Components)
}

// TestOfflineLicenseSBOMDisclosesFailedInventory runs the real CLI with --sbom for a truncated lockfile, a
// valid empty project and a valid four-package project, each with and without --require-complete. A
// truncated lockfile used to export the same metadata-only document as an empty project with nothing on
// stderr. The failed inventory must now be named on stderr under the default gate too, while stdout stays
// one CycloneDX object and the empty and nonempty projects print no failure. An unknown license declaration
// is missing evidence, not a failed step, and a denied license still trips the --fail-on gate.
func TestOfflineLicenseSBOMDisclosesFailedInventory(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()

	truncated := filepath.Join(work, "truncated")
	writeNPMFiles(t, truncated,
		`{"name":"inventory-example","version":"1.0.0","private":true,"license":"MIT","dependencies":{"ledger-inventory-000":"1.0.0"}}`,
		`{"name": "fixture","lockfileVersion":3,"packages":`)
	empty := filepath.Join(work, "empty")
	writeNPMFiles(t, empty,
		`{"name":"inventory-example","version":"1.0.0","private":true,"license":"MIT","dependencies":{}}`,
		`{"name":"inventory-example","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"inventory-example","version":"1.0.0","license":"MIT"}}}`)
	full := filepath.Join(work, "full")
	writeLicenseProject(t, full, "SEE LICENSE IN LICENSE.txt")

	for _, tc := range []struct {
		name           string
		project        string
		strict         bool
		wantCode       int
		wantFailure    bool
		wantComponents int
	}{
		{name: "truncated default gate", project: truncated, wantCode: 0, wantFailure: true},
		{name: "truncated strict gate", project: truncated, strict: true, wantCode: exitGate, wantFailure: true},
		{name: "empty default gate", project: empty, wantCode: 0},
		{name: "empty strict gate", project: empty, strict: true, wantCode: 0},
		{name: "four packages default gate", project: full, wantCode: 0, wantComponents: 4},
		{name: "four packages strict gate", project: full, strict: true, wantCode: 0, wantComponents: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--sbom"}
			if tc.strict {
				args = append(args, "--require-complete")
			}
			out, stderr, code := runOfflineLicenseScan(t, bin, work, tc.project, "", args...)
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d\nstderr: %.2000s", code, tc.wantCode, stderr)
			}
			if got := cycloneDXComponentCount(t, out); got != tc.wantComponents {
				t.Fatalf("components = %d, want %d", got, tc.wantComponents)
			}
			failure := strings.Contains(stderr, "synapse-cli:   incomplete: ")
			if failure != tc.wantFailure {
				t.Fatalf("failed-step diagnostic present = %v, want %v\nstderr: %.2000s", failure, tc.wantFailure, stderr)
			}
			if tc.wantFailure && strings.Count(stderr, "synapse-cli: engine coverage ") != 1 {
				t.Fatalf("want exactly one coverage line\nstderr: %.2000s", stderr)
			}
			if !tc.wantFailure && strings.Contains(stderr, "engine coverage") {
				t.Fatalf("a complete export printed a coverage line\nstderr: %.2000s", stderr)
			}
		})
	}

	denied := filepath.Join(work, "denied")
	writeLicenseProject(t, denied, "AGPL-3.0-only")
	out, stderr, code := runOfflineLicenseScan(t, bin, work, denied, "", "--sbom", "--fail-on", "medium")
	if code != exitGate {
		t.Fatalf("copyleft dependency with --sbom: exit %d, want the gate exit %d\nstderr: %.2000s", code, exitGate, stderr)
	}
	if got := cycloneDXComponentCount(t, out); got != 4 {
		t.Fatalf("copyleft dependency with --sbom: components = %d, want 4", got)
	}
	if strings.Contains(stderr, "engine coverage") {
		t.Fatalf("a denied but complete export printed a coverage line\nstderr: %.2000s", stderr)
	}
}

// TestSBOMCoverageDiagnosticFollowsEngineOutcomes pins the decision to the recorded outcomes: a complete
// run prints only its source warnings, and an incomplete or unrecorded one prints the summary.
func TestSBOMCoverageDiagnosticFollowsEngineOutcomes(t *testing.T) {
	failed := scanrun.EngineOutcome{Engine: "inventory", Required: true, Execution: scanrun.EngineFailed, Coverage: scanrun.CoverageUnknown, Reason: scanrun.ReasonEngineError}
	for _, tc := range []struct {
		name     string
		outcomes []scanrun.EngineOutcome
		want     []string
		warnings []string
	}{
		{name: "complete with no components", outcomes: []scanrun.EngineOutcome{completed("inventory"), completed("licenses")}},
		{name: "complete with a warning", outcomes: []scanrun.EngineOutcome{completed("inventory"), completed("licenses")},
			warnings: []string{"a parser note"}, want: []string{"synapse-cli: warning: a parser note\n"}},
		{name: "failed inventory", outcomes: []scanrun.EngineOutcome{failed, completed("licenses")},
			want: []string{"engine coverage ", "incomplete: inventory failed (engine_error)"}},
		{name: "no outcome recorded", want: []string{"no required engine outcome was recorded"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &scauc.ScanResult{SourceWarnings: tc.warnings, EngineOutcomes: tc.outcomes, EngineCoverage: scanrun.ComputeEngineCoverage(tc.outcomes)}
			var buf bytes.Buffer
			writeSBOMCoverageDiagnostic(&buf, res)
			if len(tc.want) == 0 && buf.Len() != 0 {
				t.Fatalf("complete run printed %q", buf.String())
			}
			for _, w := range tc.want {
				if !strings.Contains(buf.String(), w) {
					t.Fatalf("output %q lacks %q", buf.String(), w)
				}
			}
		})
	}
}
