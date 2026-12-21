package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/scanequivalence"
)

// runFullScopeJSON runs the stock `scan --json` with every endpoint pointed at osvURL and returns stdout.
// The gate may fail (exit 1) on the fixture's high findings; any other exit is a broken run.
func runFullScopeJSON(t *testing.T, bin, work, project, osvURL string) []byte {
	t.Helper()
	cmd := scanCommand(bin, work, project, osvURL)
	out, err := cmd.Output()
	if err != nil && cmd.ProcessState.ExitCode() != exitGate {
		t.Fatalf("scan %s: %v", project, err)
	}
	return out
}

// TestScanJSONRepeatsAreEquivalentUnderTheDefaultPolicy runs the stock CLI twice on one input that yields
// SCA, SAST, misconfiguration and secret findings, and requires the default equivalence policy to accept
// the pair. Two identical runs differ only in run timing, record timestamps and each finding's per-run
// identity; if the policy treated any of those as a difference, no performance claim could pass the
// check. A third run on the same input with one source file removed must be reported as dropped records.
func TestScanJSONRepeatsAreEquivalentUnderTheDefaultPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	osvSrv := fakeOSV(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	writeLodashProject(t, project)
	writeFileFindingProject(t, project)

	first := runFullScopeJSON(t, bin, work, project, osvSrv.URL)
	second := runFullScopeJSON(t, bin, work, project, osvSrv.URL)
	res, err := scanequivalence.Compare(first, second, scanequivalence.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Differences {
		// The fake OSV source is live, so the result stamps the query time as the advisory snapshot. The
		// policy compares the snapshot on purpose: a pinned offline store keeps it fixed, and two runs
		// against different advisory data are not a paired comparison. Only that stamp may differ here.
		if d.Dimension == scanequivalence.DimensionInputs && strings.HasSuffix(d.Path, "vuln_db_snapshot") {
			continue
		}
		t.Fatalf("two runs on one input differ outside the live advisory snapshot: %+v", d)
	}

	if err := os.Remove(filepath.Join(project, "app.rb")); err != nil {
		t.Fatal(err)
	}
	reduced := runFullScopeJSON(t, bin, work, project, osvSrv.URL)
	res, err = scanequivalence.Compare(first, reduced, scanequivalence.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if res.Equivalent {
		t.Fatal("a run missing a source file with a finding was reported equivalent")
	}
	dropped := 0
	for _, d := range res.Differences {
		if d.Dimension == scanequivalence.DimensionRecords && d.Kind == scanequivalence.KindDropped {
			dropped++
		}
	}
	if dropped == 0 {
		t.Fatalf("no dropped record reported for the removed finding: %+v", res.Differences)
	}
}
