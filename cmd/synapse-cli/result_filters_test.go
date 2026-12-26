package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func notificationTexts(ns []exportuc.SARIFNotification) string {
	var b strings.Builder
	for _, n := range ns {
		b.WriteString(n.Level + ": " + n.Message.Text + "\n")
	}
	return b.String()
}

func TestSARIFNotificationsNameWhatIsLeftOut(t *testing.T) {
	complete := &scauc.ScanResult{EngineOutcomes: []scanrun.EngineOutcome{completed("sast"), excluded("iac", scanrun.ReasonNotSelected)},
		ResultAccounting: []scauc.ResultAccounting{{Engine: "sast", OmissionsExact: true, Complete: true}}}
	if got := sarifNotifications(complete, resultFilters{FindingsBefore: 3, FindingsReported: 3}); len(got) != 0 {
		t.Fatalf("a complete result has notifications: %+v", got)
	}

	limited := &scauc.ScanResult{EngineOutcomes: []scanrun.EngineOutcome{timedOut("secrets")}, MinSeverity: "high", VulnsBelowThreshold: 4, UnfixedSuppressed: 2,
		ResultAccounting: []scauc.ResultAccounting{{Engine: "sast", ResultsRetained: 20, ResultLimit: 20, ResultLimitReached: true, ResultsOmitted: 5}},
		SourceWarnings:   []string{"open /home/runner/private: permission denied"}}
	got := notificationTexts(sarifNotifications(limited, resultFilters{Base: "main", ChangedLinesIncomplete: true, MinConfidence: "high", BelowMinConfidence: 1, Synapseignore: 6}))
	for _, want := range []string{
		"warning: Incomplete engine: secrets timed_out (deadline_exceeded), coverage partial. Results can be missing.\n",
		"warning: static analysis results incomplete: 20 retained (limit 20, reached), at least 5 omitted;",
		"note: the severity floor is high: findings below it, of every kind, are left out\n",
		"warning: " + changedLinesIncompleteNote + "\n",
		"note: 4 vulnerabilities are below the high severity floor and are left out\n",
		"note: 2 vulnerabilities have no fix and are left out\n",
		"note: --base main limits this result to changed lines: 0 finding(s) on other lines are left out\n",
		"note: --min-confidence high left out 1 finding(s)\n",
		"note: .synapseignore left out 6 finding(s)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("notifications lack %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "/home/runner") {
		t.Errorf("a source warning reached the SARIF document:\n%s", got)
	}
}

// The backlog file alone uses up a limit of 20 findings before static analysis reaches the changed file. The
// scan still reports the new weakness, and each document says on its own that it shows only a part.
func TestScanBaseReportsNewFindingsPastTheLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	// The analyzer reads files in name order, so the change is in a file after legacy.go.
	files := map[string]string{"go.mod": "module example.com/acme/app\n\ngo 1.27\n",
		"legacy.go": "package app\n\nimport \"crypto/md5\"\n\n" + strings.Repeat("var _ = md5.New()\n", 30)}
	change := map[string]string{"zz.go": "package app\n\nimport \"crypto/md5\"\n\nvar _ = md5.New()\n"}
	root := newCodeRepo(t, files, change)
	bin, work, osv := buildCLI(t), t.TempDir(), fakeUnratedOSV(t)
	t.Setenv("SYNAPSE_SAST_MAX_FINDINGS", "20")
	t.Setenv("SYNAPSE_SAST_MAX_FINDINGS_PER_FILE", "20")

	sarifPath := filepath.Join(work, "out.sarif")
	r := runUnratedScan(t, bin, work, root, osv.URL, "--base", "HEAD~1", "--json", "--sarif-out", sarifPath)
	if r.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr: %s", r.code, r.stderr)
	}
	var doc struct {
		Findings []struct {
			DedupKey string
		} `json:"findings"`
		Filters    resultFilters            `json:"filters"`
		Accounting []scauc.ResultAccounting `json:"result_accounting"`
	}
	if err := json.Unmarshal(r.stdout, &doc); err != nil {
		t.Fatal(err)
	}
	inChange := 0
	for _, f := range doc.Findings {
		if strings.Contains(f.DedupKey, "zz.go") {
			inChange++
		}
	}
	if inChange == 0 || inChange != len(doc.Findings) {
		t.Fatalf("%d of %d findings are in the changed file, want all and at least one\nstderr: %s", inChange, len(doc.Findings), r.stderr)
	}
	want := resultFilters{FindingsBefore: 20 + inChange, FindingsReported: inChange, Base: "HEAD~1", OutsideChangedLines: 20}
	if doc.Filters != want {
		t.Errorf("filters = %+v, want %+v", doc.Filters, want)
	}
	if len(doc.Accounting) != 1 || doc.Accounting[0].Complete || doc.Accounting[0].ResultsRetained != 20+inChange {
		t.Errorf("result accounting = %+v, want an incomplete row with %d retained", doc.Accounting, 20+inChange)
	}

	var sarif struct {
		Runs []struct {
			Invocations []exportuc.SARIFInvocation `json:"invocations"`
			Results     []json.RawMessage          `json:"results"`
			Properties  struct {
				Filters    resultFilters            `json:"synapse.filters"`
				Accounting []scauc.ResultAccounting `json:"synapse.resultAccounting"`
			} `json:"properties"`
		} `json:"runs"`
	}
	raw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &sarif); err != nil || len(sarif.Runs) != 1 || len(sarif.Runs[0].Invocations) != 1 {
		t.Fatalf("decode sarif: %v %+v", err, sarif)
	}
	run := sarif.Runs[0]
	if len(run.Results) != inChange || run.Properties.Filters != want || len(run.Properties.Accounting) != 1 {
		t.Errorf("sarif has %d results, filters %+v, accounting %+v", len(run.Results), run.Properties.Filters, run.Properties.Accounting)
	}
	if got := notificationTexts(run.Invocations[0].ToolExecutionNotifications); !strings.Contains(got, "static analysis results incomplete") || !strings.Contains(got, "--base HEAD~1 limits this result") {
		t.Errorf("sarif notifications:\n%s", got)
	}

	// --sarif owns stdout, so the warnings go to stderr as they do for --json.
	r = runUnratedScan(t, bin, work, root, osv.URL, "--sarif")
	if r.code != 0 || !strings.Contains(r.stderr, "synapse-cli: warning: static analysis results incomplete") {
		t.Errorf("exit %d, want 0 and the omission warning on stderr:\n%s", r.code, r.stderr)
	}
}
