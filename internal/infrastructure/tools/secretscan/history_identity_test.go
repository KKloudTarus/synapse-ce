package secretscan

import (
	"context"
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Inert, synthetic AWS-shaped access key ids. Neither is a real credential; they exist only to give one
// path:line a different value in different revisions.
const (
	historyValueA = "AKIAZ3ABCDEFGHIJKLMN"
	historyValueB = "AKIAZ7MNOPQRSTUVWXYZ"
)

// awsHistoryHits returns the access-key findings of a history scan, in report order.
func awsHistoryHits(t *testing.T, dir string) (ports.SecretScanReport, []ports.SecretRawFinding) {
	t.Helper()
	report, err := New().ScanHistory(context.Background(), dir)
	if err != nil {
		t.Fatalf("ScanHistory: %v", err)
	}
	var hits []ports.SecretRawFinding
	for _, f := range report.Findings {
		if f.RuleID == "aws-access-key-id" {
			hits = append(hits, f)
		}
	}
	return report, hits
}

// commitConfig writes config.py with the given body and commits it, returning the commit id.
func commitConfig(t *testing.T, dir, body, msg string) string {
	t.Helper()
	writeFile(t, dir, "config.py", body)
	gitRun(t, dir, "add", "config.py")
	gitRun(t, dir, "commit", "-q", "-m", msg)
	return gitOut(t, dir, "rev-parse", "HEAD")
}

// TestScanHistoryKeepsDistinctValuesAtOneLocation is the repeated-location control for #1995: different
// values written at the same path and line in different revisions are different leaks, and each must survive
// with its own commit. Before the fix the cross-blob dedup keyed only on (rule,path,line), so the first value
// was kept and every later value at that line vanished. The same value reintroduced later must still collapse
// to its earliest sighting, and a rescan must return the same report.
func TestScanHistoryKeepsDistinctValuesAtOneLocation(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	line := func(v string) string { return "AWS_KEY = \"" + v + "\"\n" }
	cases := []struct {
		name string
		// revisions are committed in order; an empty value writes a clean line.
		revisions []string
		// want lists the expected value per finding, by the index of the revision that introduced it.
		want []int
	}{
		{name: "two values in successive revisions", revisions: []string{historyValueA, historyValueB, ""}, want: []int{0, 1}},
		{name: "first value reintroduced", revisions: []string{historyValueA, historyValueB, historyValueA}, want: []int{0, 1}},
		{name: "one value across revisions", revisions: []string{historyValueA, "", historyValueA}, want: []int{0}},
		{name: "values alternate twice", revisions: []string{historyValueA, historyValueB, historyValueA, historyValueB}, want: []int{0, 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			gitRun(t, dir, "init", "-q")
			commits := make([]string, len(tc.revisions))
			for i, v := range tc.revisions {
				body := "AWS_KEY = os.environ[\"AWS_KEY\"]\n"
				if v != "" {
					body = line(v)
				}
				commits[i] = commitConfig(t, dir, body, fmt.Sprintf("revision %d", i))
			}

			report, hits := awsHistoryHits(t, dir)
			if len(hits) != len(tc.want) {
				t.Fatalf("got %d access-key findings, want %d: %+v", len(hits), len(tc.want), hits)
			}
			fingerprints := map[string]bool{}
			for i, rev := range tc.want {
				h := hits[i]
				if h.File != "config.py" || h.Line != 1 || !h.FromHistory {
					t.Errorf("finding %d: location %s:%d history=%v, want config.py:1 history=true", i, h.File, h.Line, h.FromHistory)
				}
				if h.Commit != commits[rev] {
					t.Errorf("finding %d: commit %s, want the introducing revision %d (%s)", i, h.Commit, rev, commits[rev])
				}
				if h.Fingerprint == "" || fingerprints[h.Fingerprint] {
					t.Errorf("finding %d: fingerprint empty or repeated; each kept value must have its own identity", i)
				}
				fingerprints[h.Fingerprint] = true
			}

			// No raw value anywhere in the report: not in a match preview, a title, or any other field.
			dump := fmt.Sprintf("%+v", report)
			for _, v := range []string{historyValueA, historyValueB} {
				if strings.Contains(dump, v) {
					t.Errorf("report carries a raw value")
				}
			}

			// Replay is idempotent: a second scan of the same history returns the same findings.
			again, _ := awsHistoryHits(t, dir)
			if !reflect.DeepEqual(report, again) {
				t.Errorf("rescan changed the report:\nfirst  %+v\nsecond %+v", report.Findings, again.Findings)
			}
		})
	}
}

// TestScanHistoryOneLineOneRevisionStaysOneFinding pins the per-blob bound: two values on the same line of
// one revision stay one finding, as in a working-tree scan, so the per-commit identity downstream cannot be
// shared by two findings.
func TestScanHistoryOneLineOneRevisionStaysOneFinding(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	commit := commitConfig(t, dir, "KEYS = [\""+historyValueA+"\", \""+historyValueB+"\"]\n", "two keys on one line")

	_, hits := awsHistoryHits(t, dir)
	if len(hits) != 1 {
		t.Fatalf("got %d access-key findings for one line of one revision, want 1: %+v", len(hits), hits)
	}
	if hits[0].Commit != commit || hits[0].Line != 1 {
		t.Errorf("finding %s line %d, want commit %s line 1", hits[0].Commit, hits[0].Line, commit)
	}
}
