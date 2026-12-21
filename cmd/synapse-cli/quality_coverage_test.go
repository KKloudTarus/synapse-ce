package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
)

func TestQualityCoverageInBothFormats(t *testing.T) {
	for _, tc := range []struct {
		name, status, reason string
		finding              bool
		exit                 int
	}{
		{"missing", "unavailable", "backend_unavailable", false, 0},
		{"missing with ordinary finding", "unavailable", "backend_unavailable", true, exitGate},
		{"failed with ordinary finding", "failed", "analysis_failed", true, exitRuntime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			bin := filepath.Join(t.TempDir(), "helper.exe")
			if tc.status == "failed" {
				if err := os.WriteFile(bin, []byte("not an executable"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("SYNAPSE_AST_BIN", bin)
			if tc.finding {
				if err := os.WriteFile(filepath.Join(root, "app.js"), []byte("// FIXME: handle empty input\nfunction f(a) { return a; }\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			run := func(extra ...string) string {
				t.Helper()
				var buf bytes.Buffer
				err := runQualityTo(&buf, append([]string{root, "--fail-on", "info"}, extra...))
				if (err == nil) != (tc.exit == 0) || err != nil && exitCodeFor(err) != tc.exit {
					t.Fatalf("expected exit %d, got %v", tc.exit, err)
				}
				if buf.Len() == 0 || strings.Contains(buf.String(), bin) {
					t.Fatalf("missing report or leaked helper path: %q", buf.String())
				}
				return buf.String()
			}
			plain := run()
			var doc struct {
				Version string `json:"version"`
				Runs    []struct {
					Properties struct {
						Coverage []codequality.ASTOutcome `json:"synapse.astCoverage"`
					} `json:"properties"`
					Results []json.RawMessage `json:"results"`
				} `json:"runs"`
			}
			if err := json.Unmarshal([]byte(run("--sarif")), &doc); err != nil || doc.Version != "2.1.0" || len(doc.Runs) != 1 {
				t.Fatalf("invalid SARIF: %+v, %v", doc, err)
			}
			r := doc.Runs[0]
			if r.Results == nil || (len(r.Results) > 0) != tc.finding || len(r.Properties.Coverage) != 3 {
				t.Fatalf("coverage changed the findings or is missing: %+v", r)
			}
			for i, name := range []string{"structural", "complexity", "bugs"} {
				outcome := r.Properties.Coverage[i]
				if outcome.Dimension != name || outcome.Status != tc.status || outcome.Reason != tc.reason ||
					!strings.Contains(plain, "AST "+name+": "+tc.status+" ("+tc.reason+")") {
					t.Fatalf("coverage mismatch: %+v in %s", outcome, plain)
				}
			}
		})
	}
}
