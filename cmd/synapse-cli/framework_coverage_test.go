package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitdiff"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestPrintedCategoryCoverageUsesStoredMapping(t *testing.T) {
	for _, tc := range []struct {
		rows []compliance.FrameworkCoverage
		want string
	}{
		{compliance.Rollup(nil), "No findings were supplied"},
		{compliance.Rollup([]finding.Finding{{CWE: "CWE-295"}}), "1 observed (A07:2021)"},
		{[]compliance.FrameworkCoverage{{Framework: "OWASP-2021", Assessable: 6, Failed: 6}}, "10 total, 6 supported, 6 observed. Legacy record, mapping version not recorded"},
		{nil, "OWASP-2021 coverage not recorded"},
	} {
		stdout, _, err := captureOutput(t, func() error {
			printReport("sample", &scauc.ScanResult{SBOM: &sbom.SBOM{}, Compliance: &compliance.Report{Frameworks: tc.rows}}, false)
			return nil
		})
		if err != nil || !strings.Contains(stdout, tc.want) {
			t.Fatalf("want %q, got %q (%v)", tc.want, stdout, err)
		}
		if strings.Contains(tc.want, "not recorded") && strings.Contains(stdout, compliance.OWASPReference().Revision) {
			t.Fatal("attached a current version to a legacy record")
		}
	}
}

func TestPrintedCategoryCoverageBeforeNewCodeFilter(t *testing.T) {
	all := []finding.Finding{{CWE: "CWE-295", SourceLocation: &finding.SourceLocation{File: "app.go", StartLine: 99, EndLine: 99}}}
	res := &scauc.ScanResult{
		SBOM:       &sbom.SBOM{},
		Compliance: &compliance.Report{Frameworks: compliance.Rollup(all)},
		Findings:   scopeToNewCode(all, gitdiff.ChangedLines{"app.go": {10: true}}),
	}
	markComplianceScope(res, len(all))
	stdout, _, err := captureOutput(t, func() error {
		printReport("sample", res, false)
		return nil
	})
	if err != nil || !strings.Contains(stdout, "findings (promoted): 0") ||
		!strings.Contains(stdout, "full scan before CLI filters") || !strings.Contains(stdout, "1 observed (A07:2021)") {
		t.Fatalf("filtered coverage scope: %q (%v)", stdout, err)
	}
	raw, err := json.Marshal(res)
	if err != nil || !strings.Contains(string(raw), `"input_findings":1`) || !strings.Contains(string(raw), `"input_scope":"scan_before_cli_filters"`) {
		t.Fatalf("missing scan scope: %s (%v)", raw, err)
	}
}

// TestPublishedOWASPCoverageInCLIOutputAndStoredRollup prints and serializes the rollup for one finding
// per published OWASP 2021 CWE. The text report must state 10 observed categories, 196 findings mapped
// and 197 category memberships with the current mapping version, and the JSON a scan stores must carry
// the same counts and version after a round trip. A stored v1 row keeps printing its own version.
func TestPublishedOWASPCoverageInCLIOutputAndStoredRollup(t *testing.T) {
	raw, err := os.ReadFile("../../internal/domain/compliance/testdata/owasp2021_reference.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Categories []struct {
			CWEs []string `json:"cwes"`
		} `json:"categories"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var every []finding.Finding
	for _, c := range fixture.Categories {
		for _, cwe := range c.CWEs {
			if !seen[cwe] {
				seen[cwe] = true
				every = append(every, finding.Finding{Title: cwe, CWE: cwe})
			}
		}
	}
	if len(every) != 196 {
		t.Fatalf("fixture has %d distinct CWEs, want 196", len(every))
	}
	ref := compliance.OWASPReference()
	res := &scauc.ScanResult{SBOM: &sbom.SBOM{}, Compliance: &compliance.Report{Frameworks: compliance.Rollup(every)}}
	printed := func(r *scauc.ScanResult) string {
		t.Helper()
		stdout, _, err := captureOutput(t, func() error {
			printReport("sample", r, false)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return stdout
	}
	first := printed(res)
	if first != printed(res) {
		t.Fatal("repeat printing changed the report")
	}
	for _, want := range []string{"10 total, 10 supported, 10 observed", "Findings mapped: 196; category memberships: 197.", "Mapping " + ref.MappingVersion, ref.Revision} {
		if !strings.Contains(first, want) {
			t.Fatalf("CLI report lacks %q:\n%s", want, first)
		}
	}

	stored, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var back scauc.ScanResult
	if err := json.Unmarshal(stored, &back); err != nil {
		t.Fatal(err)
	}
	var owasp *compliance.FrameworkCoverage
	for i := range back.Compliance.Frameworks {
		if back.Compliance.Frameworks[i].Framework == "OWASP-2021" {
			owasp = &back.Compliance.Frameworks[i]
		}
	}
	if owasp == nil || owasp.Categories == nil {
		t.Fatalf("stored rollup lost the OWASP row: %s", stored)
	}
	memberships := 0
	for _, cs := range owasp.Controls {
		memberships += cs.Findings
	}
	if owasp.Failed != 10 || owasp.Findings != 196 || memberships != 197 || owasp.Categories.Observed != 10 ||
		owasp.Categories.InputFindings != 196 || owasp.Categories.MappingVersion != ref.MappingVersion || owasp.Categories.SourceRevision != ref.Revision {
		t.Fatalf("stored rollup counts: failed %d findings %d memberships %d categories %+v", owasp.Failed, owasp.Findings, memberships, owasp.Categories)
	}
	if got := printed(&back); got != first {
		t.Fatal("the stored rollup prints differently from the fresh one")
	}

	v1 := *owasp
	v1Categories := *owasp.Categories
	v1Categories.MappingVersion = "owasp-2021-v1"
	v1.Categories = &v1Categories
	legacyOut := printed(&scauc.ScanResult{SBOM: &sbom.SBOM{}, Compliance: &compliance.Report{Frameworks: []compliance.FrameworkCoverage{v1}}})
	if !strings.Contains(legacyOut, "Mapping owasp-2021-v1") || strings.Contains(legacyOut, "Mapping "+ref.MappingVersion) {
		t.Fatalf("a stored v1 row printed another version:\n%s", legacyOut)
	}
}
