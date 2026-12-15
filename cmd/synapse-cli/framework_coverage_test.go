package main

import (
	"encoding/json"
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
			printReport("sample", &scauc.ScanResult{SBOM: &sbom.SBOM{}, Compliance: &compliance.Report{Frameworks: tc.rows}})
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
		printReport("sample", res)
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
