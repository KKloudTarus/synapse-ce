package sca

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
)

func TestGoReachabilityRetainsFindingsWithoutSymbols(t *testing.T) {
	goVuln := vulnerability.Vulnerability{ID: "CVE-1", Component: "example.com/lib", Version: "1.0.0", PackagePURL: "pkg:golang/example.com/lib@1.0.0"}
	jsVuln := vulnerability.Vulnerability{ID: "CVE-2", Component: "pkg", Version: "1.0.0", PackagePURL: "pkg:npm/pkg@1.0.0"}
	goFinding, jsFinding := findingFor("go", goVuln), findingFor("js", jsVuln)
	findings := []finding.Finding{goFinding, jsFinding}
	vulns := []vulnerability.Vulnerability{goVuln, jsVuln}
	subjects := goReachabilitySubjects(findings, vulns)
	if len(subjects) != 2 || subjects[0].FindingID != "go" || subjects[1].FindingID != "js" || subjects[1].PackagePURL != jsVuln.PackagePURL {
		t.Fatalf("subjects = %+v", subjects)
	}
	if got := reachabilitySubjects(findings, vulns); len(got) != 0 {
		t.Fatalf("taint inputs changed: %+v", got)
	}
}
