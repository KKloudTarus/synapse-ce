package report

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report/narrative"
)

// publishedOWASPCWEs reads the distinct CWEs of the ten published OWASP Top 10 2021 lists from the
// domain's reference fixture, which is transcribed from the publisher independently of the lookup.
func publishedOWASPCWEs(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("../../domain/compliance/testdata/owasp2021_reference.json")
	if err != nil {
		t.Fatalf("read OWASP reference fixture: %v", err)
	}
	var f struct {
		Categories []struct {
			CWEs []string `json:"cwes"`
		} `json:"categories"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("decode OWASP reference fixture: %v", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range f.Categories {
		for _, cwe := range c.CWEs {
			if !seen[cwe] {
				seen[cwe] = true
				out = append(out, cwe)
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestReportCoverageForPublishedOWASPMemberships renders the compliance section through the report
// service for the issue's acceptance inputs and checks the category, finding and membership counts
// the section prints and tabulates, with stable repeat rendering.
func TestReportCoverageForPublishedOWASPMemberships(t *testing.T) {
	published := publishedOWASPCWEs(t)
	if len(published) != 196 {
		t.Fatalf("fixture has %d distinct CWEs, want 196", len(published))
	}
	var everyPublished []finding.Finding
	for i, cwe := range published {
		everyPublished = append(everyPublished, finding.Finding{ID: shared.ID(fmt.Sprintf("f-%03d", i)), Title: cwe, CWE: cwe})
	}
	ref := compliance.OWASPReference()
	for _, tc := range []struct {
		name     string
		findings []finding.Finding
		want     []string
		owasp    []string // Framework, Controls Failed, Assessable Controls, Findings Mapped
	}{
		{"CWE-259 alone", []finding.Finding{{ID: "a", CWE: "CWE-259"}},
			[]string{"2 observed (A02:2021, A07:2021)", "Findings mapped: 1; category memberships: 2."},
			[]string{"OWASP-2021", "2", "10", "1"}},
		{"two findings carrying CWE-259", []finding.Finding{{ID: "a", Title: "a", CWE: "CWE-259"}, {ID: "b", Title: "b", CWE: "259"}},
			[]string{"2 observed (A02:2021, A07:2021)", "Findings mapped: 2; category memberships: 4."},
			[]string{"OWASP-2021", "2", "10", "2"}},
		{"one finding per published CWE", everyPublished,
			[]string{"10 observed (A01:2021, A02:2021, A03:2021, A04:2021, A05:2021, A06:2021, A07:2021, A08:2021, A09:2021, A10:2021)", "Findings mapped: 196; category memberships: 197."},
			[]string{"OWASP-2021", "10", "10", "196"}},
		{"empty", nil, []string{"0 observed", "No findings were supplied. Compliance is undetermined."}, []string{"OWASP-2021", "0", "10", "0"}},
		{"unknown", []finding.Finding{{ID: "u", CWE: "999999"}}, []string{"0 observed", "No supplied findings map to these categories. Compliance is undetermined."}, []string{"OWASP-2021", "0", "10", "0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, renderer := newService(ports.ReportInsight{EvidenceIntact: true}, tc.findings)
			render := func() ports.ReportSection {
				t.Helper()
				if _, _, _, err := svc.Render(t.Context(), "", "e1", Options{Format: FormatHTML, Sections: []string{SectionCompliance}}); err != nil {
					t.Fatal(err)
				}
				sec := findSection(renderer.last, narrative.ComplianceSectionHeading)
				if sec == nil {
					t.Fatal("missing compliance section")
				}
				return *sec
			}
			first := render()
			if !reflect.DeepEqual(first, render()) {
				t.Fatal("repeat rendering changed the section")
			}
			text := strings.Join(first.Paragraphs, " ")
			for _, want := range append([]string{"Mapping " + ref.MappingVersion, ref.Revision}, tc.want...) {
				if !strings.Contains(text, want) {
					t.Fatalf("missing %q in %q", want, text)
				}
			}
			var owasp []string
			for _, row := range first.Table.Rows {
				if row[0] == "OWASP-2021" {
					owasp = row
				}
			}
			if !reflect.DeepEqual(owasp, tc.owasp) {
				t.Fatalf("OWASP row %v, want %v", owasp, tc.owasp)
			}
			if strings.Contains(tc.name, "empty") || strings.Contains(tc.name, "unknown") {
				if strings.Contains(text, "Findings mapped") {
					t.Fatalf("an undetermined result printed mapped counts: %q", text)
				}
			}
		})
	}
}

// TestStoredCoverageKeepsItsVersionAndCounts renders stored rollups that predate the complete
// mapping: a legacy row without a version and a v1 row. Each keeps its own counts and version
// and gains no category the current lookup would add.
func TestStoredCoverageKeepsItsVersionAndCounts(t *testing.T) {
	const storedV1 = `[{"framework":"OWASP-2021","assessable_controls":10,"failed_controls":1,"findings":1,"controls":[{"control":{"Framework":"OWASP-2021","ID":"A01:2021","Title":"Broken Access Control"},"status":"not_assessed","findings":0},{"control":{"Framework":"OWASP-2021","ID":"A02:2021","Title":"Cryptographic Failures"},"status":"failed","findings":1},{"control":{"Framework":"OWASP-2021","ID":"A03:2021","Title":"Injection"},"status":"not_assessed","findings":0},{"control":{"Framework":"OWASP-2021","ID":"A04:2021","Title":"Insecure Design"},"status":"not_assessed","findings":0},{"control":{"Framework":"OWASP-2021","ID":"A05:2021","Title":"Security Misconfiguration"},"status":"not_assessed","findings":0},{"control":{"Framework":"OWASP-2021","ID":"A06:2021","Title":"Vulnerable and Outdated Components"},"status":"not_assessed","findings":0},{"control":{"Framework":"OWASP-2021","ID":"A07:2021","Title":"Identification and Authentication Failures"},"status":"not_assessed","findings":0},{"control":{"Framework":"OWASP-2021","ID":"A08:2021","Title":"Software and Data Integrity Failures"},"status":"not_assessed","findings":0},{"control":{"Framework":"OWASP-2021","ID":"A09:2021","Title":"Security Logging and Monitoring Failures"},"status":"not_assessed","findings":0},{"control":{"Framework":"OWASP-2021","ID":"A10:2021","Title":"Server-Side Request Forgery (SSRF)"},"status":"not_assessed","findings":0}],"categories":{"total_categories":10,"supported_categories":10,"observed_categories":1,"input_findings":1,"mapping_version":"owasp-2021-v1","source_revision":"3a31f35346c3f4e90f350395124382fa53af2afe"}}]`
	const storedLegacy = `[{"framework":"OWASP-2021","assessable_controls":6,"failed_controls":6,"findings":9,"controls":[]}]`
	for _, tc := range []struct {
		name    string
		stored  string
		want    []string
		without []string
	}{
		{"v1", storedV1,
			[]string{"10 total, 10 supported, 1 observed (A02:2021)", "Mapping owasp-2021-v1", "Findings mapped: 1; category memberships: 1."},
			[]string{"owasp-2021-v2", "A07:2021"}},
		{"legacy", storedLegacy,
			[]string{"10 total, 6 supported, 6 observed. Legacy record, mapping version not recorded."},
			[]string{"owasp-2021-v", "Findings mapped"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rows []compliance.FrameworkCoverage
			if err := json.Unmarshal([]byte(tc.stored), &rows); err != nil {
				t.Fatal(err)
			}
			got := narrative.CategorySummary(rows)
			if got != narrative.CategorySummary(rows) {
				t.Fatal("repeat rendering changed the summary")
			}
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Fatalf("missing %q in %q", want, got)
				}
			}
			for _, bad := range tc.without {
				if strings.Contains(got, bad) {
					t.Fatalf("stored summary %q gained %q", got, bad)
				}
			}
			raw, err := json.Marshal(rows)
			if err != nil || string(raw) != tc.stored {
				t.Fatalf("stored row changed on round trip: %s (%v)", raw, err)
			}
		})
	}
}
