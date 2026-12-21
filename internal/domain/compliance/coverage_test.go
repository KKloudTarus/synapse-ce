package compliance

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
)

func TestOWASPCategoryCoverage(t *testing.T) {
	fixture := loadOWASPFixture(t)
	for i, category := range fixture.Categories {
		if i >= len(owaspCategories) || owaspCategories[i].ID != category.ID {
			t.Fatalf("missing published category %s", category.ID)
		}
	}
	var panel []finding.Finding
	for _, cwe := range fixture.AssessmentCWEs {
		panel = append(panel, finding.Finding{CWE: cwe})
	}
	var everyPublished []finding.Finding
	for _, cwe := range fixture.publishedUnion() {
		everyPublished = append(everyPublished, finding.Finding{CWE: cwe})
	}
	for _, tc := range []struct {
		name        string
		findings    []finding.Finding
		observed    int
		mapped      int
		memberships int // sum of per-control finding counts
	}{
		{"full", panel, 10, 20, 20},
		{"sparse", []finding.Finding{{CWE: "CWE-78"}, {CWE: "89"}, {CWE: "89"}, {CWE: "999999"}}, 1, 3, 3},
		{"one finding in two published lists", []finding.Finding{{CWE: "CWE-259"}}, 2, 1, 2},
		{"two findings in two published lists", []finding.Finding{{CWE: "CWE-259", Title: "a"}, {CWE: "259", Title: "b"}}, 2, 2, 4},
		{"one finding per published CWE", everyPublished, 10, 196, 197},
		{"unmapped", []finding.Finding{{CWE: "999999"}}, 0, 0, 0},
		{"empty", nil, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var found int
			for _, fc := range Rollup(tc.findings) {
				if fc.Framework != "OWASP-2021" {
					if fc.Categories != nil {
						t.Fatalf("unexpected taxonomy for %s", fc.Framework)
					}
					continue
				}
				found++
				c := fc.Categories
				if c == nil || c.Total != len(fixture.Categories) || c.Supported != 10 || c.Observed != tc.observed ||
					c.InputFindings != len(tc.findings) || c.SourceRevision != fixture.Source.Revision || c.MappingVersion != "owasp-2021-v2" {
					t.Fatalf("unexpected coverage %+v", c)
				}
				if fc.Assessable != c.Supported || fc.Failed != c.Observed || fc.Findings != tc.mapped {
					t.Fatalf("legacy counts disagree with categories: %+v", fc)
				}
				memberships := 0
				for _, cs := range fc.Controls {
					memberships += cs.Findings
					if tc.observed == 0 && cs.Status != ControlNotAssessed {
						t.Fatalf("unsupported evidence changed status: %+v", cs)
					}
				}
				if memberships != tc.memberships {
					t.Fatalf("control memberships = %d, want %d", memberships, tc.memberships)
				}
			}
			if found != 1 {
				t.Fatalf("got %d OWASP rows", found)
			}
		})
	}
}

func TestCoverageKeepsLegacyMeaning(t *testing.T) {
	const stored = `{"framework":"OWASP-2021","assessable_controls":6,"failed_controls":6,"findings":10,"controls":[]}`
	var row FrameworkCoverage
	if err := json.Unmarshal([]byte(stored), &row); err != nil {
		t.Fatal(err)
	}
	if row.Categories != nil || row.Assessable != 6 || row.Failed != 6 {
		t.Fatalf("relabeled an unversioned record: %+v", row)
	}
	raw, err := json.Marshal(row)
	if err != nil || string(raw) != stored {
		t.Fatalf("changed legacy record: %s, %v", raw, err)
	}
	// A v1 rollup keeps its counts and version after the mapping moves to v2.
	const storedV1 = `{"framework":"OWASP-2021","assessable_controls":10,"failed_controls":0,"findings":0,"controls":[],"categories":{"total_categories":10,"supported_categories":10,"observed_categories":0,"input_findings":1,"mapping_version":"owasp-2021-v1","source_revision":"3a31f35346c3f4e90f350395124382fa53af2afe"}}`
	var v1 FrameworkCoverage
	if err := json.Unmarshal([]byte(storedV1), &v1); err != nil {
		t.Fatal(err)
	}
	if v1.Categories == nil || v1.Categories.MappingVersion != "owasp-2021-v1" || v1.Categories.Observed != 0 || v1.Findings != 0 {
		t.Fatalf("relabeled a v1 record: %+v", v1)
	}
	if raw, err := json.Marshal(v1); err != nil || string(raw) != storedV1 {
		t.Fatalf("changed v1 record: %s, %v", raw, err)
	}
	current := Rollup([]finding.Finding{{CWE: "295"}})
	raw, err = json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	var restored []FrameworkCoverage
	if err := json.Unmarshal(raw, &restored); err != nil || !reflect.DeepEqual(current, restored) {
		t.Fatalf("coverage round trip: %v, %+v", err, restored)
	}
}
