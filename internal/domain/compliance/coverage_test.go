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
	for _, tc := range []struct {
		name     string
		findings []finding.Finding
		observed int
		mapped   int
	}{
		{"full", panel, 10, 20},
		{"sparse", []finding.Finding{{CWE: "CWE-78"}, {CWE: "89"}, {CWE: "89"}, {CWE: "999999"}}, 1, 3},
		{"published but unsupported", []finding.Finding{{CWE: "CWE-259"}}, 0, 0},
		{"unmapped", []finding.Finding{{CWE: "999999"}}, 0, 0},
		{"empty", nil, 0, 0},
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
					c.InputFindings != len(tc.findings) || c.SourceRevision != fixture.Source.Revision || c.MappingVersion == "" {
					t.Fatalf("unexpected coverage %+v", c)
				}
				if fc.Assessable != c.Supported || fc.Failed != c.Observed || fc.Findings != tc.mapped {
					t.Fatalf("legacy counts disagree with categories: %+v", fc)
				}
				for _, cs := range fc.Controls {
					if tc.observed == 0 && cs.Status != ControlNotAssessed {
						t.Fatalf("unsupported evidence changed status: %+v", cs)
					}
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
