package sca

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestLocalNoticeEvidenceSurvivesExport(t *testing.T) {
	c := sbom.Component{Name: "example.org/team/module", Version: "v1.0.0", PURL: "pkg:golang/example.org/team/module@v1.0.0",
		LicenseSource: sbom.LicenseSourceLicenseFile, LicenseConfidence: "review",
		Licenses: []sbom.License{{SPDXID: "MIT"}, {SPDXID: "Apache-2.0"}},
		LicenseEvidence: []sbom.LicenseEvidence{
			{Source: sbom.LicenseSourceLicenseFile, Path: "vendor/example.org/team/module/LICENSE", Value: "MIT", Confidence: 99},
			{Source: sbom.LicenseSourceLicenseFile, Path: "vendor/example.org/team/module/COPYING", Value: "Apache-2.0", Confidence: 98},
		}}
	doc := &sbom.SBOM{Components: []sbom.Component{c}}
	audit := buildComponentLicenseAudit(doc, nil)
	if len(audit) != 2 {
		t.Fatal(audit)
	}
	for _, r := range audit {
		if r.RecommendedChoice != "" || r.DetectedExpression != "" || r.EffectiveSeverity != "unknown" {
			t.Fatalf("unproven license choice %+v", r)
		}
	}
	out := buildCycloneDX(doc, "inventory", time.Time{})
	if len(out.Components) != 1 || len(out.Components[0].Licenses) != 2 {
		t.Fatalf("export %+v", out.Components)
	}
	var evidence []sbom.LicenseEvidence
	for _, prop := range out.Components[0].Properties {
		if prop.Name != "synapse:license:evidence" {
			continue
		}
		var record sbom.LicenseEvidence
		if err := json.Unmarshal([]byte(prop.Value), &record); err != nil {
			t.Fatal(err)
		}
		evidence = append(evidence, record)
	}
	if !reflect.DeepEqual(c.LicenseEvidence, evidence) {
		t.Fatalf("lost attribution %+v", evidence)
	}
}

func TestNoticeExpressionRetainsItsScope(t *testing.T) {
	for _, expr := range []string{"Apache-2.0 OR MIT", "MIT AND ISC", "GPL-2.0-only WITH Classpath-exception-2.0"} {
		c := sbom.Component{Licenses: []sbom.License{{SPDXID: expr}}, LicenseEvidence: []sbom.LicenseEvidence{{Expression: expr}}}
		if choices := cdxLicenses(c); len(choices) != 1 || choices[0].Expression != expr || choices[0].License != nil {
			t.Fatalf("lost explicit relationship %+v", choices)
		}
		c.LicenseEvidence[0].Scope = "lib/*"
		if choices := cdxLicenses(c); len(choices) != 1 || choices[0].Expression != "" || choices[0].License.Name != expr {
			t.Fatalf("scoped expression became a package grant %+v", choices)
		}
	}
}
