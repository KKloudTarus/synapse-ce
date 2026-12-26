package sca

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/license"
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

func TestUnjoinedDeclarationRequiresReview(t *testing.T) {
	for _, value := range []string{"MIT, GPL-3.0-only", "MIT; GPL-3.0-only", "MIT, LicenseRef-Proprietary", "MIT; Proprietary terms", `MIT;link="https://example.org/a",GPL-3.0-only`} {
		c := sbom.Component{Name: "sample", PURL: "pkg:npm/sample@1", Version: "1"}
		c.DeclareLicense(sbom.LicenseSourceManifest, "package-lock.json", value)
		doc := &sbom.SBOM{Components: []sbom.Component{c}}
		lics, err := license.New().Scan(t.Context(), doc)
		if err != nil {
			t.Fatal(err)
		}
		audit := buildComponentLicenseAudit(doc, lics)
		if len(audit) != 2 || doc.Components[0].LicenseConfidence != "review" || doc.Components[0].LicenseEvidence[0].Value != value {
			t.Fatalf("missing evidence or review status for %q", value)
		}
		for _, row := range audit {
			if row.DetectedExpression != "" || row.RecommendedChoice != "" || row.EffectiveSeverity != "unknown" {
				t.Fatalf("unsupported choice for %q: %+v", value, row)
			}
		}
	}
}

func TestPackageDeclarationsSurviveNormalizationAndExport(t *testing.T) {
	for _, file := range []string{"package-lock.json", "lib/apk/db/installed"} {
		var c sbom.Component
		c.DeclareLicense(sbom.LicenseSourceManifest, file, "MIT OR Apache-2.0")
		for _, normalized := range []bool{false, true} {
			if normalized {
				c.Licenses[0].SPDXID = "MIT OR Apache-2.0"
			}
			got := cdxLicenses(c)
			if len(got) != 1 || got[0].Expression != "MIT OR Apache-2.0" || got[0].License != nil {
				t.Fatalf("%s, normalized %v: %+v", file, normalized, got)
			}
		}
		c.DeclareLicense(sbom.LicenseSourceManifest, "alternate/package.json", "ISC")
		if got := cdxLicenses(c); len(got) != 2 || got[0].Expression != "" || got[0].License.Name != "MIT OR Apache-2.0" || c.LicenseConfidence != "review" {
			t.Fatalf("conflicting evidence %+v", c)
		}
	}
}

func TestCompleteLicenseNameSurvivesNormalization(t *testing.T) {
	var c sbom.Component
	c.DeclareLicense(sbom.LicenseSourceManifest, "pom.xml", "Apache License, Version 2.0")
	doc := &sbom.SBOM{Components: []sbom.Component{c}}
	got, err := license.New().Scan(t.Context(), doc)
	if err != nil || len(got) != 1 || got[0].License != "Apache-2.0" || doc.Components[0].LicenseConfidence != "declared" {
		t.Fatal(got, err)
	}
}

func TestLicenseAuditUsesIndividualSources(t *testing.T) {
	c := sbom.Component{Name: "sample", Version: "1.0.0", PURL: "pkg:npm/sample@1.0.0"}
	c.DeclareLicense(sbom.LicenseSourceManifest, "package-lock.json", "Apache License, Version 2.0")
	c.Licenses = append(c.Licenses, sbom.License{SPDXID: "MIT"})
	c.LicenseEvidence = append(c.LicenseEvidence, sbom.LicenseEvidence{Source: sbom.LicenseSourceLicenseFile, Path: "node_modules/sample/LICENSE", Value: "MIT"})
	doc := &sbom.SBOM{Components: []sbom.Component{c}}
	findings, err := license.New().Scan(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}
	rows := buildComponentLicenseAudit(doc, findings)
	if len(rows) != 2 || rows[0].License != "Apache-2.0" || rows[0].Source != sbom.LicenseSourceManifest || rows[1].License != "MIT" || rows[1].Source != sbom.LicenseSourceLicenseFile || rows[1].Confidence != "review" || rows[1].RecommendedChoice != "" {
		t.Fatalf("wrong policy or evidence %+v", rows)
	}
}

func TestLicenseBreakdownCountsAnUnrecognizedNoticeAsUnknown(t *testing.T) {
	covered := sbom.Component{PURL: "pkg:golang/a@v1", Scope: sbom.ScopeProduction, Licenses: []sbom.License{{SPDXID: "MIT"}}}
	gap := covered
	gap.UnknownReason = sbom.ReasonLicenseFileUnrecognized
	got := buildLicenseCoverageBreakdown([]sbom.Component{covered, gap})
	if eco := got.ByEcosystem["golang"]; got.ProductionUnknown != 1 || eco.Detected != 1 || eco.Unknown != 1 {
		t.Fatalf("breakdown %+v, want one covered and one unknown", got)
	}
}
