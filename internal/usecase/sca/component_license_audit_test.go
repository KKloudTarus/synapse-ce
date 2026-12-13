package sca

import (
	"fmt"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestComponentLicenseDependencyEvidence(t *testing.T) {
	const direct = "pkg:npm/lib@1"
	cases := []struct {
		component    sbom.Component
		kind, status string
	}{
		{sbom.Component{Name: "lib", Version: "1", PURL: direct}, "DECLARED_DIRECT", "CONFIRMED_DEPENDENCY"},
		{sbom.Component{Name: "lib", Version: "1", PURL: direct + "?variant=other"}, "UNVERIFIED_INVENTORY", "UNVERIFIED_INVENTORY"},
		{sbom.Component{Name: "shared", Version: "1"}, "RESOLVED_TRANSITIVE", "CONFIRMED_DEPENDENCY"},
		{sbom.Component{Name: "standalone"}, "DECLARED_DIRECT", "CONFIRMED_DEPENDENCY"},
		{sbom.Component{Name: "cycle-a"}, "RESOLVED_TRANSITIVE", "CONFIRMED_DEPENDENCY"},
		{sbom.Component{Name: "cycle-b"}, "RESOLVED_TRANSITIVE", "CONFIRMED_DEPENDENCY"},
		{sbom.Component{Name: "self"}, "RESOLVED_TRANSITIVE", "CONFIRMED_DEPENDENCY"},
		{sbom.Component{Name: "internal", FirstParty: true, Location: "app/BOOT-INF/lib/own.jar"}, "INTERNAL_MODULE", "INTERNAL_SOURCE"},
		{sbom.Component{Name: "boot", Locations: []string{"pom.xml", "app/BOOT-INF/lib/boot.jar"}}, "PACKAGED_JAR", "CONFIRMED_PACKAGED"},
		{sbom.Component{Name: "web", Location: "app/WEB-INF/lib/web.jar"}, "PACKAGED_JAR", "CONFIRMED_PACKAGED"},
	}
	doc := &sbom.SBOM{Dependencies: []sbom.Dependency{
		{Ref: "project", DependsOn: []string{direct, direct, "internal", "web"}},
		{Ref: direct, DependsOn: []string{"shared@1", "boot"}},
		{Ref: "other-project", DependsOn: []string{direct, "shared@1"}},
		{Ref: "shared@1"}, {Ref: "standalone"},
		{Ref: "cycle-a", DependsOn: []string{"cycle-b"}}, {Ref: "cycle-b", DependsOn: []string{"cycle-a"}},
		{Ref: "self", DependsOn: []string{"self"}},
	}}
	for _, tc := range cases {
		doc.Components = append(doc.Components, tc.component)
	}
	got := buildComponentLicenseAudit(doc, nil)
	if len(got) != len(cases) {
		t.Fatalf("audit rows = %d, want %d", len(got), len(cases))
	}
	for i, tc := range cases {
		if got[i].DependencyType != tc.kind || got[i].EvidenceStatus != tc.status {
			t.Errorf("%s %s: got %s/%s, want %s/%s", tc.component.Name, tc.component.PURL, got[i].DependencyType, got[i].EvidenceStatus, tc.kind, tc.status)
		}
	}
}

func TestComponentLicenseAuditSnapshotAndPaths(t *testing.T) {
	doc := &sbom.SBOM{
		Components:   []sbom.Component{{Name: "a"}, {Name: "b"}, {Name: "shared", Licenses: []sbom.License{{SPDXID: "GPL-3.0-only"}, {SPDXID: "MIT"}}}},
		Dependencies: []sbom.Dependency{{Ref: "a", DependsOn: []string{"shared"}}, {Ref: "b", DependsOn: []string{"shared"}}},
	}
	policy := []ports.LicenseFinding{
		{License: "MIT", Verdict: ports.LicenseAllow, Severity: "low", PolicyRuleID: "permissive"},
		{License: "GPL-3.0-only", Verdict: ports.LicenseDeny, Severity: "high", PolicyRuleID: "copyleft"},
	}
	audit := buildComponentLicenseAudit(doc, policy)
	if len(audit) != 4 || audit[2].Verdict != ports.LicenseDeny || audit[3].Verdict != ports.LicenseAllow {
		t.Fatalf("license options = %+v", audit)
	}
	for _, row := range audit[2:] {
		if row.DependencyType != "RESOLVED_TRANSITIVE" || row.RecommendedChoice != "MIT" || row.PolicyRuleID != "permissive" || row.EffectiveSeverity != "low" || row.SelectionReason != "Lowest-risk valid OR option" {
			t.Errorf("shared option = %+v", row)
		}
	}
	reports := []vulnerability.Vulnerability{{Component: "shared"}}
	attachDependencyPaths(doc, reports)
	if got := reports[0]; got.Direct || !slices.Equal(got.Path, []string{"a", "shared"}) || !slices.Equal(got.Introducers, []string{"a", "b"}) {
		t.Fatalf("requested path = %v, direct = %t, introducers = %v", got.Path, got.Direct, got.Introducers)
	}
	other := &sbom.SBOM{Components: doc.Components[2:], Dependencies: doc.Dependencies}
	if got := buildComponentLicenseAudit(other, policy)[0].DependencyType; got != "DECLARED_DIRECT" {
		t.Errorf("synthetic roots: %s", got)
	}
	other.Dependencies = nil
	if got := buildComponentLicenseAudit(other, policy)[0].DependencyType; got != "UNVERIFIED_INVENTORY" {
		t.Errorf("empty graph: %s", got)
	}
	doc.Dependencies = append(doc.Dependencies, sbom.Dependency{Ref: "app", ProjectRoot: true, DependsOn: []string{"shared"}})
	if got := buildComponentLicenseAudit(doc, policy)[2].DependencyType; got != "DECLARED_DIRECT" {
		t.Fatalf("explicit direct dependency also used transitively: %s", got)
	}
}

func BenchmarkComponentLicenseAudit(b *testing.B) {
	doc := &sbom.SBOM{}
	for i := range 1024 {
		id := fmt.Sprintf("pkg:npm/lib-%d@1", i)
		doc.Components = append(doc.Components, sbom.Component{PURL: id, Location: "package-lock.json"})
		if i > 0 {
			doc.Dependencies = append(doc.Dependencies, sbom.Dependency{Ref: doc.Components[(i-1)/2].PURL, DependsOn: []string{id}})
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		if rows := buildComponentLicenseAudit(doc, nil); len(rows) != len(doc.Components) || rows[len(rows)-1].DependencyType != "RESOLVED_TRANSITIVE" {
			b.Fatal("incomplete license audit")
		}
	}
}
