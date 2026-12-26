package sca

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
)

func npmDoc() *sbom.SBOM {
	return &sbom.SBOM{Components: []sbom.Component{
		{Name: "lodash", Version: "4.17.15", PURL: "pkg:npm/lodash@4.17.15"},
		{Name: "left-pad", Version: "1.0.0", PURL: "pkg:npm/left-pad@1.0.0"},
	}}
}

func vulnWith(component, version string, symbols ...string) vulnerability.Vulnerability {
	return vulnerability.Vulnerability{
		ID: "GHSA-" + component, Component: component, Version: version,
		AffectedSymbols: symbols,
	}
}

func findingFor(id string, v vulnerability.Vulnerability) finding.Finding {
	return finding.Finding{ID: shared.ID(id), DedupKey: vulnDedupKey(v)}
}

// TestJSSymbolSubjectsAreBuiltOnlyForAdvisoriesWithSymbols locks the precondition: Tier-2 asks "which
// export", so an advisory with no affected symbol has no Tier-2 question. Asking it anyway would compare
// a package name against export names and come back not-reached for everything.
func TestJSSymbolSubjectsAreBuiltOnlyForAdvisoriesWithSymbols(t *testing.T) {
	t.Parallel()

	withSymbols := vulnWith("lodash", "4.17.15", "template")
	without := vulnWith("left-pad", "1.0.0")
	findings := []finding.Finding{findingFor("f-1", withSymbols), findingFor("f-2", without)}
	vulns := []vulnerability.Vulnerability{withSymbols, without}

	subs := jsSymbolReachabilitySubjects(findings, vulns, npmDoc())
	if len(subs) != 2 || subs[1].FindingID != "f-2" || len(subs[1].Symbols) != 0 {
		t.Fatalf("the advisory without an export must remain unanswerable, got %+v", subs)
	}
	if subs[0].FindingID != "f-1" {
		t.Fatalf("subject is keyed by the real finding id, got %q", subs[0].FindingID)
	}
	if len(subs[0].Symbols) != 1 || subs[0].Symbols[0] != "pkg:npm/lodash@4.17.15#template" {
		t.Fatalf("symbols = %v, want the exact component purl with the export appended", subs[0].Symbols)
	}
}

// TestAnUnplaceableSymbolDropsTheWholeFinding is the safety rule. The coordinator concludes
// not-reachable when NONE of the symbols it was handed is reached, so keeping the placeable subset would
// seal a finding not-reachable on the strength of the symbols that happened to be interpretable — with
// the one nobody could evaluate silently discarded.
func TestAnUnplaceableSymbolDropsTheWholeFinding(t *testing.T) {
	t.Parallel()

	for _, unplaceable := range []string{"lodash/template", "Class.prototype.method", "*", "with space"} {
		v := vulnWith("lodash", "4.17.15", "template", unplaceable)
		subs := jsSymbolReachabilitySubjects([]finding.Finding{findingFor("f-1", v)}, []vulnerability.Vulnerability{v}, npmDoc())
		if len(subs) != 1 || subs[0].FindingID != "f-1" || len(subs[0].Symbols) != 0 {
			t.Fatalf("an advisory containing %q must remain unanswerable, got %+v", unplaceable, subs)
		}
	}

	// When every symbol IS placeable the subject is built, deduplicated, in the package-qualified form
	// as well as the bare one.
	v := vulnWith("lodash", "4.17.15", "template", "lodash.template", "merge")
	subs := jsSymbolReachabilitySubjects([]finding.Finding{findingFor("f-1", v)}, []vulnerability.Vulnerability{v}, npmDoc())
	if len(subs) != 1 || len(subs[0].Symbols) != 2 {
		t.Fatalf("placeable symbols must deduplicate to two subjects, got %+v", subs)
	}
}

// A component with no exact identity in this document has no subject to answer for — the version the
// advisory names must be the version the SBOM records, or the verdict would be about a different build.
func TestSubjectsNeedAnExactComponentIdentity(t *testing.T) {
	t.Parallel()

	v := vulnWith("lodash", "4.17.21", "template") // a version the document does not contain
	v.PackagePURL = "pkg:npm/lodash@4.17.21"
	if subs := jsSymbolReachabilitySubjects([]finding.Finding{findingFor("f-1", v)}, []vulnerability.Vulnerability{v}, npmDoc()); len(subs) != 1 || len(subs[0].Symbols) != 0 {
		t.Fatalf("a version absent from the document must yield no subject, got %+v", subs)
	}
	if subs := jsSymbolReachabilitySubjects([]finding.Finding{findingFor("f-1", v)}, []vulnerability.Vulnerability{v}, nil); len(subs) != 1 || len(subs[0].Symbols) != 0 {
		t.Fatalf("no document means no subject, got %+v", subs)
	}
	// A non-npm document produces nothing either.
	other := &sbom.SBOM{Components: []sbom.Component{{Name: "flask", Version: "1.0", PURL: "pkg:pypi/flask@1.0"}}}
	if subs := jsSymbolReachabilitySubjects([]finding.Finding{findingFor("f-1", v)}, []vulnerability.Vulnerability{v}, other); len(subs) != 1 || len(subs[0].Symbols) != 0 {
		t.Fatalf("a document with no npm components must yield no subject, got %+v", subs)
	}
}

func TestJSSymbolSubjectsRetainUnanswerableFindings(t *testing.T) {
	for name, tc := range map[string]struct {
		v   vulnerability.Vulnerability
		doc *sbom.SBOM
	}{
		"missing symbols":   {vulnWith("lodash", "4.17.15"), npmDoc()},
		"invalid symbol":    {vulnWith("lodash", "4.17.15", "template", "Class.prototype.method"), npmDoc()},
		"missing component": {vulnWith("lodash", "4.17.21", "template"), npmDoc()},
		"missing document":  {vulnWith("lodash", "4.17.15", "template"), nil},
	} {
		t.Run(name, func(t *testing.T) {
			tc.v.PackagePURL = "pkg:npm/" + tc.v.Component + "@" + tc.v.Version
			got := jsSymbolReachabilitySubjects([]finding.Finding{findingFor("f-1", tc.v)}, []vulnerability.Vulnerability{tc.v}, tc.doc)
			if len(got) != 1 || got[0].FindingID != "f-1" || len(got[0].Symbols) != 0 {
				t.Fatalf("unanswerable finding = %+v, want finding id and no symbols", got)
			}
		})
	}
}

func TestJSCallgraphSubjectsKeepFindingsWithoutSymbols(t *testing.T) {
	js := vulnWith("lodash", "4.17.15")
	js.PackagePURL = "pkg:npm/lodash@4.17.15"
	other := vulnWith("requests", "2.31.0", "requests.get")
	other.PackagePURL = "pkg:pypi/requests@2.31.0"
	unknown := vulnWith("unknown", "1")
	findings := []finding.Finding{findingFor("f-js", js), findingFor("f-py", other), findingFor("f-unknown", unknown)}
	got := jsCallgraphSubjects(findings, []vulnerability.Vulnerability{js, other, unknown})
	if len(got) != 1 || got[0].FindingID != "f-js" || got[0].PackagePURL != js.PackagePURL || len(got[0].Symbols) != 0 {
		t.Fatalf("call graph subjects = %+v", got)
	}
}
