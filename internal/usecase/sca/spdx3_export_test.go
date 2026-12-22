package sca

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	spdx3SchemaURL    = "https://spdx.org/schema/3.0.1/spdx-json-schema.json"
	spdx3SchemaSHA256 = "582c64e809d5b3ef9bd0c4de13a32391b47b0284a3e8d199569fb96f649234b1"
)

// notBlankNodeIRI stands in for the schema's one ECMAScript lookahead, ^(?!_:).+:.+ (an IRI that is not a
// blank node), which Go's regexp cannot compile.
type notBlankNodeIRI struct{ re *regexp.Regexp }

func (m notBlankNodeIRI) MatchString(s string) bool {
	return !strings.HasPrefix(s, "_:") && m.re.MatchString(s)
}
func (notBlankNodeIRI) String() string { return "^(?!_:).+:.+" }

func spdx3RegexpEngine(pattern string) (jsonschema.Regexp, error) {
	if pattern == "^(?!_:).+:.+" {
		return notBlankNodeIRI{re: regexp.MustCompile("^.+:.+")}, nil
	}
	return regexp.Compile(pattern)
}

func spdx3Schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "spdx-3.0.1", "spdx-json-schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseRegexpEngine(spdx3RegexpEngine)
	if err := compiler.AddResource(spdx3SchemaURL, document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(spdx3SchemaURL)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestSPDX3SchemaIsTheOfficialCopy(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "spdx-3.0.1", "spdx-json-schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != spdx3SchemaSHA256 {
		t.Fatalf("vendored SPDX 3.0.1 schema sha256 = %s, want %s", got, spdx3SchemaSHA256)
	}
}

// spdx3Fixture is an inventory with every edge kind the SPDX 2.3 export translates, every license shape, and
// two packages that share one dependency ID (so their edges cannot be exported).
func spdx3Fixture() *sbom.SBOM {
	return &sbom.SBOM{
		Source: importedCycloneDXSource,
		Components: []sbom.Component{
			{Name: "app", Version: "1.0.0", PURL: "pkg:npm/app@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT", Name: "MIT", Category: sbom.LicensePermissive}}},
			{Name: "lib", Version: "2.0.0", PURL: "pkg:npm/lib@2.0.0", Supplier: "Lib Org", SHA1: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
				Licenses: []sbom.License{{SPDXID: "Apache-2.0", Name: "Apache-2.0", Category: sbom.LicensePermissive}, {SPDXID: "MIT OR ISC", Name: "MIT OR ISC", Category: sbom.LicensePermissive}}},
			{Name: "devtool", Version: "3.0.0", PURL: "pkg:npm/devtool@3.0.0", Licenses: []sbom.License{{SPDXID: "proprietary", Name: "proprietary", Category: sbom.LicenseProprietary}}},
			{Name: "testkit", Version: "4.0.0", PURL: "pkg:npm/testkit@4.0.0", Licenses: []sbom.License{{SPDXID: "SEE LICENSE IN LICENSE.md", Name: "SEE LICENSE IN LICENSE.md", Category: sbom.LicenseUnknown}}},
			{Name: "opt", Version: "5.0.0", PURL: "pkg:npm/opt@5.0.0", Licenses: []sbom.License{{Name: "NOASSERTION"}}},
			{Name: "provided", Version: "6.0.0", PURL: "pkg:maven/g/provided@6.0.0", Licenses: []sbom.License{{Name: "Custom Corp License"}}},
			{Name: "unlicensed", Version: "7.0.0", PURL: "pkg:npm/unlicensed@7.0.0"},
			{Name: "twin", Version: "1.0.0", DependencyRef: "shared-ref"},
			{Name: "twin", Version: "1.0.1", DependencyRef: "shared-ref"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "project-root", ProjectRoot: true, DependsOn: []string{"pkg:npm/app@1.0.0"}},
			{Ref: "pkg:npm/app@1.0.0", DependsOn: []string{"pkg:npm/lib@2.0.0", "pkg:npm/unlicensed@7.0.0", "shared-ref", "pkg:npm/app@1.0.0"}},
			{Ref: "pkg:npm/app@1.0.0", Scope: sbom.ScopeDevelopment, DependsOn: []string{"pkg:npm/devtool@3.0.0"}},
			{Ref: "pkg:npm/app@1.0.0", Scope: sbom.ScopeTest, DependsOn: []string{"pkg:npm/testkit@4.0.0"}},
			{Ref: "pkg:npm/lib@2.0.0", Optional: true, DependsOn: []string{"pkg:npm/opt@5.0.0"}},
			{Ref: "pkg:npm/lib@2.0.0", Optional: true, Scope: sbom.ScopeDevelopment, DependsOn: []string{"pkg:npm/devtool@3.0.0"}},
			{Ref: "pkg:npm/lib@2.0.0", Scope: "provided", DependsOn: []string{"pkg:maven/g/provided@6.0.0"}},
		},
	}
}

func marshalSPDX3(t *testing.T, doc *sbom.SBOM) []byte {
	t.Helper()
	out, err := json.MarshalIndent(buildSPDX3(doc, "app", time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSPDX3ExportsValidateAgainstTheOfficialSchema(t *testing.T) {
	schema := spdx3Schema(t)
	cases := map[string]*sbom.SBOM{
		"no scan inventory":            nil,
		"empty inventory":              {},
		"every edge and license shape": spdx3Fixture(),
		"subject component":            spdxFixtures()["imported document with a subject component"],
		"declared subject":             spdxFixtures()["imported document with a declared subject"],
		"random graph":                 spdx3RandomGraph(7, 120),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			raw := marshalSPDX3(t, doc)
			document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(document); err != nil {
				t.Fatalf("export violates the SPDX 3.0.1 schema: %v\n%s", err, raw)
			}
		})
	}
	t.Run("the schema rejects an invalid relationship", func(t *testing.T) {
		raw := bytes.Replace(marshalSPDX3(t, spdx3Fixture()), []byte(`"relationshipType": "dependsOn"`), []byte(`"relationshipType": "DEPENDS_ON"`), 1)
		document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(document); err == nil {
			t.Fatal("the schema accepted an SPDX 2.3 relationship type, so it does not check relationships")
		}
	})
}

type spdx3Node struct {
	Type              string   `json:"type"`
	SpdxID            string   `json:"spdxId"`
	Name              string   `json:"name"`
	Comment           string   `json:"comment"`
	From              string   `json:"from"`
	RelationshipType  string   `json:"relationshipType"`
	To                []string `json:"to"`
	Scope             string   `json:"scope"`
	LicenseExpression string   `json:"simplelicensing_licenseExpression"`
	Element           []string `json:"element"`
	RootElement       []string `json:"rootElement"`
	Profiles          []string `json:"profileConformance"`
}

func spdx3Nodes(t *testing.T, raw []byte) []spdx3Node {
	t.Helper()
	var document struct {
		Graph []spdx3Node `json:"@graph"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	return document.Graph
}

// spdx3PackageKey reduces a package identifier from either export to the part both share (index and hash), or
// "project" for the project package.
func spdx3PackageKey(id string) string {
	if strings.HasPrefix(id, "SPDXRef-Project-") || strings.HasPrefix(id, spdx3IRIBase+"pkg:project-") {
		return "project"
	}
	if key, ok := strings.CutPrefix(id, "SPDXRef-Package-"); ok {
		return key
	}
	if key, ok := strings.CutPrefix(id, spdx3IRIBase+"pkg:"); ok {
		return key
	}
	return ""
}

// edges23 lists every SPDX 2.3 relationship between packages, the project included, as from > to [kind].
func edges23(doc *sbom.SBOM) []string {
	var out []string
	for _, r := range buildSPDX(doc, "app", time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)).Relationships {
		from, to := spdx3PackageKey(r.SPDXElementID), spdx3PackageKey(r.RelatedSPDXElement)
		if from == "" || to == "" {
			continue
		}
		switch r.RelationshipType {
		case "CONTAINS":
			out = append(out, from+" > "+to+" [contains]")
		case "DEPENDS_ON":
			out = append(out, from+" > "+to+" [runtime]")
		case "DEV_DEPENDENCY_OF":
			out = append(out, to+" > "+from+" [development]")
		case "TEST_DEPENDENCY_OF":
			out = append(out, to+" > "+from+" [test]")
		case "OPTIONAL_DEPENDENCY_OF":
			out = append(out, to+" > "+from+" [optional]")
		case "PROVIDED_DEPENDENCY_OF":
			out = append(out, to+" > "+from+" [provided]")
		}
	}
	slices.Sort(out)
	return out
}

func edges3(t *testing.T, raw []byte) []string {
	t.Helper()
	var out []string
	for _, n := range spdx3Nodes(t, raw) {
		if n.Type != "Relationship" && n.Type != "LifecycleScopedRelationship" {
			continue
		}
		from := spdx3PackageKey(n.From)
		for _, target := range n.To {
			to := spdx3PackageKey(target)
			if from == "" || to == "" {
				continue
			}
			kind := ""
			switch {
			case n.RelationshipType == "dependsOn" && n.Type == "Relationship":
				kind = "runtime"
			case n.RelationshipType == "dependsOn":
				kind = n.Scope
			case n.RelationshipType == "contains":
				kind = "contains"
			case n.RelationshipType == "hasOptionalDependency":
				kind = "optional"
			case n.RelationshipType == "hasProvidedDependency":
				kind = "provided"
			default:
				t.Fatalf("unexpected package relationship %+v", n)
			}
			out = append(out, from+" > "+to+" ["+kind+"]")
		}
	}
	slices.Sort(out)
	return out
}

func TestSPDX3CarriesTheSPDX23PackageEdges(t *testing.T) {
	cases := map[string]*sbom.SBOM{"every edge kind": spdx3Fixture()}
	for name, doc := range spdxFixtures() {
		if doc != nil && len(doc.Components) > 0 {
			cases[name] = doc
		}
	}
	for seed := range uint64(20) {
		cases[fmt.Sprintf("random graph %d", seed)] = spdx3RandomGraph(seed, 80)
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			want := edges23(doc)
			got := edges3(t, marshalSPDX3(t, doc))
			if len(want) == 0 {
				t.Fatal("fixture has no SPDX 2.3 edges")
			}
			if !slices.Equal(got, want) {
				t.Fatalf("SPDX 3.0.1 edges differ from SPDX 2.3\n got %d: %v\nwant %d: %v", len(got), got, len(want), want)
			}
		})
	}
	t.Run("fixture covers every 2.3 relationship type", func(t *testing.T) {
		kinds := map[string]bool{}
		for _, e := range edges23(spdx3Fixture()) {
			kinds[e[strings.LastIndex(e, "[")+1:len(e)-1]] = true
		}
		for _, k := range []string{"runtime", "development", "test", "optional", "provided"} {
			if !kinds[k] {
				t.Errorf("fixture has no %s edge", k)
			}
		}
	})
}

// spdx3RandomGraph is a seeded inventory with random runtime, development, test, optional and provided edges.
func spdx3RandomGraph(seed uint64, n int) *sbom.SBOM {
	rng := rand.New(rand.NewPCG(seed, 2391))
	doc := &sbom.SBOM{}
	for i := range n {
		doc.Components = append(doc.Components, sbom.Component{Name: fmt.Sprintf("p%03d", i), Version: "1.0.0", PURL: fmt.Sprintf("pkg:npm/p%03d@1.0.0", i)})
	}
	scopes := []string{"", "", "", sbom.ScopeDevelopment, sbom.ScopeTest, "provided"}
	for _, scope := range scopes {
		doc.Dependencies = append(doc.Dependencies, sbom.Dependency{
			Ref: "project-root", ProjectRoot: true, Scope: scope, DependsOn: []string{doc.Components[rng.IntN(n)].PURL},
		})
	}
	for i := range n {
		var targets []string
		for range rng.IntN(5) {
			targets = append(targets, doc.Components[rng.IntN(n)].PURL)
		}
		if len(targets) == 0 {
			continue
		}
		doc.Dependencies = append(doc.Dependencies, sbom.Dependency{
			Ref:       doc.Components[i].PURL,
			DependsOn: targets,
			Scope:     scopes[rng.IntN(len(scopes))],
			Optional:  rng.IntN(6) == 0,
		})
	}
	return doc
}

func TestSPDX3License(t *testing.T) {
	cases := []struct {
		name     string
		licenses []sbom.License
		want     string
	}{
		{"none recorded", nil, ""},
		{"resolved identifier", []sbom.License{{SPDXID: "MIT", Category: sbom.LicensePermissive}}, "MIT"},
		{"identifier without a category", []sbom.License{{SPDXID: "BSD-3-Clause"}}, "BSD-3-Clause"},
		{"compound expression alone", []sbom.License{{SPDXID: "MIT OR Apache-2.0", Category: sbom.LicensePermissive}}, "(MIT OR Apache-2.0)"},
		{"two licenses", []sbom.License{{SPDXID: "Apache-2.0", Category: sbom.LicensePermissive}, {SPDXID: "MIT OR ISC", Category: sbom.LicensePermissive}}, "Apache-2.0 AND (MIT OR ISC)"},
		{"proprietary", []sbom.License{{SPDXID: "proprietary", Category: sbom.LicenseProprietary}}, "LicenseRef-proprietary"},
		{"unresolved value", []sbom.License{{SPDXID: "SEE LICENSE IN LICENSE.md", Category: sbom.LicenseUnknown}}, "LicenseRef-SEE-LICENSE-IN-LICENSE.md-" + hash12("SEE LICENSE IN LICENSE.md")},
		{"name only", []sbom.License{{Name: "Custom Corp License"}}, "LicenseRef-Custom-Corp-License-" + hash12("Custom Corp License")},
		{"existing LicenseRef kept", []sbom.License{{SPDXID: "LicenseRef-acme", Category: sbom.LicenseProprietary}}, "LicenseRef-acme"},
		{"raw value only", []sbom.License{{RawValue: "Some License"}}, "LicenseRef-Some-License-" + hash12("Some License")},
		{"no-assertion placeholders", []sbom.License{{Name: "NOASSERTION"}, {Name: "none"}, {SPDXID: "UNKNOWN", Category: sbom.LicenseUnknown}}, ""},
		{"duplicates collapse", []sbom.License{{SPDXID: "MIT"}, {SPDXID: "MIT"}}, "MIT"},
		{"known beside a placeholder", []sbom.License{{SPDXID: "MIT"}, {Name: "NOASSERTION"}}, "MIT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := spdx3License(sbom.Component{Licenses: tc.licenses}); got != tc.want {
				t.Fatalf("spdx3License = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSPDX3DeclaresRecordedLicenses(t *testing.T) {
	nodes := spdx3Nodes(t, marshalSPDX3(t, spdx3Fixture()))
	names := map[string]string{}
	expressions := map[string]string{}
	var document spdx3Node
	for _, n := range nodes {
		switch n.Type {
		case "software_Package":
			names[n.SpdxID] = n.Name + "@" + spdx3PackageKey(n.SpdxID)
		case "simplelicensing_LicenseExpression":
			expressions[n.SpdxID] = n.LicenseExpression
		case "SpdxDocument":
			document = n
		}
	}
	declared := map[string]string{}
	for _, n := range nodes {
		if n.RelationshipType != "hasDeclaredLicense" {
			continue
		}
		if len(n.To) != 1 || expressions[n.To[0]] == "" {
			t.Fatalf("declared license points at no expression: %+v", n)
		}
		name := names[n.From]
		declared[name[:strings.Index(name, "@")]] = expressions[n.To[0]]
		if !slices.Contains(document.Element, n.SpdxID) || !slices.Contains(document.Element, n.To[0]) {
			t.Errorf("license relationship %s or its expression is missing from the document elements", n.SpdxID)
		}
	}
	want := map[string]string{
		"app":      "MIT",
		"lib":      "Apache-2.0 AND (MIT OR ISC)",
		"devtool":  "LicenseRef-proprietary",
		"testkit":  "LicenseRef-SEE-LICENSE-IN-LICENSE.md-" + hash12("SEE LICENSE IN LICENSE.md"),
		"provided": "LicenseRef-Custom-Corp-License-" + hash12("Custom Corp License"),
	}
	if len(declared) != len(want) {
		t.Fatalf("declared licenses = %v, want %v", declared, want)
	}
	for pkg, expr := range want {
		if declared[pkg] != expr {
			t.Errorf("%s declares %q, want %q", pkg, declared[pkg], expr)
		}
	}
	for _, unasserted := range []string{"opt", "unlicensed", "twin"} {
		if _, ok := declared[unasserted]; ok {
			t.Errorf("%s has no recorded license but declares %q", unasserted, declared[unasserted])
		}
	}
	for _, n := range nodes {
		if n.RelationshipType == "hasConcludedLicense" {
			t.Fatalf("export asserts a concluded license: %+v", n)
		}
	}
	if !slices.Contains(document.Profiles, "simpleLicensing") {
		t.Errorf("profiles %v omit simpleLicensing though licenses are declared", document.Profiles)
	}
}

func TestSPDX3StatesWhatItLeavesOut(t *testing.T) {
	var document spdx3Node
	for _, n := range spdx3Nodes(t, marshalSPDX3(t, spdx3Fixture())) {
		if n.Type == "SpdxDocument" {
			document = n
		}
	}
	for _, want := range []string{
		"same edges as the SPDX 2.3 export",
		// The maven package is a dependency of lib, so it is known to be transitive.
		"direct dependencies of the project: (no purl). ",
		"no concluded license is asserted",
		"LicenseRef- identifier stands for a recorded value",
		// The edge to the shared dependency ID cannot be exported.
		"1 recorded dependency edge(s) were left out",
		// devtool (proprietary), testkit (unresolved) and provided (name only).
		"3 package(s) declare a license with a LicenseRef- identifier",
		// opt (NOASSERTION), unlicensed and both twins.
		"4 package(s) have no recorded license",
	} {
		if !strings.Contains(document.Comment, want) {
			t.Errorf("document comment %q does not say %q", document.Comment, want)
		}
	}
	for _, n := range spdx3Nodes(t, marshalSPDX3(t, &sbom.SBOM{})) {
		if n.Type == "SpdxDocument" && (strings.Contains(n.Comment, "left out") || strings.Contains(n.Comment, "does not record") || strings.Contains(n.Comment, "have no recorded license") || strings.Contains(n.Comment, "package(s) declare")) {
			t.Errorf("empty inventory reports omissions: %q", n.Comment)
		}
	}
}

// TestStoredScanExportsMatchAcrossSPDXVersions reproduces the issue: the same stored scan exported as SPDX
// 2.3 and SPDX 3.0.1 must carry the same package edges and the same set of licensed packages.
func TestStoredScanExportsMatchAcrossSPDXVersions(t *testing.T) {
	stored, err := json.Marshal(ScanResult{Target: "app", SBOM: spdx3Fixture()})
	if err != nil {
		t.Fatal(err)
	}
	store := memory.NewScanResultStore()
	if err := store.SaveResult(t.Context(), "assessment", stored); err != nil {
		t.Fatal(err)
	}
	service := Service{results: store}
	raw23, err := service.SPDX(t.Context(), "assessment")
	if err != nil {
		t.Fatal(err)
	}
	raw3, err := service.SPDX3(t.Context(), "assessment")
	if err != nil {
		t.Fatal(err)
	}
	var doc23 spdxDoc
	if err := json.Unmarshal(raw23, &doc23); err != nil {
		t.Fatal(err)
	}
	var edges23Count, licensed23 int
	for _, r := range doc23.Relationships {
		if r.RelationshipType == "DESCRIBES" || r.RelationshipType == "CONTAINS" {
			continue
		}
		edges23Count++
	}
	for _, p := range doc23.Packages {
		if p.LicenseDeclared != "NOASSERTION" {
			licensed23++
		}
	}
	var edges3Count, licensed3 int
	for _, n := range spdx3Nodes(t, raw3) {
		switch {
		case n.RelationshipType == "hasDeclaredLicense":
			licensed3++
		case (n.Type == "Relationship" || n.Type == "LifecycleScopedRelationship") && n.RelationshipType != "contains":
			edges3Count++
		}
	}
	if edges3Count == 0 || edges3Count != edges23Count {
		t.Fatalf("SPDX 3.0.1 has %d edges, SPDX 2.3 has %d", edges3Count, edges23Count)
	}
	if licensed3 == 0 || licensed3 != licensed23 {
		t.Fatalf("SPDX 3.0.1 declares %d licenses, SPDX 2.3 declares %d", licensed3, licensed23)
	}
}

// An importer's project rows and an imported subject both mark direct dependencies, and the document describes
// that project.
func TestSPDX3MarksTheDirectDependenciesOfTheProject(t *testing.T) {
	fixtures := spdxFixtures()
	for name, tc := range map[string]struct {
		project string
		direct  []string
		gaps    string
	}{
		"owned producer with project rows":           {"app", []string{"direct-dev development", "direct-prod"}, ""},
		"imported document with a subject component": {"service", []string{"lib"}, ""},
		"imported document with a declared subject":  {"portal", []string{"lib"}, ""},
		"syft producer without project rows":         {"app", nil, "pypi"},
		"empty inventory":                            {"app", nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			nodes := spdx3Nodes(t, marshalSPDX3(t, fixtures[name]))
			names := map[string]string{}
			var document spdx3Node
			for _, n := range nodes {
				switch n.Type {
				case "software_Package":
					names[n.SpdxID] = n.Name
				case "SpdxDocument":
					document = n
				}
			}
			if len(document.RootElement) != 1 || names[document.RootElement[0]] != tc.project {
				t.Fatalf("document describes %v, want only %q", document.RootElement, tc.project)
			}
			root := document.RootElement[0]
			if !slices.Contains(document.Element, root) {
				t.Error("the project is missing from the document elements")
			}
			var direct []string
			for _, n := range nodes {
				if n.From == root && n.RelationshipType == "dependsOn" {
					direct = append(direct, strings.TrimSpace(names[n.To[0]]+" "+n.Scope))
				}
			}
			slices.Sort(direct)
			if !slices.Equal(direct, tc.direct) {
				t.Errorf("direct dependencies = %v, want %v", direct, tc.direct)
			}
			if gaps := spdxCommentGaps(document.Comment); gaps != tc.gaps {
				t.Errorf("comment names %q, want %q", gaps, tc.gaps)
			}
			if strings.Contains(document.Comment, "left out") {
				t.Errorf("comment reports a dropped edge: %q", document.Comment)
			}
		})
	}
}

// The project package carries the version and package URL of an imported subject, as in SPDX 2.3.
func TestSPDX3ProjectKeepsTheVersionAndPURLOfItsSubject(t *testing.T) {
	doc := &sbom.SBOM{DeclaredSubject: &sbom.Component{Name: "portal", Version: "9.0.0", PURL: "pkg:generic/portal@9.0.0"}}
	for _, n := range buildSPDX3(doc, "app", time.Unix(0, 0).UTC()).Graph {
		if pkg, ok := n.(spdx3Package); ok && pkg.Name == "portal" {
			if pkg.PackageVersion != "9.0.0" || pkg.PackageURL != "pkg:generic/portal@9.0.0" {
				t.Fatalf("project version %q, package URL %q", pkg.PackageVersion, pkg.PackageURL)
			}
			return
		}
	}
	t.Fatal("the export has no project package")
}
