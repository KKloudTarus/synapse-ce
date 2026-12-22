package sca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
)

const spdxSchemaSHA256 = "4126dc29f15e92feec92e9622f4939131ad58b125d6f578aa93e980a6e6f3212"

// spdxDescribed returns the package the document describes: the scanned project.
func spdxDescribed(doc spdxDoc) string {
	for _, rel := range doc.Relationships {
		if rel.SPDXElementID == "SPDXRef-DOCUMENT" && rel.RelationshipType == "DESCRIBES" {
			return rel.RelatedSPDXElement
		}
	}
	return ""
}

// spdxInventoryPackages returns the exported packages other than the project.
func spdxInventoryPackages(doc spdxDoc) []spdxPackage {
	root := spdxDescribed(doc)
	var out []spdxPackage
	for _, pkg := range doc.Packages {
		if pkg.SPDXID != root {
			out = append(out, pkg)
		}
	}
	return out
}

// spdxProjectEdges lists "<type> <package name>" for every relationship between the project and a package,
// read in the direction the relationship runs, CONTAINS excluded.
func spdxProjectEdges(doc spdxDoc) []string {
	root := spdxDescribed(doc)
	names := map[string]string{}
	for _, pkg := range doc.Packages {
		names[pkg.SPDXID] = pkg.Name
	}
	var out []string
	for _, rel := range doc.Relationships {
		switch {
		case rel.RelationshipType == "CONTAINS" || rel.RelationshipType == "DESCRIBES":
		case rel.SPDXElementID == root:
			out = append(out, "project "+rel.RelationshipType+" "+names[rel.RelatedSPDXElement])
		case rel.RelatedSPDXElement == root:
			out = append(out, names[rel.SPDXElementID]+" "+rel.RelationshipType+" project")
		}
	}
	sort.Strings(out)
	return out
}

func spdxSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "spdx-2.3", "spdx-schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	const location = "http://spdx.org/rdf/terms/2.3"
	if err := compiler.AddResource(location, document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(location)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestVendoredSPDXSchemaProvenance(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "spdx-2.3", "spdx-schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != spdxSchemaSHA256 {
		t.Fatalf("vendored SPDX 2.3 schema sha256 = %s, want %s", got, spdxSchemaSHA256)
	}
}

// exportStoredSPDX runs the export the HTTP route serves: the latest stored scan result through Service.SPDX.
func exportStoredSPDX(t *testing.T, result ScanResult) []byte {
	t.Helper()
	stored, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	store := memory.NewScanResultStore()
	if err := store.SaveResult(t.Context(), "assessment", stored); err != nil {
		t.Fatal(err)
	}
	out, err := (&Service{results: store}).SPDX(t.Context(), "assessment")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func spdxFixtures() map[string]*sbom.SBOM {
	return map[string]*sbom.SBOM{
		"no inventory":    nil,
		"empty inventory": {Source: "ownsbom"},
		"owned producer with project rows": {
			Source: "ownsbom",
			Components: []sbom.Component{
				{Name: "direct-prod", Version: "1.0.0", PURL: "pkg:npm/direct-prod@1.0.0", Location: "/w/package-lock.json", Licenses: []sbom.License{{SPDXID: "MIT"}}},
				{Name: "direct-dev", Version: "2.0.0", PURL: "pkg:npm/direct-dev@2.0.0", Location: "/w/package-lock.json", Supplier: "acme"},
				{Name: "transitive", Version: "3.0.0", PURL: "pkg:npm/transitive@3.0.0", Location: "/w/package-lock.json", SHA1: "0123456789abcdef0123456789abcdef01234567"},
			},
			Dependencies: []sbom.Dependency{
				{Ref: "app", ProjectRoot: true, DependsOn: []string{"pkg:npm/direct-prod@1.0.0"}},
				{Ref: "app", ProjectRoot: true, Scope: sbom.ScopeDevelopment, DependsOn: []string{"pkg:npm/direct-dev@2.0.0"}},
				{Ref: "pkg:npm/direct-prod@1.0.0", DependsOn: []string{"pkg:npm/transitive@3.0.0"}},
			},
		},
		"syft producer without project rows": {
			Source: "syft", GeneratorVersion: "1.18.1",
			Components: []sbom.Component{
				{Name: "a", Version: "1", PURL: "pkg:pypi/a@1"},
				{Name: "b", Version: "2", PURL: "pkg:pypi/b@2"},
			},
			Dependencies: []sbom.Dependency{{Ref: "pkg:pypi/a@1", DependsOn: []string{"pkg:pypi/b@2"}}},
		},
		"imported document with a subject component": {
			Source: "imported-cyclonedx", GeneratorVersion: "cdxgen/10.9.4",
			Components: []sbom.Component{
				{Name: "service", Version: "4.2.0", PURL: "pkg:generic/service@4.2.0", MetadataSubject: true},
				{Name: "lib", Version: "1.1.0", PURL: "pkg:maven/org.example/lib@1.1.0"},
			},
			Dependencies: []sbom.Dependency{{Ref: "pkg:generic/service@4.2.0", ProjectRoot: true, DependsOn: []string{"pkg:maven/org.example/lib@1.1.0"}}},
		},
		"imported document with a declared subject": {
			Source:          "imported-cyclonedx",
			DeclaredSubject: &sbom.Component{Name: "portal", Version: "9.0.0", DependencyRef: "subject-ref"},
			Components:      []sbom.Component{{Name: "lib", Version: "1.0.0", PURL: "pkg:npm/lib@1.0.0"}},
			Dependencies:    []sbom.Dependency{{Ref: "subject-ref", DependsOn: []string{"pkg:npm/lib@1.0.0"}}},
		},
	}
}

func TestSPDXExportMatchesOfficialSchema(t *testing.T) {
	schema := spdxSchema(t)
	for name, doc := range spdxFixtures() {
		t.Run(name, func(t *testing.T) {
			raw := exportStoredSPDX(t, ScanResult{SBOM: doc, Target: "github.com/org/app", VulnDBSnapshot: "osv@2026-12-22T00:00:00Z"})
			document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(document); err != nil {
				t.Fatalf("export violates the SPDX 2.3 schema: %v\n%s", err, raw)
			}
			var shape map[string]json.RawMessage
			if err := json.Unmarshal(raw, &shape); err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"packages", "relationships"} {
				if !bytes.HasPrefix(bytes.TrimSpace(shape[field]), []byte("[")) {
					t.Errorf("%s = %s, want a JSON array", field, shape[field])
				}
			}
			var parsed spdxDoc
			if err := json.Unmarshal(raw, &parsed); err != nil {
				t.Fatal(err)
			}
			if spdxDescribed(parsed) == "" {
				t.Fatal("the document describes no package")
			}
		})
	}
}

func TestSPDXEmptyInventoryDescribesOnlyTheProject(t *testing.T) {
	for _, doc := range []*sbom.SBOM{nil, {Source: "ownsbom"}} {
		got := buildSPDX(doc, "github.com/org/app", time.Unix(0, 0).UTC())
		if len(got.Packages) != 1 || got.Packages[0].Name != "github.com/org/app" {
			t.Fatalf("packages = %+v, want only the project", got.Packages)
		}
		want := []spdxRelation{{SPDXElementID: "SPDXRef-DOCUMENT", RelationshipType: "DESCRIBES", RelatedSPDXElement: got.Packages[0].SPDXID}}
		if !slices.Equal(got.Relationships, want) {
			t.Fatalf("relationships = %+v, want %+v", got.Relationships, want)
		}
		if got.CreationInfo.Comment != "" {
			t.Fatalf("an empty inventory needs no comment, got %q", got.CreationInfo.Comment)
		}
	}
}

func TestSPDXSeparatesDirectFromTransitiveDependencies(t *testing.T) {
	fixtures := spdxFixtures()
	cases := []struct {
		name    string
		project string
		edges   []string
		gaps    string // package types the comment names
	}{
		{
			name:    "owned producer with project rows",
			project: "github.com/org/app",
			edges:   []string{"direct-dev DEV_DEPENDENCY_OF project", "project DEPENDS_ON direct-prod"},
		},
		{
			name:    "syft producer without project rows",
			project: "github.com/org/app",
			gaps:    "pypi",
		},
		{
			name:    "imported document with a subject component",
			project: "service",
			edges:   []string{"project DEPENDS_ON lib"},
		},
		{
			name:    "imported document with a declared subject",
			project: "portal",
			edges:   []string{"project DEPENDS_ON lib"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := fixtures[tc.name]
			got := buildSPDX(doc, "github.com/org/app", time.Unix(0, 0).UTC())
			root := spdxDescribed(got)
			var project spdxPackage
			for _, pkg := range got.Packages {
				if pkg.SPDXID == root {
					project = pkg
				}
			}
			if project.Name != tc.project {
				t.Fatalf("project = %q, want %q", project.Name, tc.project)
			}
			if edges := spdxProjectEdges(got); !slices.Equal(edges, tc.edges) {
				t.Fatalf("project edges = %v, want %v", edges, tc.edges)
			}
			contained := 0
			for _, rel := range got.Relationships {
				if rel.RelationshipType == "CONTAINS" {
					if rel.SPDXElementID != root {
						t.Fatalf("CONTAINS from %s, want the project %s", rel.SPDXElementID, root)
					}
					contained++
				}
			}
			if inventory := len(spdxInventoryPackages(got)); contained != inventory {
				t.Fatalf("project contains %d packages, inventory has %d", contained, inventory)
			}
			if gaps := spdxCommentGaps(got.CreationInfo.Comment); gaps != tc.gaps {
				t.Fatalf("comment names %q, want %q", gaps, tc.gaps)
			}
			// CycloneDX marks the same direct set from the same stored graph.
			cdx := buildCycloneDX(doc, "github.com/org/app", time.Unix(0, 0).UTC())
			names := map[string]string{}
			for _, c := range cdx.Components {
				names[c.BOMRef] = c.Name
			}
			var cdxDirect []string
			for _, row := range cdx.Dependencies {
				if row.Ref == cdx.Metadata.Component.BOMRef {
					for _, ref := range row.DependsOn {
						cdxDirect = append(cdxDirect, names[ref])
					}
				}
			}
			var spdxDirect []string
			for _, rel := range got.Relationships {
				switch {
				case rel.SPDXElementID == root && rel.RelationshipType != "CONTAINS" && rel.RelationshipType != "DESCRIBES":
					spdxDirect = append(spdxDirect, packageName(got, rel.RelatedSPDXElement))
				case rel.RelatedSPDXElement == root && rel.SPDXElementID != "SPDXRef-DOCUMENT":
					spdxDirect = append(spdxDirect, packageName(got, rel.SPDXElementID))
				}
			}
			slices.Sort(cdxDirect)
			slices.Sort(spdxDirect)
			if tc.name != "imported document with a declared subject" && !slices.Equal(spdxDirect, cdxDirect) {
				t.Fatalf("SPDX direct = %v, CycloneDX direct = %v", spdxDirect, cdxDirect)
			}
		})
	}
}

// spdxCommentGaps returns the package types an export's comment names, or "" when it names none.
func spdxCommentGaps(comment string) string {
	_, rest, _ := strings.Cut(comment, "direct dependencies of the project: ")
	types, _, _ := strings.Cut(rest, ". ")
	return types
}

// In an imported document, packages the project reaches only through another package type are transitive.
func TestSPDXCommentCountsPackagesReachedFromTheProject(t *testing.T) {
	const app, lib, tool, sys, orphan = "pkg:npm/app@1.0.0", "pkg:npm/lib@1.0.0", "pkg:golang/example.com/tool@v1.0.0", "pkg:golang/example.com/sys@v1.0.0", "pkg:golang/example.com/orphan@v1.0.0"
	doc := func(extra ...sbom.Component) *sbom.SBOM {
		return &sbom.SBOM{
			Source: "imported-cyclonedx",
			Components: append([]sbom.Component{
				{Name: "app", Version: "1.0.0", PURL: app, MetadataSubject: true},
				{Name: "lib", Version: "1.0.0", PURL: lib},
				{Name: "example.com/tool", Version: "v1.0.0", PURL: tool},
				{Name: "example.com/sys", Version: "v1.0.0", PURL: sys},
			}, extra...),
			Dependencies: []sbom.Dependency{
				{Ref: app, ProjectRoot: true, DependsOn: []string{lib}},
				{Ref: lib, DependsOn: []string{tool}},
				{Ref: tool, DependsOn: []string{sys}},
				{Ref: sys, DependsOn: []string{tool, app}},
			},
		}
	}
	for want, d := range map[string]*sbom.SBOM{
		"":       doc(),
		"golang": doc(sbom.Component{Name: "example.com/orphan", Version: "v1.0.0", PURL: orphan}),
	} {
		at := time.Unix(0, 0).UTC()
		if gaps := spdxCommentGaps(buildSPDX(d, "app", at).CreationInfo.Comment); gaps != want {
			t.Errorf("spdx 2.3 comment names %q, want %q", gaps, want)
		}
		for _, n := range spdx3Nodes(t, marshalSPDX3(t, d)) {
			if gaps := spdxCommentGaps(n.Comment); n.Type == "SpdxDocument" && gaps != want {
				t.Errorf("spdx 3 comment names %q, want %q", gaps, want)
			}
		}
	}
}

func TestSPDXCommentNamesPackageTypesWithoutProjectEdges(t *testing.T) {
	npm := sbom.Component{Name: "react", Version: "18.0.0", PURL: "pkg:npm/react@18.0.0", Location: "/w/web/package-lock.json"}
	npmChild := sbom.Component{Name: "loose-envify", Version: "1.4.0", PURL: "pkg:npm/loose-envify@1.4.0", Location: "/w/web/package-lock.json"}
	yarn := sbom.Component{Name: "vue", Version: "3.0.0", PURL: "pkg:npm/vue@3.0.0", Location: "/w/admin/yarn.lock"}
	gem := sbom.Component{Name: "sinatra", Version: "4.0.0", PURL: "pkg:gem/sinatra@4.0.0", Location: "/w/Gemfile.lock"}
	gomod := sbom.Component{Name: "golang.org/x/net", Version: "v0.30.0", PURL: "pkg:golang/golang.org/x/net@v0.30.0", Location: "/w/go.mod"}
	// Two lockfiles can hold one package, and an admin/ project can declare a package that web/ only reaches.
	shared, sharedChild := npm, npmChild
	shared.Locations = []string{"/w/admin/yarn.lock", "/w/web/package-lock.json"}
	sharedChild.Location = "/w/admin/yarn.lock"
	member := sbom.Component{Name: "@w/ui", Version: "1.0.0", PURL: "pkg:npm/%40w/ui@1.0.0", Location: "/w/ui/package.json", FirstParty: true}
	npmEdges := []sbom.Dependency{
		{Ref: "web", ProjectRoot: true, DependsOn: []string{npm.PURL}},
		{Ref: npm.PURL, DependsOn: []string{npmChild.PURL}},
	}
	for _, tc := range []struct {
		name  string
		comps []sbom.Component
		want  string
	}{
		{"npm alone", []sbom.Component{npm, npmChild}, ""},
		{"npm beside a Gemfile.lock", []sbom.Component{gem, npm, npmChild}, "gem"},
		{"npm beside a go.mod and a Gemfile.lock", []sbom.Component{npm, npmChild, gomod, gem}, "gem, golang"},
		{"npm beside a yarn.lock", []sbom.Component{npm, npmChild, yarn}, "npm"},
		{"yarn.lock with a package that only npm reaches", []sbom.Component{npm, sharedChild}, "npm"},
		{"yarn.lock that shares a direct package", []sbom.Component{shared, npmChild}, "npm"},
		{"npm workspace member", []sbom.Component{npm, npmChild, member}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := buildSPDX(&sbom.SBOM{Source: "ownsbom", Components: tc.comps, Dependencies: npmEdges}, "app", time.Unix(0, 0).UTC())
			if gaps := spdxCommentGaps(got.CreationInfo.Comment); gaps != tc.want {
				t.Errorf("comment names %q, want %q (comment %q)", gaps, tc.want, got.CreationInfo.Comment)
			}
			if edges := spdxProjectEdges(got); !slices.Equal(edges, []string{"project DEPENDS_ON react"}) {
				t.Errorf("project edges = %v", edges)
			}
		})
	}
}

// A lockfile that can record direct dependencies is still named when it recorded none, such as a pnpm-lock.yaml
// without a package.json beside it.
func TestSPDXCommentNamesALockfileWithoutAnyProjectEdge(t *testing.T) {
	doc := &sbom.SBOM{Source: "ownsbom", Components: []sbom.Component{
		{Name: "react", Version: "18.0.0", PURL: "pkg:npm/react@18.0.0", Location: "/w/pnpm-lock.yaml"},
	}}
	got := buildSPDX(doc, "app", time.Unix(0, 0).UTC())
	if gaps := spdxCommentGaps(got.CreationInfo.Comment); gaps != "npm" {
		t.Errorf("comment names %q, want npm (comment %q)", gaps, got.CreationInfo.Comment)
	}
}

// exportImported imports a CycloneDX document whose subject is component and returns its three SBOM exports.
func exportImported(t *testing.T, component string) map[string][]byte {
	t.Helper()
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "app")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	result, err := svc.importSBOM(t.Context(), "operator", "t1", "e1", "sbom.json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":`+component+`},"components":[{"type":"library","name":"lib","version":"1.0.0","purl":"pkg:npm/lib@1.0.0"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	exporter := &Service{results: staticScanResultStore{data: stored}}
	out := map[string][]byte{}
	for name, export := range map[string]func(context.Context, shared.ID) ([]byte, error){
		"spdx 2.3": exporter.SPDX, "spdx 3": exporter.SPDX3, "cyclonedx": exporter.CycloneDX,
	} {
		if out[name], err = export(t.Context(), "e1"); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// An imported document can name its subject by any text. A version makes the subject an inventoried package, of
// any component type, and without one it is only the project.
func TestSBOMExportsOfAnImportHideCredentialsAndLocalPaths(t *testing.T) {
	// A subject without a type is not kept as a component, but its name is still the stored target.
	for name, out := range exportImported(t, `{"name":"https://robot:hunter2@git.example/org/app"}`) {
		if bytes.Contains(out, []byte("hunter2")) || !bytes.Contains(out, []byte("https://***@git.example/org/app")) {
			t.Errorf("%s target is not redacted:\n%s", name, out)
		}
	}
	for _, kind := range []string{"application", "library", "file", "firmware"} {
		for _, version := range []string{"", `,"version":"1.0.0"`, `,"purl":"pkg:generic/app@1.0.0"`} {
			for name, out := range exportImported(t, `{"type":"`+kind+`","name":"https://robot:hunter2@git.example/org/app"`+version+`}`) {
				if bytes.Contains(out, []byte("hunter2")) || !bytes.Contains(out, []byte("https://***@git.example/org/app")) {
					t.Errorf("%s %s subject%s is not redacted:\n%s", name, kind, version, out)
				}
			}
			for name, out := range exportImported(t, `{"type":"`+kind+`","name":"/home/bob/client/app"`+version+`}`) {
				if name != "cyclonedx" && (bytes.Contains(out, []byte("bob")) || !bytes.Contains(out, []byte(`"name": "app"`))) {
					t.Errorf("%s %s subject%s repeats the local path:\n%s", name, kind, version, out)
				}
			}
		}
	}
}

// Redacting a name must not cut the edges of a component whose ID comes from that name, and other names stay as
// recorded.
func TestSBOMExportsKeepTheEdgesOfRedactedComponents(t *testing.T) {
	const secret = "https://robot:hunter2@git.example/org/lib"
	names := []string{"@scope/app", "example.com/mod/v2", "registry.example:5000/org/app:1.0"}
	doc := &sbom.SBOM{
		Source: importedCycloneDXSource,
		Components: []sbom.Component{
			{Name: "app", Version: "1.0.0", PURL: "pkg:npm/app@1.0.0", MetadataSubject: true, FirstParty: true},
			{Name: secret, Version: "2.0.0"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "pkg:npm/app@1.0.0", ProjectRoot: true, DependsOn: []string{secret + "@2.0.0"}},
			{Ref: secret + "@2.0.0", DependsOn: []string{names[0] + "@1"}},
		},
	}
	for _, name := range names {
		doc.Components = append(doc.Components, sbom.Component{Name: name, Version: "1", FirstParty: true})
	}
	at := time.Unix(0, 0).UTC()
	two, three, cdx := buildSPDX(doc, "app", at), buildSPDX3(doc, "app", at), buildCycloneDX(doc, "app", at)
	for format, export := range map[string]any{"spdx 2.3": two, "spdx 3": three, "cyclonedx": cdx} {
		out, err := json.Marshal(export)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out, []byte("hunter2")) {
			t.Errorf("%s repeats the credentials:\n%s", format, out)
		}
		for _, name := range append(names, "https://***@git.example/org/lib") {
			if !bytes.Contains(out, []byte(`"name":"`+name+`"`)) {
				t.Errorf("%s does not name %s:\n%s", format, name, out)
			}
		}
	}
	edges := 0
	for _, rel := range two.Relationships {
		if rel.RelationshipType == "DEPENDS_ON" {
			edges++
		}
	}
	if edges != 2 {
		t.Errorf("spdx 2.3 has %d dependency edges, want 2", edges)
	}
	edges = 0
	for _, n := range three.Graph {
		if rel, ok := n.(spdx3Relationship); ok && rel.RelationshipType == "dependsOn" {
			edges++
		}
	}
	if edges != 2 {
		t.Errorf("spdx 3 has %d dependency edges, want 2", edges)
	}
	edges = 0
	for _, row := range cdx.Dependencies {
		edges += len(row.DependsOn)
	}
	if edges != 2 {
		t.Errorf("cyclonedx has %d dependency edges, want 2", edges)
	}
	if doc.Components[1].Name != secret {
		t.Error("the export changed the stored inventory")
	}
}

func TestSPDXProjectName(t *testing.T) {
	for in, want := range map[string]string{
		"/home/bob/client/app":              "app",
		"/home/bob/client/app/":             "app",
		`C:\Users\bob\client-app`:           "client-app",
		"D:/work/client-app":                "client-app",
		`\\files\bob\client-app`:            "client-app",
		"file:///home/bob/my%20app":         "my app",
		"FILE:///C:/Users/bob/app":          "app",
		`file://C:\Users\bob\app`:           "app",
		"../bob/app":                        "app",
		"oci-archive:/home/bob/app.tar":     "app.tar",
		`dir:C:\Users\bob\app`:              "app",
		"oci://registry.example/org/app":    "oci://registry.example/org/app",
		"example.com/mod/v2":                "example.com/mod/v2",
		"https://u:p@git.example/org/app":   "https://***@git.example/org/app",
		"https://git.example/org/app":       "https://git.example/org/app",
		"registry.example:5000/org/app:1.0": "registry.example:5000/org/app:1.0",
		"@scope/app":                        "@scope/app",
		"synapse-sbom":                      "synapse-sbom",
	} {
		if got := spdxProjectName(in); got != want {
			t.Errorf("spdxProjectName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Two directories with one base name are two projects, and no identifier shows the path.
func TestSPDXIdentifiersCoverTheWholeLocalTarget(t *testing.T) {
	at := time.Unix(0, 0).UTC()
	if one, two := buildSPDX(nil, "/w/one/app", at), buildSPDX(nil, "/w/two/app", at); one.Name != "app" || two.Name != "app" || one.DocumentNamespace == two.DocumentNamespace {
		t.Errorf("spdx 2.3 documents %q %s and %q %s, want one name and two namespaces", one.Name, one.DocumentNamespace, two.Name, two.DocumentNamespace)
	}
	project := func(target string) string {
		out, err := json.Marshal(buildSPDX3(&sbom.SBOM{}, target, at))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out, []byte("/w/")) || bytes.Contains(out, []byte("w-")) {
			t.Errorf("spdx 3 repeats the local path:\n%s", out)
		}
		for _, n := range spdx3Nodes(t, out) {
			if n.Type == "software_Package" && n.Name == "app" {
				return n.SpdxID
			}
		}
		t.Fatalf("no project package in\n%s", out)
		return ""
	}
	if one, two := project("/w/one/app"), project("/w/two/app"); one == two {
		t.Errorf("both directories share the project ID %s", one)
	}
}

func packageName(doc spdxDoc, id string) string {
	for _, pkg := range doc.Packages {
		if pkg.SPDXID == id {
			return pkg.Name
		}
	}
	return ""
}

func TestSPDXCreatorsNameOnlyTheInventoryProducer(t *testing.T) {
	cases := []struct {
		name string
		doc  *sbom.SBOM
		want []string
	}{
		{"no inventory", nil, []string{"Tool: synapse"}},
		{"owned producer", &sbom.SBOM{Source: "ownsbom", GeneratorVersion: "ownsbom/0.26.0"}, []string{"Tool: synapse"}},
		{"unrecorded producer", &sbom.SBOM{}, []string{"Tool: synapse"}},
		{"host agent inventory", &sbom.SBOM{Source: "synapse-agent"}, []string{"Tool: synapse"}},
		{"syft with a version", &sbom.SBOM{Source: "syft", GeneratorVersion: "1.18.1"}, []string{"Tool: synapse", "Tool: syft-1.18.1"}},
		{"syft without a version", &sbom.SBOM{Source: "syft"}, []string{"Tool: synapse", "Tool: syft"}},
		{"imported generator", &sbom.SBOM{Source: "imported-cyclonedx", GeneratorVersion: "cdxgen/10.9.4"}, []string{"Tool: synapse", "Tool: cdxgen-10.9.4"}},
		{"imported generator without a version", &sbom.SBOM{Source: "imported-cyclonedx", GeneratorVersion: "trivy"}, []string{"Tool: synapse", "Tool: trivy"}},
		{"imported scoped generator", &sbom.SBOM{Source: "imported-cyclonedx", GeneratorVersion: "@cyclonedx/cyclonedx-npm/1.19.3"}, []string{"Tool: synapse", "Tool: @cyclonedx/cyclonedx-npm-1.19.3"}},
		{"imported scoped generator without a version", &sbom.SBOM{Source: "imported-cyclonedx", GeneratorVersion: "@cyclonedx/cyclonedx-npm"}, []string{"Tool: synapse", "Tool: @cyclonedx/cyclonedx-npm"}},
		{"imported without a generator", &sbom.SBOM{Source: "imported-cyclonedx"}, []string{"Tool: synapse"}},
		{"imported from a synapse development build", &sbom.SBOM{Source: "imported-cyclonedx", GeneratorVersion: "synapse/dev"}, []string{"Tool: synapse"}},
		{"imported from synapse", &sbom.SBOM{Source: "imported-cyclonedx", GeneratorVersion: "synapse/1.0"}, []string{"Tool: synapse"}},
		{"imported generator with control characters", &sbom.SBOM{Source: "imported-cyclonedx", GeneratorVersion: "evil\ntool\t /1.0\r"}, []string{"Tool: synapse", "Tool: evil tool-1.0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildSPDX(tc.doc, "app", time.Unix(0, 0).UTC()).CreationInfo.Creators
			if !slices.Equal(got, tc.want) {
				t.Fatalf("creators = %q, want %q", got, tc.want)
			}
		})
	}
}
