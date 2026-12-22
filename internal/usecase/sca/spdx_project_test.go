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
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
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
				{Name: "direct-prod", Version: "1.0.0", PURL: "pkg:npm/direct-prod@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT"}}},
				{Name: "direct-dev", Version: "2.0.0", PURL: "pkg:npm/direct-dev@2.0.0", Supplier: "acme"},
				{Name: "transitive", Version: "3.0.0", PURL: "pkg:npm/transitive@3.0.0", SHA1: "0123456789abcdef0123456789abcdef01234567"},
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

func TestSPDXCommentNamesPackageTypesWithoutProjectEdges(t *testing.T) {
	npm := sbom.Component{Name: "react", Version: "18.0.0", PURL: "pkg:npm/react@18.0.0", Location: "/w/web/package-lock.json"}
	npmChild := sbom.Component{Name: "loose-envify", Version: "1.4.0", PURL: "pkg:npm/loose-envify@1.4.0", Location: "/w/web/package-lock.json"}
	yarn := sbom.Component{Name: "vue", Version: "3.0.0", PURL: "pkg:npm/vue@3.0.0", Location: "/w/admin/yarn.lock"}
	gem := sbom.Component{Name: "sinatra", Version: "4.0.0", PURL: "pkg:gem/sinatra@4.0.0", Location: "/w/Gemfile.lock"}
	gomod := sbom.Component{Name: "golang.org/x/net", Version: "v0.30.0", PURL: "pkg:golang/golang.org/x/net@v0.30.0", Location: "/w/go.mod"}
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

// A git scan accepts a URL with credentials and a local scan stores an absolute path, so both reach the
// exports through the stored result.
func TestSBOMExportsDoNotRepeatCredentialsOrLocalPaths(t *testing.T) {
	const target = "https://robot:hunter2@git.example/org/app"
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, target)}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	result, err := svc.Scan(t.Context(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetGit, Value: target})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(stored, []byte("hunter2")) {
		t.Fatal("the stored target holds no credential, so this test proves nothing")
	}
	exporter := &Service{results: staticScanResultStore{data: stored}}
	for name, export := range map[string]func(context.Context, shared.ID) ([]byte, error){
		"spdx 2.3": exporter.SPDX, "spdx 3": exporter.SPDX3, "cyclonedx": exporter.CycloneDX,
	} {
		out, err := export(t.Context(), "e1")
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out, []byte("hunter2")) || !bytes.Contains(out, []byte("https://***@git.example/org/app")) {
			t.Errorf("%s target is not redacted:\n%s", name, out)
		}
	}

	dir := filepath.Join(t.TempDir(), "client-app")
	var doc spdxDoc
	raw := exportStoredSPDX(t, ScanResult{SBOM: &sbom.SBOM{}, Target: dir})
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Name != "client-app" || doc.Packages[0].Name != "client-app" {
		t.Errorf("document %q, project %q, want the directory name", doc.Name, doc.Packages[0].Name)
	}
	if raw := marshalSPDX3Target(t, dir); bytes.Contains(raw, []byte(filepath.Dir(dir))) || !bytes.Contains(raw, []byte(`"client-app"`)) {
		t.Errorf("spdx 3 repeats the local path:\n%s", raw)
	}
	other := buildSPDX(nil, filepath.Join(t.TempDir(), "client-app"), time.Unix(0, 0).UTC())
	if other.DocumentNamespace == doc.DocumentNamespace {
		t.Error("two directories with one base name share a document namespace")
	}
}

func marshalSPDX3Target(t *testing.T, target string) []byte {
	t.Helper()
	out, err := json.Marshal(buildSPDX3(&sbom.SBOM{}, target, time.Unix(0, 0).UTC()))
	if err != nil {
		t.Fatal(err)
	}
	return out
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
