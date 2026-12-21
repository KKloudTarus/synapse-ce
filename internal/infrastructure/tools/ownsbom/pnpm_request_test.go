package ownsbom

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// The "." importer declares react twice (its own name with a range and an exact alias), a pin, an
// optional range, a declaration with no specifier, a development range, a local link with no target,
// and two declarations whose targets resolve but whose specifiers name a local path and a tarball URL
// carrying credentials.
const pnpmRequestsV9 = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react: {specifier: ^19.3.1, version: 19.3.1}
      react-pinned: {specifier: 'npm:react@19.3.1', version: react@19.3.1}
      fflate: {specifier: 0.8.3, version: 0.8.3}
      nospec: {version: 2.0.0}
      local: {specifier: link:../local, version: link:../local}
      vendored: {specifier: 'file:../vendor/vendored', version: 3.0.0}
      secret: {specifier: 'https://user:s3cr3t-token@registry.example/secret-1.0.0.tgz', version: 1.0.0}
    optionalDependencies:
      extra: {specifier: ~1.0.0, version: 1.0.0}
    devDependencies:
      tool: {specifier: ^3.0.0, version: 3.0.0}
packages:
  react@19.3.1: {}
  fflate@0.8.3: {}
  nospec@2.0.0: {}
  vendored@3.0.0: {}
  secret@1.0.0: {}
  extra@1.0.0: {}
  tool@3.0.0: {}
snapshots:
  react@19.3.1: {}
  fflate@0.8.3: {}
  nospec@2.0.0: {}
  vendored@3.0.0: {}
  secret@1.0.0: {}
  extra@1.0.0: {}
  tool@3.0.0: {}
`

func parsePnpmProject(t *testing.T, lock string) []sbom.Dependency {
	t.Helper()
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "pnpm-lock.yaml"), lock)
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"app","version":"1.0.0"}`)
	_, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Dir: dir, Path: filepath.Join(dir, "pnpm-lock.yaml"), Root: dir, Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	var rows []sbom.Dependency
	for _, d := range deps {
		if d.ProjectRoot {
			rows = append(rows, d)
		}
	}
	return rows
}

func projectDeclarations(rows []sbom.Dependency) ([]sbom.DependencyDeclaration, map[string]string) {
	var decls []sbom.DependencyDeclaration
	ranges := map[string]string{}
	for _, r := range rows {
		decls = append(decls, r.Declarations...)
		for target, req := range r.RequestedRanges {
			ranges[target] = req
		}
	}
	return decls, ranges
}

func TestPnpmProjectLinksKeepDeclaredRequests(t *testing.T) {
	decls, ranges := projectDeclarations(parsePnpmProject(t, pnpmRequestsV9))
	want := map[string][]sbom.DependencyDeclaration{
		"pkg:npm/react@19.3.1": {
			{Name: "react", Group: "dependencies", Target: "pkg:npm/react@19.3.1", Request: "^19.3.1"},
			{Name: "react-pinned", Group: "dependencies", Target: "pkg:npm/react@19.3.1", Request: "npm:react@19.3.1"},
		},
		"pkg:npm/fflate@0.8.3":   {{Name: "fflate", Group: "dependencies", Target: "pkg:npm/fflate@0.8.3", Request: "0.8.3"}},
		"pkg:npm/nospec@2.0.0":   {{Name: "nospec", Group: "dependencies", Target: "pkg:npm/nospec@2.0.0"}},
		"pkg:npm/vendored@3.0.0": {{Name: "vendored", Group: "dependencies", Target: "pkg:npm/vendored@3.0.0"}},
		"pkg:npm/secret@1.0.0":   {{Name: "secret", Group: "dependencies", Target: "pkg:npm/secret@1.0.0"}},
		"pkg:npm/extra@1.0.0":    {{Name: "extra", Group: "optionalDependencies", Target: "pkg:npm/extra@1.0.0", Request: "~1.0.0"}},
		"pkg:npm/tool@3.0.0":     {{Name: "tool", Group: "devDependencies", Target: "pkg:npm/tool@3.0.0", Request: "^3.0.0"}},
	}
	got := map[string][]sbom.DependencyDeclaration{}
	for _, d := range decls {
		got[d.Target] = append(got[d.Target], d)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("declarations\n got %+v\nwant %+v", got, want)
	}
	// Two declarations of react disagree, so the per-target range stays unknown. A target whose only
	// declaration carries no request has no range either.
	wantRanges := map[string]string{
		"pkg:npm/fflate@0.8.3": "0.8.3",
		"pkg:npm/extra@1.0.0":  "~1.0.0",
		"pkg:npm/tool@3.0.0":   "^3.0.0",
	}
	if !reflect.DeepEqual(ranges, wantRanges) {
		t.Fatalf("requested ranges %v, want %v", ranges, wantRanges)
	}
}

// Changing one range changes only its recorded request; the target and the other declaration stay.
func TestPnpmProjectRequestFollowsTheRangeNotTheTarget(t *testing.T) {
	before, _ := projectDeclarations(parsePnpmProject(t, pnpmRequestsV9))
	after, _ := projectDeclarations(parsePnpmProject(t, strings.Replace(pnpmRequestsV9, "specifier: ^19.3.1", "specifier: ~19.3.0", 1)))
	if len(before) != len(after) {
		t.Fatalf("declaration count changed: %d then %d", len(before), len(after))
	}
	changed := 0
	for i := range before {
		b, a := before[i], after[i]
		if b.Name != a.Name || b.Group != a.Group || b.Target != a.Target {
			t.Fatalf("declaration identity changed: %+v then %+v", b, a)
		}
		if b.Request != a.Request {
			changed++
			if b.Name != "react" || b.Request != "^19.3.1" || a.Request != "~19.3.0" {
				t.Fatalf("unexpected request change %+v then %+v", b, a)
			}
		}
	}
	if changed != 1 {
		t.Fatalf("%d requests changed, want 1", changed)
	}
}

// The v5 specifiers map supplies requests to a single-project lock, and two declarations of one
// package in different groups are both kept on the merged production row.
func TestPnpmProjectV5SpecifiersAndRepeatedDeclarations(t *testing.T) {
	const lock = `lockfileVersion: 5.4
specifiers:
  plugin: ^1.0.0
  react: ^18.2.0
dependencies:
  plugin: 1.0.0_react@18.2.0
  react: 18.2.0
devDependencies:
  react: 18.2.0
packages:
  /plugin/1.0.0_react@18.2.0:
    dependencies:
      react: 18.2.0
  /react/18.2.0: {}
`
	rows := parsePnpmProject(t, lock)
	decls, ranges := projectDeclarations(rows)
	want := []sbom.DependencyDeclaration{
		{Name: "plugin", Group: "dependencies", Target: "pkg:npm/plugin@1.0.0", Request: "^1.0.0"},
		{Name: "react", Group: "dependencies", Target: "pkg:npm/react@18.2.0", Request: "^18.2.0"},
		{Name: "react", Group: "devDependencies", Target: "pkg:npm/react@18.2.0", Request: "^18.2.0"},
	}
	if !reflect.DeepEqual(decls, want) {
		t.Fatalf("declarations %+v, want %+v", decls, want)
	}
	if ranges["pkg:npm/react@18.2.0"] != "^18.2.0" || ranges["pkg:npm/plugin@1.0.0"] != "^1.0.0" {
		t.Fatalf("requested ranges %v", ranges)
	}
	if len(rows) != 1 || rows[0].Scope != sbom.ScopeProduction {
		t.Fatalf("project rows %+v, want one production row", rows)
	}
}

// Neither the whole native output nor the CycloneDX export for resolved targets may carry a local path
// or a credential-bearing URL.
func TestPnpmProjectRequestsDiscloseNoPathOrCredential(t *testing.T) {
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "pnpm-lock.yaml"), pnpmRequestsV9)
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"app","version":"1.0.0"}`)
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"s3cr3t-token", "user:", "registry.example", "../vendor", "file:", "link:"} {
		if strings.Contains(string(out), leak) {
			t.Fatalf("native output discloses %q", leak)
		}
	}
	if !strings.Contains(string(out), `"Request":"0.8.3"`) {
		t.Fatal("native output lost the pinned request")
	}
	cdx, err := sca.MarshalCycloneDX(doc, "app", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"s3cr3t-token", "user:", "registry.example", "../vendor", "file:", "link:"} {
		if strings.Contains(string(cdx), leak) {
			t.Fatalf("CycloneDX output discloses %q", leak)
		}
	}
	if !strings.Contains(string(cdx), "pkg:npm/secret@1.0.0") {
		t.Fatal("CycloneDX output lost the resolved target behind the withheld request")
	}
}

func TestPnpmExportableRequest(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"^19.3.1", "^19.3.1"},
		{"0.8.3", "0.8.3"},
		{">=1.2.0 <2", ">=1.2.0 <2"},
		{"1.x || 2", "1.x || 2"},
		{"latest", "latest"},
		{"*", "*"},
		{" ~1.0.0 ", "~1.0.0"},
		{"npm:react@^19", "npm:react@^19"},
		{"npm:@scope/pkg@1.0.0", "npm:@scope/pkg@1.0.0"},
		{"npm:react", "npm:react"},
		{"", ""},
		{"link:../local", ""},
		{"file:../vendor/pkg", ""},
		{"workspace:^1.0.0", ""},
		{"./local", ""},
		{"..", ""},
		{"user/repo", ""},
		{"github:user/repo", ""},
		{"git+https://user:token@host/repo.git", ""},
		{"https://user:token@host/pkg.tgz", ""},
		{"npm:pkg@https://user:token@host/pkg.tgz", ""},
		{"npm:../evil@1.0.0", ""},
		{"npm:react@", ""},
		{"user@host", ""},
		{"^1.0.0\n", "^1.0.0"},
		{"^1.0.0\nmore", ""},
		{strings.Repeat("1", 300), ""},
	} {
		if got := pnpmExportableRequest(tc.in); got != tc.want {
			t.Errorf("pnpmExportableRequest(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
