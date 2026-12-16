package ownsbom

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// The "." importer declares an ordinary child, an alias, a peer-qualified child, a child that another
// package also needs, a development child (also declared for production), an optional child, a local
// link and an absent target. A second importer declares children of its own.
const pnpmProjectV9 = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      plain: {specifier: ^1.0.0, version: 1.0.0}
      alias: {specifier: 'npm:real@^2', version: real@2.0.0}
      plugin: {specifier: ^1.0.0, version: 1.0.0(peer@1.0.0)}
      shared: {specifier: ^1.0.0, version: 1.0.0}
      local: {specifier: link:../local, version: link:../local}
    devDependencies:
      tool: {specifier: ^3.0.0, version: 3.0.0}
      plain: {specifier: ^1.0.0, version: 1.0.0}
    optionalDependencies:
      extra: {specifier: ^1.0.0, version: 1.0.0}
      gone: {specifier: ^9.0.0, version: 9.9.9}
  packages/other:
    dependencies:
      sideonly: {specifier: ^1.0.0, version: 1.0.0}
      shared: {specifier: ^1.0.0, version: 1.0.0}
packages:
  plain@1.0.0: {}
  real@2.0.0: {}
  plugin@1.0.0: {}
  peer@1.0.0: {}
  shared@1.0.0: {}
  tool@3.0.0: {}
  extra@1.0.0: {}
  sideonly@1.0.0: {}
snapshots:
  plain@1.0.0:
    dependencies: {shared: 1.0.0}
  real@2.0.0: {}
  plugin@1.0.0(peer@1.0.0):
    dependencies: {peer: 1.0.0}
  peer@1.0.0: {}
  shared@1.0.0: {}
  tool@3.0.0: {}
  extra@1.0.0: {}
  sideonly@1.0.0: {}
`

// Only the non-root importer declares an external child.
const pnpmWorkspaceOnlyV9 = `lockfileVersion: '9.0'
importers:
  .: {}
  packages/other:
    dependencies:
      sideonly: {specifier: ^1.0.0, version: 1.0.0}
packages:
  sideonly@1.0.0: {}
snapshots:
  sideonly@1.0.0: {}
`

const pnpmProjectV6 = `lockfileVersion: '6.0'
dependencies:
  plain:
    specifier: ^1.0.0
    version: 1.0.0
devDependencies:
  tool:
    specifier: ^3.0.0
    version: 3.0.0
packages:
  /plain@1.0.0:
    dependencies:
      shared: 1.0.0
  /shared@1.0.0: {}
  /tool@3.0.0:
    dev: true
`

const pnpmProjectV5 = `lockfileVersion: 5.4
dependencies:
  plain: 1.0.0
packages:
  /plain/1.0.0:
    dependencies:
      shared: 1.0.0
  /shared/1.0.0: {}
`

// pnpm 8 writes an aliased direct dependency's resolved package ID with a leading slash, in the "."
// importer of a workspace lock and at the top of a single-project lock. 3d_tool starts with a digit and
// holds an underscore, and 1.0.0_tool opens with a full version and an underscore: the shapes a legacy
// v5 peer suffix check must not mistake for version_peer once the slash marks a package ID.
const pnpmAliasV6Importer = `lockfileVersion: '6.0'
importers:
  .:
    dependencies:
      msalias: {specifier: 'npm:ms@2.1.3', version: /ms@2.1.3}
      scoped: {specifier: 'npm:@scope/pkg@1.0.0', version: /@scope/pkg@1.0.0}
      tool3d: {specifier: 'npm:3d_tool@1.0.0', version: /3d_tool@1.0.0}
      toolv: {specifier: 'npm:1.0.0_tool@2.0.0', version: /1.0.0_tool@2.0.0}
packages:
  /ms@2.1.3: {}
  /3d_tool@1.0.0: {}
  /1.0.0_tool@2.0.0: {}
  /@scope/pkg@1.0.0:
    dependencies:
      inner: /ms@2.1.3
`

const pnpmAliasV6Single = `lockfileVersion: '6.0'
dependencies:
  msalias:
    specifier: npm:ms@2.1.3
    version: /ms@2.1.3
  tool3d:
    specifier: npm:3d_tool@1.0.0
    version: /3d_tool@1.0.0
  toolv:
    specifier: npm:1.0.0_tool@2.0.0
    version: /1.0.0_tool@2.0.0
packages:
  /ms@2.1.3: {}
  /3d_tool@1.0.0: {}
  /1.0.0_tool@2.0.0: {}
`

// pnpm 7 (lock 5.4) writes an aliased dependency as /name/version, the form of its packages keys, and
// keeps the npm: specifier in a separate specifiers map.
const pnpmAliasV5 = `lockfileVersion: 5.4
specifiers:
  execa: npm:safe-execa@^0.1.1
  scoped: npm:@scope/pkg@^1.0.0
dependencies:
  execa: /safe-execa/0.1.1
  scoped: /@scope/pkg/1.0.0
packages:
  /safe-execa/0.1.1: {}
  /@scope/pkg/1.0.0: {}
`

// pnpm 7 (lock 5.4) writes an aliased dependency resolved in a peer context as /name/version_peers, the
// key of its packages row. The @ in the peer suffix must not split the package ID.
const pnpmAliasV5Peer = `lockfileVersion: 5.4
specifiers:
  alias: npm:plugin@^1.0.0
  react: ^18.2.0
dependencies:
  alias: /plugin/1.0.0_react@18.2.0
  react: 18.2.0
packages:
  /plugin/1.0.0_react@18.2.0:
    dependencies:
      react: 18.2.0
  /react/18.2.0: {}
`

// pnpm 7 (lock 5.4) writes a plain direct dependency resolved in a peer context as version_peers under
// its own name. It is the declared package, not an alias, and resolves to its /name/version_peers row.
const pnpmPlainV5Peer = `lockfileVersion: 5.4
specifiers:
  plugin: ^1.0.0
  react: ^18.2.0
dependencies:
  plugin: 1.0.0_react@18.2.0
  react: 18.2.0
packages:
  /plugin/1.0.0_react@18.2.0:
    dependencies:
      react: 18.2.0
  /react/18.2.0: {}
`

// pnpm 9 writes an aliased importer version without a slash. Its npm: specifier is the alias context
// that keeps 1.0.0_tool@2.0.0 from reading as a legacy v5 peer suffix.
const pnpmAliasV9VersionName = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      tool: {specifier: 'npm:1.0.0_tool@2.0.0', version: 1.0.0_tool@2.0.0}
packages:
  1.0.0_tool@2.0.0: {}
snapshots:
  1.0.0_tool@2.0.0: {}
`

type pnpmProjectRow struct {
	scope    string
	optional bool
	on       []string
}

func TestPnpmProjectImporterOwnsDirectChildren(t *testing.T) {
	const app = "pkg:npm/%40org/app@1.2.3"
	named := `{"name":"@org/app","version":"1.2.3"}`
	for _, tc := range []struct {
		name     string
		lock     string
		manifest string // "" writes no package.json
		ref      string
		want     []pnpmProjectRow
	}{
		{
			name: "v9 project importer", lock: pnpmProjectV9, manifest: named, ref: app,
			// Rows follow their first target in sorted order.
			want: []pnpmProjectRow{
				{scope: sbom.ScopeProduction, optional: true, on: []string{"pkg:npm/extra@1.0.0"}},
				{scope: sbom.ScopeProduction, on: []string{"pkg:npm/plain@1.0.0", "pkg:npm/plugin@1.0.0", "pkg:npm/real@2.0.0", "pkg:npm/shared@1.0.0"}},
				{scope: sbom.ScopeDevelopment, on: []string{"pkg:npm/tool@3.0.0"}},
			},
		},
		{
			name: "unversioned project", lock: pnpmProjectV5, manifest: `{"name":"app"}`, ref: "pkg:npm/app",
			want: []pnpmProjectRow{{scope: sbom.ScopeProduction, on: []string{"pkg:npm/plain@1.0.0"}}},
		},
		{
			name: "v6 single-project lock", lock: pnpmProjectV6, manifest: named, ref: app,
			want: []pnpmProjectRow{
				{scope: sbom.ScopeProduction, on: []string{"pkg:npm/plain@1.0.0"}},
				{scope: sbom.ScopeDevelopment, on: []string{"pkg:npm/tool@3.0.0"}},
			},
		},
		{
			name: "v6 root importer alias", lock: pnpmAliasV6Importer, manifest: named, ref: app,
			want: []pnpmProjectRow{{scope: sbom.ScopeProduction, on: []string{"pkg:npm/%40scope/pkg@1.0.0", "pkg:npm/1.0.0_tool@2.0.0", "pkg:npm/3d_tool@1.0.0", "pkg:npm/ms@2.1.3"}}},
		},
		{
			name: "v6 single-project alias", lock: pnpmAliasV6Single, manifest: named, ref: app,
			want: []pnpmProjectRow{{scope: sbom.ScopeProduction, on: []string{"pkg:npm/1.0.0_tool@2.0.0", "pkg:npm/3d_tool@1.0.0", "pkg:npm/ms@2.1.3"}}},
		},
		{
			name: "v5 alias package ID", lock: pnpmAliasV5, manifest: `{"name":"app"}`, ref: "pkg:npm/app",
			want: []pnpmProjectRow{{scope: sbom.ScopeProduction, on: []string{"pkg:npm/%40scope/pkg@1.0.0", "pkg:npm/safe-execa@0.1.1"}}},
		},
		{
			name: "v5 alias in a peer context", lock: pnpmAliasV5Peer, manifest: `{"name":"app"}`, ref: "pkg:npm/app",
			want: []pnpmProjectRow{{scope: sbom.ScopeProduction, on: []string{"pkg:npm/plugin@1.0.0", "pkg:npm/react@18.2.0"}}},
		},
		{
			name: "v5 plain dependency in a peer context", lock: pnpmPlainV5Peer, manifest: `{"name":"app"}`, ref: "pkg:npm/app",
			want: []pnpmProjectRow{{scope: sbom.ScopeProduction, on: []string{"pkg:npm/plugin@1.0.0", "pkg:npm/react@18.2.0"}}},
		},
		{
			name: "v9 alias to a version-led name", lock: pnpmAliasV9VersionName, manifest: `{"name":"app"}`, ref: "pkg:npm/app",
			want: []pnpmProjectRow{{scope: sbom.ScopeProduction, on: []string{"pkg:npm/1.0.0_tool@2.0.0"}}},
		},
		{name: "only another importer declares a child", lock: pnpmWorkspaceOnlyV9, manifest: named},
		{name: "no package.json", lock: pnpmProjectV9},
		{name: "unnamed package.json", lock: pnpmProjectV9, manifest: `{"version":"1.2.3"}`},
		{name: "invalid package name", lock: pnpmProjectV9, manifest: `{"name":"../app","version":"1"}`},
		{name: "malformed package.json", lock: pnpmProjectV9, manifest: `{"name":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWrite(t, filepath.Join(dir, "pnpm-lock.yaml"), tc.lock)
			if tc.manifest != "" {
				mustWrite(t, filepath.Join(dir, "package.json"), tc.manifest)
			}
			comps, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Dir: dir, Path: filepath.Join(dir, "pnpm-lock.yaml"), Root: dir, Content: []byte(tc.lock)})
			if err != nil {
				t.Fatal(err)
			}
			ids := map[string]bool{}
			for _, c := range comps {
				ids[c.PURL] = true
			}
			var got []pnpmProjectRow
			for _, row := range deps {
				if row.Ref == tc.ref && tc.ref != "" && !row.ProjectRoot {
					t.Fatalf("project row without the root flag %+v", row)
				}
				if !row.ProjectRoot {
					continue
				}
				if row.Ref != tc.ref {
					t.Fatalf("project row owned by %q, want %q", row.Ref, tc.ref)
				}
				for _, on := range row.DependsOn {
					if !ids[on] {
						t.Fatalf("project edge to %s, which is not a collected component", on)
					}
				}
				got = append(got, pnpmProjectRow{scope: row.Scope, optional: row.Optional, on: row.DependsOn})
			}
			if !slices.EqualFunc(got, tc.want, func(a, b pnpmProjectRow) bool {
				return a.scope == b.scope && a.optional == b.optional && slices.Equal(a.on, b.on)
			}) {
				t.Fatalf("project rows %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A child the project declares stays direct when another package also depends on it, and package edges
// and component scopes are unchanged by the project rows.
func TestPnpmProjectRowsKeepPackageGraph(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"app","version":"1"}`)
	in := ParseInput{Dir: dir, Path: filepath.Join(dir, "pnpm-lock.yaml"), Root: dir, Content: []byte(pnpmProjectV9)}
	comps, deps, err := Pnpm{}.Parse(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	scopes := map[string]string{}
	for _, c := range comps {
		ids[c.PURL] = true
		scopes[c.Name] = c.Scope
	}
	if !sbom.IsDirect(deps, ids, "pkg:npm/shared@1.0.0") {
		t.Fatal("a declared child with another incoming link is not direct")
	}
	for _, indirect := range []string{"pkg:npm/peer@1.0.0", "pkg:npm/sideonly@1.0.0"} {
		if sbom.IsDirect(deps, ids, indirect) {
			t.Fatalf("%s is reported direct but the project does not declare it", indirect)
		}
	}
	if scopes["sideonly"] != sbom.ScopeProduction || scopes["tool"] != sbom.ScopeDevelopment {
		t.Fatalf("component scope changed %+v", scopes)
	}

	_, rootless, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: in.Path, Root: dir, Content: in.Content})
	if err != nil {
		t.Fatal(err)
	}
	var packageRows []sbom.Dependency
	for _, row := range deps {
		if !row.ProjectRoot {
			packageRows = append(packageRows, row)
		}
	}
	if len(packageRows) != len(rootless) || !slices.EqualFunc(packageRows, rootless, func(a, b sbom.Dependency) bool {
		return a.Ref == b.Ref && a.Scope == b.Scope && a.Optional == b.Optional && slices.Equal(a.DependsOn, b.DependsOn)
	}) {
		t.Fatalf("package edges changed\nwith project %+v\nwithout %+v", packageRows, rootless)
	}
}

// The registry hands the parser its directory, so a scanned project gets its rows end to end.
func TestPnpmProjectRowsThroughRegistry(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app","version":"1"}`)
	mustWrite(t, filepath.Join(root, "pnpm-lock.yaml"), pnpmProjectV9)
	reg, err := New(Pnpm{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	direct := 0
	for _, row := range doc.Dependencies {
		if row.ProjectRoot {
			if row.Ref != "pkg:npm/app@1" {
				t.Fatalf("project row %+v", row)
			}
			direct += len(row.DependsOn)
		}
	}
	if direct != 6 {
		t.Fatalf("project has %d direct children, want 6: %+v", direct, doc.Dependencies)
	}
}

// A v6 package that depends on an alias links to the aliased package, and the aliased package keeps a
// known scope instead of reading as unreachable.
func TestPnpmAliasV6PackageEdge(t *testing.T) {
	comps, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(pnpmAliasV6Importer)})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		if c.Scope == sbom.ScopeUnknown {
			t.Fatalf("%s has unknown scope; the alias did not resolve", c.PURL)
		}
	}
	for _, row := range deps {
		if row.Ref == "pkg:npm/%40scope/pkg@1.0.0" && slices.Contains(row.DependsOn, "pkg:npm/ms@2.1.3") {
			return
		}
	}
	t.Fatalf("no edge from the scoped package to its aliased dependency: %+v", deps)
}

// TestPnpmV5AliasPeerContextIdentity checks the component and the package edge behind a v5 dependency in a
// peer context, written as an alias (/plugin/1.0.0_react@18.2.0) or under its own name
// (1.0.0_react@18.2.0). The package must be plugin@1.0.0, never a name that swallowed the peer suffix, it
// must be reached from the importer (production scope, not unknown), and its own dependency on react must
// come from the peer-context row.
func TestPnpmV5AliasPeerContextIdentity(t *testing.T) {
	for _, tc := range []struct{ name, lock string }{
		{name: "alias", lock: pnpmAliasV5Peer},
		{name: "plain dependency", lock: pnpmPlainV5Peer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "pnpm-lock.yaml")
			mustWrite(t, path, tc.lock)
			mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"app"}`)
			comps, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Dir: dir, Path: path, Root: dir, Content: []byte(tc.lock)})
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, c := range comps {
				ids = append(ids, c.PURL)
				if c.Scope != sbom.ScopeProduction {
					t.Errorf("component %s scope %q, want %q", c.PURL, c.Scope, sbom.ScopeProduction)
				}
			}
			slices.Sort(ids)
			if want := []string{"pkg:npm/plugin@1.0.0", "pkg:npm/react@18.2.0"}; !slices.Equal(ids, want) {
				t.Fatalf("components %v, want %v", ids, want)
			}
			var pluginOn []string
			for _, row := range deps {
				if row.Ref == "pkg:npm/plugin@1.0.0" && !row.ProjectRoot {
					pluginOn = append(pluginOn, row.DependsOn...)
				}
			}
			if !slices.Equal(pluginOn, []string{"pkg:npm/react@18.2.0"}) {
				t.Fatalf("plugin@1.0.0 depends on %v, want [pkg:npm/react@18.2.0]", pluginOn)
			}
		})
	}
}
