package ownsbom

import (
	"context"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// pnpm-lock v9: `packages:` keys are name@version (peers live in snapshots:); scoped keys are quoted.
const pnpmLockV9 = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21

packages:

  lodash@4.17.21:
    resolution: {integrity: sha512-aaa}
    engines: {node: '>=8'}

  '@babel/core@7.23.0':
    resolution: {integrity: sha512-bbb}

snapshots:

  lodash@4.17.21: {}
`

func TestPnpmParseV9(t *testing.T) {
	comps, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(pnpmLockV9)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if deps != nil {
		t.Errorf("components only (no edges); want nil deps, got %v", deps)
	}
	byName := map[string]sbom.Component{}
	for _, c := range comps {
		byName[c.Name] = c
	}
	if c := byName["lodash"]; c.Version != "4.17.21" || c.PURL != "pkg:npm/lodash@4.17.21" {
		t.Errorf("lodash = %+v, want 4.17.21 / pkg:npm/lodash@4.17.21", c)
	}
	if c := byName["@babel/core"]; c.Version != "7.23.0" || c.PURL != "pkg:npm/%40babel/core@7.23.0" {
		t.Errorf("scoped @babel/core = %+v, want 7.23.0 / pkg:npm/%%40babel/core@7.23.0", c)
	}
	// importers: deps (lodash under importers) + snapshots: keys must NOT be double-counted as components –
	// only the packages: block is the source. lodash appears once.
	if len(comps) != 2 {
		t.Fatalf("want 2 components from packages: (lodash, @babel/core), got %d: %+v", len(comps), comps)
	}
	// The resolution integrity (SRI) must be captured as a component Checksum (deferred-emission attaches it
	// to the right package key).
	if ck := byName["lodash"].Checksums; len(ck) != 1 || ck[0].Algorithm != "SHA512" || ck[0].Value != "aaa" {
		t.Errorf("lodash checksum = %+v, want [{SHA512 aaa}]", ck)
	}
	if ck := byName["@babel/core"].Checksums; len(ck) != 1 || ck[0].Value != "bbb" {
		t.Errorf("@babel/core checksum = %+v, want [{SHA512 bbb}]", ck)
	}
}

// v6 keys carry a leading `/` and a `(peer)` suffix; v5 uses `/name/version`. Both must resolve.
func TestPnpmParseV6AndV5KeyForms(t *testing.T) {
	for _, tc := range []struct{ name, lock, wantName, wantVer string }{
		{"v6 peer suffix", "packages:\n  /lodash@4.17.21(react@18.0.0):\n    resolution: {integrity: x}\n", "lodash", "4.17.21"},
		{"v6 scoped", "packages:\n  /@babel/core@7.23.0:\n    resolution: {integrity: x}\n", "@babel/core", "7.23.0"},
		{"v5 slash", "packages:\n  /lodash/4.17.21:\n    resolution: {integrity: x}\n", "lodash", "4.17.21"},
		{"v5 scoped slash", "packages:\n  /@babel/core/7.23.0:\n    resolution: {integrity: x}\n", "@babel/core", "7.23.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			comps, _, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(tc.lock)})
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(comps) != 1 || comps[0].Name != tc.wantName || comps[0].Version != tc.wantVer {
				t.Fatalf("want %s@%s, got %+v", tc.wantName, tc.wantVer, comps)
			}
		})
	}
}

func TestPnpmSpecNameVersion(t *testing.T) {
	cases := []struct {
		in, name, ver string
		ok            bool
	}{
		{"lodash@4.17.21", "lodash", "4.17.21", true},
		{"@babel/core@7.23.0", "@babel/core", "7.23.0", true},
		{"/lodash@4.17.21(react@18)", "lodash", "4.17.21", true},
		{"/lodash/4.17.21", "lodash", "4.17.21", true},
		{"/@babel/core/7.23.0", "@babel/core", "7.23.0", true},
		// a v5 peer suffix may hold '@'; the slash after the name still separates the version
		{"/plugin/1.0.0_react@18.2.0", "plugin", "1.0.0", true},
		{"/plugin/1.0.0_react-dom@18.2.0+react@18.2.0", "plugin", "1.0.0", true},
		{"/@scope/pkg/1.0.0-rc.1_@babel+core@7.23.0", "@scope/pkg", "1.0.0-rc.1", true},
		{"lodash@", "", "", false},         // empty version
		{"lodash", "", "", false},          // no version
		{"@scope/x@latest", "", "", false}, // floating version not resolved
		// degenerate / hostile keys must fail closed, never panic (security review):
		{"@", "", "", false},        // lone scope '@'
		{"/", "", "", false},        // lone slash
		{"", "", "", false},         // empty
		{"(foo", "", "", false},     // unclosed peer suffix → emptied
		{":", "", "", false},        // stray colon
		{"@scope/x", "", "", false}, // scoped name, no version
	}
	for _, c := range cases {
		n, v, ok := pnpmSpecNameVersion(c.in)
		if ok != c.ok || n != c.name || v != c.ver {
			t.Errorf("pnpmSpecNameVersion(%q) = (%q,%q,%v), want (%q,%q,%v)", c.in, n, v, ok, c.name, c.ver, c.ok)
		}
	}
}

// v9: dependency edges come from the `snapshots:` block's dependencies:/optionalDependencies: sub-maps.
const pnpmLockV9Edges = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2

packages:

  express@4.18.2:
    resolution: {integrity: sha512-e}
  body-parser@1.20.1:
    resolution: {integrity: sha512-b}
  bytes@3.1.2:
    resolution: {integrity: sha512-by}

snapshots:

  express@4.18.2:
    dependencies:
      body-parser: 1.20.1
    optionalDependencies:
      bytes: 3.1.2

  body-parser@1.20.1:
    dependencies:
      bytes: 3.1.2

  bytes@3.1.2: {}
`

func TestPnpmParseV9Edges(t *testing.T) {
	comps, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(pnpmLockV9Edges)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(comps) != 3 {
		t.Fatalf("want 3 components, got %d: %+v", len(comps), comps)
	}
	byRef := map[string][]string{}
	for _, d := range deps {
		byRef[d.Ref] = append(byRef[d.Ref], d.DependsOn...)
	}
	// express depends on body-parser (dependencies) AND bytes (optionalDependencies). D3.3 may split these
	// into separate records because optionality is relationship metadata, so aggregate records by source.
	exp := byRef["pkg:npm/express@4.18.2"]
	if !contains(exp, "pkg:npm/body-parser@1.20.1") || !contains(exp, "pkg:npm/bytes@3.1.2") {
		t.Errorf("express edges = %v, want body-parser + bytes", exp)
	}
	// body-parser depends on bytes (transitive).
	if bp := byRef["pkg:npm/body-parser@1.20.1"]; !contains(bp, "pkg:npm/bytes@3.1.2") {
		t.Errorf("body-parser edges = %v, want bytes", bp)
	}
	// bytes is a leaf (no edge with a DependsOn).
	if _, ok := byRef["pkg:npm/bytes@3.1.2"]; ok {
		t.Errorf("bytes is a leaf; must have no outgoing edge, got %v", byRef["pkg:npm/bytes@3.1.2"])
	}
	// PathToRoot: express is a top-level (direct) dep — nothing depends on it; bytes is transitive.
	if p := sbom.PathToRoot(deps, "pkg:npm/express@4.18.2"); len(p) != 1 {
		t.Errorf("express must be a direct/top-level dep (no dependents), PathToRoot=%v", p)
	}
	if p := sbom.PathToRoot(deps, "pkg:npm/bytes@3.1.2"); len(p) < 2 {
		t.Errorf("bytes must be transitive (a path to a root), PathToRoot=%v", p)
	}
}

// TestPnpmParseV9Edges aggregates express's records by source, which deliberately discards the split. This
// asserts the split itself: `optionalDependencies:` targets must carry Optional and `dependencies:` targets
// must not (pnpm.go:246-251 emits them as separate records). The bit is a parser OUTPUT contract; no caller
// reads it to prioritize yet, so this pins the emitted value rather than a consumer's behavior.
func TestPnpmV9OptionalEdgesCarryOptionalBit(t *testing.T) {
	_, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(pnpmLockV9Edges)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	const express = "pkg:npm/express@4.18.2"
	gotReq, gotOpt := map[string]bool{}, map[string]bool{}
	for _, d := range deps {
		if d.Ref != express {
			continue
		}
		for _, target := range d.DependsOn {
			if d.Optional {
				gotOpt[target] = true
			} else {
				gotReq[target] = true
			}
		}
	}
	if !gotOpt["pkg:npm/bytes@3.1.2"] || gotReq["pkg:npm/bytes@3.1.2"] {
		t.Errorf("bytes is an optionalDependencies target: want OPTIONAL only, got required=%v optional=%v", gotReq, gotOpt)
	}
	if !gotReq["pkg:npm/body-parser@1.20.1"] || gotOpt["pkg:npm/body-parser@1.20.1"] {
		t.Errorf("body-parser is a dependencies target: want REQUIRED only, got required=%v optional=%v", gotReq, gotOpt)
	}
}

// v6: dependency edges come from the `packages:` block (keys carry a leading / and a (peer) suffix).
const pnpmLockV6Edges = `lockfileVersion: '6.0'

packages:

  /express@4.18.2:
    resolution: {integrity: sha512-e}
    dependencies:
      body-parser: 1.20.1

  /body-parser@1.20.1:
    resolution: {integrity: sha512-b}
    dependencies:
      bytes: 3.1.2(supports-color@8.1.1)

  /bytes@3.1.2:
    resolution: {integrity: sha512-by}
`

func TestPnpmParseV6Edges(t *testing.T) {
	comps, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(pnpmLockV6Edges)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(comps) != 3 {
		t.Fatalf("want 3 components, got %d", len(comps))
	}
	byRef := map[string][]string{}
	for _, d := range deps {
		byRef[d.Ref] = d.DependsOn
	}
	if e := byRef["pkg:npm/express@4.18.2"]; !contains(e, "pkg:npm/body-parser@1.20.1") {
		t.Errorf("express edge = %v, want body-parser", e)
	}
	// The dep value carries a (peer) suffix which must be stripped to resolve bytes@3.1.2.
	if bp := byRef["pkg:npm/body-parser@1.20.1"]; !contains(bp, "pkg:npm/bytes@3.1.2") {
		t.Errorf("body-parser edge (peer suffix stripped) = %v, want bytes", bp)
	}
}

// An edge target that is not an emitted component (a range, alias, or link) is dropped (resolution-as-filter).
func TestPnpmParseEdgesResolutionFilter(t *testing.T) {
	const lock = `lockfileVersion: '9.0'
packages:
  express@4.18.2:
    resolution: {integrity: sha512-e}
snapshots:
  express@4.18.2:
    dependencies:
      ghost: 9.9.9
      linked: link:../local
`
	_, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(lock)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// ghost@9.9.9 is not an emitted component and linked is a link: path — neither resolves, so express has
	// no outgoing edge at all.
	if len(deps) != 0 {
		t.Errorf("edges to non-components must be dropped, got %+v", deps)
	}
}

// v9 alias: a dependency map key is the local import name and the value is the real package id
// (name@version); the edge must target the real package, not <key>@<value>.
func TestPnpmParseV9AliasEdge(t *testing.T) {
	const lock = `lockfileVersion: '9.0'
packages:
  obug@1.0.2:
    resolution: {integrity: sha512-o}
  finalhandler@1.1.2:
    resolution: {integrity: sha512-f}
snapshots:
  finalhandler@1.1.2:
    dependencies:
      debug: obug@1.0.2(ms@2.1.3)
  obug@1.0.2: {}
`
	_, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(lock)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	byRef := map[string][]string{}
	for _, d := range deps {
		byRef[d.Ref] = d.DependsOn
	}
	if fh := byRef["pkg:npm/finalhandler@1.1.2"]; !contains(fh, "pkg:npm/obug@1.0.2") {
		t.Errorf("aliased dep must resolve to the real package obug@1.0.2, got %v", fh)
	}
	// It must NOT invent a debug@obug... target.
	for _, on := range byRef["pkg:npm/finalhandler@1.1.2"] {
		if on != "pkg:npm/obug@1.0.2" {
			t.Errorf("unexpected edge target %q (alias mis-parsed)", on)
		}
	}
}

func TestPnpmParseV9PeerVariantsKeepSeparateTargets(t *testing.T) {
	const lock = `lockfileVersion: '9.0'
packages:
  plugin@1.0.0:
    resolution: {integrity: sha512-p}
  react@17.0.0:
    resolution: {integrity: sha512-r17}
  react@18.0.0:
    resolution: {integrity: sha512-r18}
snapshots:
  plugin@1.0.0(react@17.0.0):
    dependencies:
      react: 17.0.0
  plugin@1.0.0(react@18.0.0):
    dependencies:
      react: 18.0.0
  react@17.0.0: {}
  react@18.0.0: {}
`
	comps, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(lock)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	plugins := map[string]bool{}
	for _, c := range comps {
		if c.PURL == "pkg:npm/plugin@1.0.0" {
			plugins[c.DependencyID()] = true
		}
	}
	got := map[string]string{}
	for _, d := range deps {
		if plugins[d.Ref] && len(d.DependsOn) == 1 {
			got[d.Ref] = d.DependsOn[0]
		}
	}
	for _, version := range []string{"17.0.0", "18.0.0"} {
		ref := pnpmSnapshotRef("pnpm-lock.yaml", "plugin@1.0.0(react@"+version+")")
		if got[ref] != "pkg:npm/react@"+version {
			t.Errorf("snapshot for React %s reached %q", version, got[ref])
		}
	}
}

// A v5-style `_peer` dependency value (whose peer part may contain '@') must never be misread as an alias
// package id. Here no package matches its peer context, so it gives no edge (a safe missed edge), never a
// wrong edge to 1.0.0_react@18.2.0.
func TestPnpmParseV5PeerValueDropped(t *testing.T) {
	const head = `lockfileVersion: '9.0'
packages:
  root@1.0.0:
    resolution: {integrity: sha512-r}
`
	for _, tc := range []struct {
		name, lock string
		want       bool
	}{
		{
			name: "no matching package",
			lock: head + `snapshots:
  root@1.0.0:
    dependencies:
      thing: 1.0.0_react@18.2.0
`,
		},
		{
			// The base coordinate exists but the requested peer context does not. A lock
			// without importers must not let thing@1.0.0 stand in for it.
			name: "base coordinate without the peer snapshot",
			lock: head + `  thing@1.0.0: {}
snapshots:
  root@1.0.0:
    dependencies:
      thing: 1.0.0_react@18.2.0
  thing@1.0.0: {}
`,
		},
		{
			// Control: with the peer-qualified snapshot the value resolves and the edge
			// collapses to the base coordinate.
			name: "peer snapshot present",
			lock: head + `  thing@1.0.0: {}
snapshots:
  root@1.0.0:
    dependencies:
      thing: 1.0.0_react@18.2.0
  thing@1.0.0(react@18.2.0): {}
`,
			want: true,
		},
		{
			// Control: a v9 peer group without its own snapshot still collapses to the
			// base coordinate; only the legacy v5 value needs the peer snapshot.
			name: "v9 peer group without the peer snapshot",
			lock: head + `  thing@1.0.0: {}
snapshots:
  root@1.0.0:
    dependencies:
      thing: 1.0.0(react@18.2.0)
  thing@1.0.0: {}
`,
			want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, deps, err := Pnpm{}.Parse(context.Background(), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(tc.lock)})
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !tc.want {
				if len(deps) != 0 {
					t.Errorf("a v5 _peer value with no matching peer snapshot must give no edge, got %+v", deps)
				}
				return
			}
			if len(deps) != 1 || deps[0].Ref != "pkg:npm/root@1.0.0" || !slices.Equal(deps[0].DependsOn, []string{"pkg:npm/thing@1.0.0"}) {
				t.Errorf("want one edge root@1.0.0 -> thing@1.0.0, got %+v", deps)
			}
		})
	}
}

// The legacy v5 peer check matches a full version before the underscore, so a package ID whose name
// starts with a digit and holds an underscore still resolves as an alias.
func TestPnpmDepKeyTellsLegacyPeerFromPackageID(t *testing.T) {
	for _, tc := range []struct {
		name, value, want string
	}{
		{name: "alias", value: "/ms@1.0.0", want: "ms@1.0.0"},
		{name: "alias", value: "/3d_tool@1.0.0", want: "3d_tool@1.0.0"},
		{name: "alias", value: "3d_tool@1.0.0", want: "3d_tool@1.0.0"},
		{name: "alias", value: "/@scope/3d_tool@1.0.0", want: "@scope/3d_tool@1.0.0"},
		// A slash or npm: prefix marks a package ID even when the name opens with a
		// full version and an underscore.
		{name: "alias", value: "/1.0.0_tool@2.0.0", want: "1.0.0_tool@2.0.0"},
		{name: "alias", value: "npm:1.0.0_tool@2.0.0", want: "1.0.0_tool@2.0.0"},
		{name: "alias", value: "/1.0.0_tool@2.0.0(react@18.2.0)", want: "1.0.0_tool@2.0.0(react@18.2.0)"},
		{name: "alias", value: "/@scope/1.0.0_tool@2.0.0", want: "@scope/1.0.0_tool@2.0.0"},
		// A v5 lock writes the aliased package ID as /name/version.
		{name: "alias", value: "/safe-execa/0.1.1", want: "safe-execa@0.1.1"},
		{name: "alias", value: "/@scope/pkg/1.0.0", want: "@scope/pkg@1.0.0"},
		{name: "alias", value: "/safe-execa", want: ""},
		// A v5 alias with a peer context resolves to the graph key of its packages row.
		{name: "alias", value: "/plugin/1.0.0_react@18.2.0", want: "plugin@1.0.0(react@18.2.0)"},
		{name: "alias", value: "/@scope/pkg/1.0.0_@babel+core@7.23.0", want: "@scope/pkg@1.0.0(@babel+core@7.23.0)"},
		// A plain v5 value with a peer suffix is the declared package in that peer context.
		{name: "thing", value: "1.0.0_react@18.2.0", want: "thing@1.0.0(react@18.2.0)"},
		{name: "thing", value: "1.0.0-rc.1_react@18.2.0", want: "thing@1.0.0-rc.1(react@18.2.0)"},
		{name: "@scope/thing", value: "1.0.0_react-dom@18.2.0+react@18.2.0", want: "@scope/thing@1.0.0(react-dom@18.2.0+react@18.2.0)"},
		{name: "thing", value: "1.0.0", want: "thing@1.0.0"},
	} {
		if got := pnpmDepKey(tc.name, tc.value); got != tc.want {
			t.Errorf("pnpmDepKey(%q, %q) = %q, want %q", tc.name, tc.value, got, tc.want)
		}
	}
}

// Only a key read from a legacy v5 peer suffix needs its own peer snapshot in a lock without
// importers. A v6 or v9 peer group, a v6 alias and a v5 alias without peers keep collapsing to the
// base coordinate, so the flag must stay false for them.
func TestPnpmResolveDepKeyMarksOnlyLegacyPeerKeys(t *testing.T) {
	for _, tc := range []struct {
		name, value, key string
		legacyPeer       bool
	}{
		{name: "bytes", value: "3.1.2(supports-color@8.1.1)", key: "bytes@3.1.2(supports-color@8.1.1)"},
		{name: "debug", value: "obug@1.0.2(ms@2.1.3)", key: "obug@1.0.2(ms@2.1.3)"},
		{name: "debug", value: "/ms@2.1.3", key: "ms@2.1.3"},
		{name: "execa", value: "/safe-execa/0.1.1", key: "safe-execa@0.1.1"},
		{name: "thing", value: "1.0.0", key: "thing@1.0.0"},
		{name: "thing", value: "1.0.0_react@18.2.0", key: "thing@1.0.0(react@18.2.0)", legacyPeer: true},
		{name: "alias", value: "/plugin/1.0.0_react@18.2.0", key: "plugin@1.0.0(react@18.2.0)", legacyPeer: true},
	} {
		key, legacyPeer := pnpmResolveDepKey(tc.name, tc.value)
		if key != tc.key || legacyPeer != tc.legacyPeer {
			t.Errorf("pnpmResolveDepKey(%q, %q) = (%q, %v), want (%q, %v)", tc.name, tc.value, key, legacyPeer, tc.key, tc.legacyPeer)
		}
	}
}
