package ownsbom

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// bunFixture mirrors what Bun's writer actually emits, including the two relaxations encoding/json
// rejects: trailing commas before a closer, and a // comment. It also carries the three shapes that must
// NOT become components, because they have no resolved version: a workspace entry, a workspace: protocol
// reference and a catalog: reference.
const bunFixture = `{
  "lockfileVersion": 1,
  // Bun writes a comment header in some versions.
  "workspaces": {
    "": {
      "name": "sanji-admin",
      "dependencies": {
        "@scope/env": "workspace:*",
        "zod": "catalog:",
      },
    },
  },
  "packages": {
    "@babel/code-frame": ["@babel/code-frame@7.29.0", "", { "dependencies": { "js-tokens": "^4.0.0" } }, "sha512-AAAA=="],
    "js-tokens": ["js-tokens@4.0.0", "", {}, "sha512-BBBB=="],
    "lodash": ["lodash@4.17.21", "", {}, "sha512-CCCC=="],
    "@scope/env": ["@scope/env@workspace:packages/env"],
    "zod": ["zod@catalog:default"],
  },
}`

func TestBunParsesResolvedPackagesAndEdges(t *testing.T) {
	b := Bun{}
	comps, deps, err := b.Parse(context.Background(), ParseInput{Path: "bun.lock", Content: []byte(bunFixture)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	got := map[string]string{}
	for _, c := range comps {
		got[c.Name] = c.PURL
	}
	// Resolved packages become components, with the PURL scope escape the other npm-family parsers use.
	for name, wantPURL := range map[string]string{
		"@babel/code-frame": "pkg:npm/%40babel/code-frame@7.29.0",
		"js-tokens":         "pkg:npm/js-tokens@4.0.0",
		"lodash":            "pkg:npm/lodash@4.17.21",
	} {
		if got[name] != wantPURL {
			t.Errorf("%s: PURL = %q, want %q", name, got[name], wantPURL)
		}
	}
	// An unresolved reference must not enter the inventory: an unversioned row is coverage the scan
	// does not have, because no advisory can match it.
	for _, name := range []string{"@scope/env", "zod"} {
		if _, ok := got[name]; ok {
			t.Errorf("%s has no resolved version and must not be a component", name)
		}
	}
	if len(comps) != 3 {
		t.Errorf("components = %d, want 3", len(comps))
	}

	// The edge comes from the third array element, and survives only because both endpoints are emitted.
	if len(deps) != 1 {
		t.Fatalf("deps = %d, want 1: %#v", len(deps), deps)
	}
	if deps[0].Ref != "pkg:npm/%40babel/code-frame@7.29.0" || deps[0].DependsOn[0] != "pkg:npm/js-tokens@4.0.0" {
		t.Errorf("edge = %s -> %v, want @babel/code-frame -> js-tokens", deps[0].Ref, deps[0].DependsOn)
	}
}

// TestRelaxJSONIsStringAware pins that the relaxation does not corrupt quoted values. An integrity hash
// and a URL both contain characters the comma and comment handling look for.
func TestRelaxJSONIsStringAware(t *testing.T) {
	in := `{"a": "https://example.com//path", "b": "x,y,", "c": [1, 2,], }`
	out := string(relaxJSON([]byte(in)))
	if want := `{"a": "https://example.com//path", "b": "x,y,", "c": [1, 2] }`; out != want {
		t.Fatalf("relaxJSON = %q, want %q", out, want)
	}
}

func TestBunMarkerDoesNotClaimTheBinaryLockfile(t *testing.T) {
	b := Bun{}
	for _, m := range b.Markers() {
		if m == "bun.lockb" {
			t.Fatal("bun.lockb cannot be read without Bun itself; claiming it would report an empty inventory for a repository that has dependencies")
		}
	}
}

func TestBunOnlyResolvesInstalledChildren(t *testing.T) {
	const lock = `{"packages":{
		"parent": ["parent@1.0.0","",{"dependencies":{"lib":"^1","sibling/child":"^1","other":"^1"}}],
		"parent/lib": ["lib@workspace:packages/lib"],
		"lib": ["lib@1.0.0"],
		"parent/sibling/child": ["child@1.0.0"],
		"sibling/child": ["child@2.0.0"],
		"parent/other": ["other@file:../@org/package"],
		"other": ["other@1.0.0"]
	}}`
	components, deps, err := Bun{}.Parse(context.Background(), ParseInput{Path: "bun.lock", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 0 || len(components) != 5 {
		t.Fatalf("an unversioned slot or an unrelated nested path entered the graph: %+v, %+v", deps, components)
	}
}

func TestBunPeerUsesSelectedWorkspaceVersion(t *testing.T) {
	const lock = `{
		"workspaces": {"packages/helper":{"name":"helper"}},
		"packages": {
			"consumer": ["consumer@1.0.0","",{"peerDependencies":{"helper":"^1.0.0"}}],
			"consumer/helper": ["helper@workspace:packages/helper"],
			"helper": ["helper@1.0.0"]
		}
	}`
	dir := t.TempDir()
	member := filepath.Join(dir, "packages", "helper")
	if err := os.MkdirAll(member, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		manifest string
		want     sbom.BunPeerCoverage
	}{
		{`{"name":"helper","version":"1.0.0"}`, sbom.BunPeerCoverage{Workspace: 1}},
		{`{"name":"helper","version":"2.0.0"}`, sbom.BunPeerCoverage{MissingRequired: 1}},
		{`{"name":"other","version":"1.0.0"}`, sbom.BunPeerCoverage{MissingRequired: 1}},
	} {
		if err := os.WriteFile(filepath.Join(member, "package.json"), []byte(tc.manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		notes := &producerNotes{}
		ctx := withProducerNotes(context.Background(), notes)
		components, links, err := Bun{}.Parse(ctx, ParseInput{Dir: dir, Path: filepath.Join(dir, "bun.lock"), Content: []byte(lock)})
		if err != nil {
			t.Fatal(err)
		}
		if len(links) != 0 || len(components) != 2 || notes.bunPeers != tc.want || len(notes.lines()) != 0 {
			t.Fatalf("manifest %s: %d components, %d links, coverage %+v, notes %v, want %+v", tc.manifest, len(components), len(links), notes.bunPeers, notes.lines(), tc.want)
		}
	}
}

// TestBunPeerCoverageSkipsThePreviousCacheEntry pins the producer bump that goes with recording Bun peer
// coverage. An SBOM cached under the previous identity has no peer coverage, so a missing required peer
// would not mark dependency resolution partial on a cache hit.
func TestBunPeerCoverageSkipsThePreviousCacheEntry(t *testing.T) {
	const previousBunProducer = "ownsbom/0.26.0"
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "bun.lock"), `{"packages":{"consumer":["consumer@1.0.0","",{"peerDependencies":{"helper":"^1.0.0"}}]}}`)
	id, cacheable, err := registry.SBOMProducerIdentity(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if identityProducer(id) == previousBunProducer || identityProducer(id) != ownsbomVersion || !cacheable {
		t.Fatalf("identity %q cacheable=%v, want %q, which differs from %q", id, cacheable, ownsbomVersion, previousBunProducer)
	}
}

// TestBunIncompatiblePeerKeepsTheInstalledEdge covers a peer whose selected slot holds an incompatible registry
// version. The copy still loads that package, so the edge stays and copies that load different versions stay
// apart, while the peer counts as a required gap.
func TestBunIncompatiblePeerKeepsTheInstalledEdge(t *testing.T) {
	const lock = `{
		"packages": {
			"a": ["a@1.0.0","",{"dependencies":{"consumer":"1.0.0"}}],
			"a/consumer": ["consumer@1.0.0","",{"peerDependencies":{"helper":"^1.0.0"}}],
			"a/helper": ["helper@2.0.0"],
			"consumer": ["consumer@1.0.0","",{"peerDependencies":{"helper":"^1.0.0"}}],
			"helper": ["helper@3.0.0"]
		}
	}`
	notes := &producerNotes{}
	components, deps, err := Bun{}.Parse(withProducerNotes(context.Background(), notes), ParseInput{Path: "bun.lock", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	consumers, targets := 0, map[string]bool{}
	for _, c := range components {
		if c.Name == "consumer" {
			consumers++
		}
	}
	for _, d := range deps {
		if d.Scope == "peer" {
			for _, to := range d.DependsOn {
				targets[to] = true
			}
		}
	}
	if consumers != 2 || len(targets) != 2 || !targets["pkg:npm/helper@2.0.0"] || !targets["pkg:npm/helper@3.0.0"] {
		t.Fatalf("consumer copies %d, peer targets %v; deps %+v", consumers, targets, deps)
	}
	if want := (sbom.BunPeerCoverage{MissingRequired: 2}); notes.bunPeers != want || len(notes.lines()) != 0 {
		t.Fatalf("coverage %+v notes %v, want %+v and no unresolved note", notes.bunPeers, notes.lines(), want)
	}
}

func TestBunPeerCoverageUsesEachSelectedCopy(t *testing.T) {
	const lock = `{"packages":{
		"consumer":["consumer@1.0.0","",{"peerDependencies":{"helper":"^1"}}],
		"helper":["helper@1.0.0"],
		"nested/consumer":["consumer@1.0.0","",{"peerDependencies":{"helper":"^1"}}],
		"nested/consumer/helper":["helper@2.0.0"]
	}}`
	notes := &producerNotes{}
	ctx := withProducerNotes(context.Background(), notes)
	components, links, err := Bun{}.Parse(ctx, ParseInput{Path: "bun.lock", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	if notes.bunPeers != (sbom.BunPeerCoverage{MissingRequired: 1}) {
		t.Fatalf("peer coverage = %+v, want one missing required peer in the nested copy", notes.bunPeers)
	}
	_, refs := bunRefOf(t, components)
	consumers := refs["pkg:npm/consumer@1.0.0"]
	// The nested copy loads its own node_modules/helper, 2.0.0, so its one edge goes there although ^1 rejects it.
	edges := map[string][]string{}
	for _, l := range links {
		edges[l.Ref] = append(edges[l.Ref], l.DependsOn...)
	}
	if len(consumers) != 2 || len(links) != 2 ||
		!slices.Equal(edges["synapse:bun:bun.lock:consumer"], []string{"pkg:npm/helper@1.0.0"}) ||
		!slices.Equal(edges["synapse:bun:bun.lock:nested/consumer"], []string{"pkg:npm/helper@2.0.0"}) {
		t.Fatalf("consumer copies = %v and edges = %+v, want each copy to reach only the helper it loads", consumers, links)
	}
}

// TestBunWildcardPeerAcceptsAVersionlessWorkspace covers a workspace that declares no version: a wildcard peer
// request is satisfied by it, as workspace:* already is, while a bounded range cannot be checked.
func TestBunWildcardPeerAcceptsAVersionlessWorkspace(t *testing.T) {
	for request, want := range map[string]sbom.BunPeerCoverage{
		"*":           {Workspace: 1},
		"":            {Workspace: 1},
		"x":           {Workspace: 1},
		"workspace:*": {Workspace: 1},
		"^1.0.0":      {MissingRequired: 1},
	} {
		lock := `{"workspaces":{"packages/helper":{"name":"helper"}},"packages":{"consumer":["consumer@1.0.0","",{"peerDependencies":{"helper":"` + request + `"}}],"helper":["helper@workspace:packages/helper"]}}`
		notes := &producerNotes{}
		if _, _, err := (Bun{}).Parse(withProducerNotes(context.Background(), notes), ParseInput{Path: "bun.lock", Content: []byte(lock)}); err != nil {
			t.Fatal(err)
		}
		if notes.bunPeers != want {
			t.Errorf("request %q: coverage %+v, want %+v", request, notes.bunPeers, want)
		}
	}
	// A wildcard still needs a provider: with no helper slot the peer is missing.
	notes := &producerNotes{}
	lock := `{"packages":{"consumer":["consumer@1.0.0","",{"peerDependencies":{"helper":"*"}}]}}`
	if _, _, err := (Bun{}).Parse(withProducerNotes(context.Background(), notes), ParseInput{Path: "bun.lock", Content: []byte(lock)}); err != nil {
		t.Fatal(err)
	}
	if want := (sbom.BunPeerCoverage{MissingRequired: 1}); notes.bunPeers != want {
		t.Errorf("wildcard without a provider: coverage %+v, want %+v", notes.bunPeers, want)
	}
}
