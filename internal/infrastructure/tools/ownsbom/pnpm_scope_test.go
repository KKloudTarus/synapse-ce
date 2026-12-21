package ownsbom

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestPnpmScopeUsesExactSnapshotBeforeMergingPeers(t *testing.T) {
	const prod = `  packages/app:
    dependencies:
      plugin: {version: '1.0.0(peer@1.0.0)'}
    optionalDependencies:
      connector: {version: 1.0.0}
`
	const dev = `  packages/tools:
    devDependencies:
      alias: {version: 'npm:plugin@1.0.0(peer@2.0.0)'}
      shared: {version: 1.0.0}
`
	const body = `packages:
  plugin@1.0.0: {}
  peer@1.0.0: {}
  peer@2.0.0: {}
  helper@1.0.0: {}
  shared@1.0.0: {}
  connector@1.0.0: {}
  addon@1.0.0: {}
  extra@1.0.0: {}
snapshots:
  plugin@1.0.0(peer@1.0.0):
    dependencies: {peer: 1.0.0}
    optionalDependencies: {connector: 1.0.0}
  plugin@1.0.0(peer@2.0.0):
    dependencies:
      other: peer@2.0.0
      connector: 1.0.0
    optionalDependencies: {extra: 1.0.0}
  peer@1.0.0:
    dependencies: {shared: 1.0.0}
  peer@2.0.0:
    dependencies: {helper: 1.0.0}
  helper@1.0.0:
    dependencies: {peer: 2.0.0, shared: 1.0.0}
  connector@1.0.0:
    optionalDependencies: {addon: 1.0.0, absent: 9.9.9}
  shared@1.0.0: {}
  addon@1.0.0: {}
  extra@1.0.0: {}
`
	want := map[string]string{
		"plugin@1.0.0": sbom.ScopeProduction, "peer@1.0.0": sbom.ScopeProduction,
		"peer@2.0.0": sbom.ScopeDevelopment, "helper@1.0.0": sbom.ScopeDevelopment,
		"shared@1.0.0": sbom.ScopeProduction, "connector@1.0.0": sbom.ScopeProduction,
		"addon@1.0.0": sbom.ScopeProduction, "extra@1.0.0": sbom.ScopeDevelopment,
	}
	var previous []sbom.Dependency
	for _, importers := range []string{prod + dev, dev + prod} {
		notes := &producerNotes{}
		lock := "lockfileVersion: '9.0'\nimporters:\n" + importers + body
		comps, deps, err := Pnpm{}.Parse(withProducerNotes(context.Background(), notes), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(lock)})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, c := range comps {
			key := c.Name + "@" + c.Version
			got[key] = sbom.MergeScope(got[key], c.Scope)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("scopes = %v, want %v", got, want)
		}
		if previous != nil && !reflect.DeepEqual(previous, deps) {
			t.Error("reversing importers changed edges")
		}
		previous = deps
		targets := map[string]string{}
		snapshotNames := map[string]string{}
		for _, key := range []string{"plugin@1.0.0(peer@1.0.0)", "plugin@1.0.0(peer@2.0.0)"} {
			snapshotNames[pnpmSnapshotRef("pnpm-lock.yaml", key)] = key
		}
		for _, d := range deps {
			for _, target := range d.DependsOn {
				ref := strings.TrimPrefix(d.Ref, "pkg:npm/")
				if name := snapshotNames[d.Ref]; name != "" {
					ref = name
				}
				key := ref + " -> " + strings.TrimPrefix(target, "pkg:npm/")
				targets[key] = d.Scope
				if d.Optional {
					targets[key] += " optional"
				}
			}
		}
		expected := map[string]string{
			"plugin@1.0.0(peer@1.0.0) -> connector@1.0.0": "production optional",
			"plugin@1.0.0(peer@2.0.0) -> connector@1.0.0": "development",
			"plugin@1.0.0(peer@1.0.0) -> peer@1.0.0":      "production",
			"plugin@1.0.0(peer@2.0.0) -> peer@2.0.0":      "development",
			"plugin@1.0.0(peer@2.0.0) -> extra@1.0.0":     "development optional",
			"peer@1.0.0 -> shared@1.0.0":                  "production",
			"peer@2.0.0 -> helper@1.0.0":                  "development",
			"helper@1.0.0 -> peer@2.0.0":                  "development",
			"helper@1.0.0 -> shared@1.0.0":                "development",
			"connector@1.0.0 -> addon@1.0.0":              "production optional",
		}
		if !reflect.DeepEqual(targets, expected) {
			t.Errorf("edges = %v, want %v", targets, expected)
		}
		if msg := strings.Join(notes.lines(), " "); !strings.Contains(msg, "optional") || !strings.Contains(msg, "absent@9.9.9") {
			t.Errorf("missing optional branch warning = %q", msg)
		}
	}
}

func TestPnpmEmptyAndIncompleteImporters(t *testing.T) {
	const packages = "lockfileVersion: '9.0'\npackages:\n  a@1.0.0: {}\n  b@1.0.0: {}\n"
	for _, tc := range []struct{ lock, reason string }{
		{"importers: {'.': {}}\nsnapshots:\n  a@1.0.0: {dependencies: {b: 1.0.0}}\n  b@1.0.0: {}\n", "no path from an importer"},
		{"importers: {'.': {dependencies: {a: {version: 1.0.0}}}}\n", "a@1.0.0 has no matching snapshot"},
	} {
		notes := &producerNotes{}
		comps, deps, err := Pnpm{}.Parse(withProducerNotes(context.Background(), notes), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(packages + tc.lock)})
		if err != nil || len(comps) != 2 || len(deps) != 0 || comps[0].Scope != sbom.ScopeUnknown || comps[1].Scope != sbom.ScopeUnknown || !strings.Contains(strings.Join(notes.lines(), " "), tc.reason) {
			t.Errorf("want unknown scope and %q, got %v %v %v %v", tc.reason, comps, deps, notes.lines(), err)
		}
	}
}

func TestPnpmMissingSnapshotDoesNotBorrowAnotherPeer(t *testing.T) {
	const lock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      plugin: {version: '1.0.0(peer@1.0.0)'}
    devDependencies:
      leaf: {version: 1.0.0}
packages:
  plugin@1.0.0: {}
  leaf@1.0.0: {}
snapshots:
  plugin@1.0.0(peer@2.0.0):
    dependencies: {leaf: 1.0.0}
  leaf@1.0.0: {}
`
	notes := &producerNotes{}
	comps, deps, err := Pnpm{}.Parse(withProducerNotes(context.Background(), notes), ParseInput{Path: "pnpm-lock.yaml", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 0 {
		t.Errorf("an unselected peer supplied edges: %v", deps)
	}
	scopes := map[string]string{}
	for _, c := range comps {
		scopes[c.Name] = c.Scope
	}
	if scopes["plugin"] != sbom.ScopeUnknown || scopes["leaf"] != sbom.ScopeDevelopment {
		t.Errorf("unexpected scopes %v", scopes)
	}
	if msg := strings.Join(notes.lines(), " "); !strings.Contains(msg, "snapshot") || !strings.Contains(msg, "plugin@1.0.0(peer@1.0.0)") {
		t.Errorf("missing snapshot reason = %q", msg)
	}
}
