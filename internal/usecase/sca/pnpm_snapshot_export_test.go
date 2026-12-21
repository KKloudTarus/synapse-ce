package sca

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

func TestPnpmSnapshotExportKeepsPeerPathsSeparate(t *testing.T) {
	const lock = `lockfileVersion: "9.0"
importers:
  .:
    dependencies:
      prod: {version: 1.0.0}
    devDependencies:
      dev: {version: 1.0.0}
packages:
  prod@1.0.0: {}
  dev@1.0.0: {}
  plugin@2.0.0: {}
  rollup@4.34.2: {}
  rollup@4.36.0: {}
snapshots:
  prod@1.0.0:
    dependencies: {plugin: "2.0.0(rollup@4.34.2)"}
  dev@1.0.0:
    dependencies: {plugin: "2.0.0(rollup@4.36.0)"}
  plugin@2.0.0(rollup@4.34.2):
    dependencies: {rollup: 4.34.2}
  plugin@2.0.0(rollup@4.36.0):
    optionalDependencies: {rollup: 4.36.0}
  rollup@4.34.2: {}
  rollup@4.36.0: {}
`
	components, dependencies, err := (ownsbom.Pnpm{}).Parse(context.Background(), ownsbom.ParseInput{Path: "pnpm-lock.yaml", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	doc := &sbom.SBOM{Components: components, Dependencies: dependencies}
	cdx := buildCycloneDX(doc, "fixture", time.Unix(0, 0))
	nativeRefs, cdxRefs := map[string]string{}, map[string]string{}
	for _, c := range components {
		nativeRefs[c.DependencyID()] = c.PURL
	}
	for _, c := range cdx.Components {
		cdxRefs[c.BOMRef] = c.PURL
	}
	nativeEdges, cdxEdges := map[string][]string{}, map[string][]string{}
	for _, d := range dependencies {
		nativeEdges[d.Ref] = append(nativeEdges[d.Ref], d.DependsOn...)
	}
	for _, d := range cdx.Dependencies {
		cdxEdges[d.Ref] = append(cdxEdges[d.Ref], d.DependsOn...)
	}
	for _, tc := range []struct {
		start, target, scope string
		optional             bool
	}{
		{"pkg:npm/prod@1.0.0", "pkg:npm/rollup@4.34.2", sbom.ScopeProduction, false},
		{"pkg:npm/dev@1.0.0", "pkg:npm/rollup@4.36.0", sbom.ScopeDevelopment, true},
	} {
		plugins := nativeEdges[tc.start]
		if len(plugins) != 1 || !slices.Equal(plugins, cdxEdges[tc.start]) {
			t.Fatalf("unexpected plugin refs for %s: native %v, CycloneDX %v", tc.start, plugins, cdxEdges[tc.start])
		}
		ref := plugins[0]
		if !strings.HasPrefix(ref, sbom.PnpmSnapshotRefPrefix) || nativeRefs[ref] != "pkg:npm/plugin@2.0.0" || cdxRefs[ref] != nativeRefs[ref] {
			t.Fatalf("unexpected plugin identity for %s: %s", tc.start, ref)
		}
		if !slices.Equal(nativeEdges[ref], []string{tc.target}) || !slices.Equal(cdxEdges[ref], []string{tc.target}) {
			t.Fatalf("unexpected targets for %s: native %v, CycloneDX %v", tc.start, nativeEdges[ref], cdxEdges[ref])
		}
		for _, d := range dependencies {
			if d.Ref == ref && (d.Scope != tc.scope || d.Optional != tc.optional) {
				t.Fatalf("unexpected edge metadata for %s: %+v", tc.start, d)
			}
		}
	}
	vulns := []vulnerability.Vulnerability{{Component: "plugin", Version: "2.0.0"}}
	attachDependencyPaths(doc, vulns)
	if got := vulns[0].Introducers; !slices.Equal(got, []string{"pkg:npm/dev@1.0.0", "pkg:npm/prod@1.0.0"}) {
		t.Fatalf("advisory introducers = %v", got)
	}
}
