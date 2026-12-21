package sca

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

func TestPnpmWorkspaceOwnershipExports(t *testing.T) {
	root := t.TempDir()
	writeFile := func(name, content string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("package.json", `{"name":"root","version":"1.0.0"}`)
	writeFile("packages/a/package.json", `{"name":"member","version":"1.0.0"}`)
	writeFile("packages/b/package.json", `{"name":"member","version":"1.0.0"}`)
	registry, err := ownsbom.New(ownsbom.Pnpm{})
	if err != nil {
		t.Fatal(err)
	}
	const lockPrefix = `lockfileVersion: '9.0'
packages:
  root-dep@1.0.0: {}
  member-dep@2.0.0: {}
snapshots:
  root-dep@1.0.0: {}
  member-dep@2.0.0: {}
importers:
  .:
    dependencies:
      root-dep: {specifier: ^1.0.0, version: 1.0.0}
`
	const moveDeclaration = `    devDependencies:
      member-dep: {specifier: ^2.0.0, version: 2.0.0}
`
	const a = `  packages/a:
    dependencies:
      member: {specifier: 'workspace:*', version: 'link:../b'}
    optionalDependencies:
      missing: {specifier: 'workspace:*', version: 'link:../missing'}
`
	const b = `  packages/b:
    dependencies: {}
`
	const missing = `  packages/missing:
    dependencies: {}
`
	var originalRefs [2]string
	for _, ownerA := range []bool{true, false} {
		movingA, movingB := "", moveDeclaration
		if ownerA {
			movingA, movingB = moveDeclaration, ""
		}
		writeFile("pnpm-lock.yaml", lockPrefix+a+movingA+b+movingB+missing)
		doc, err := registry.Generate(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		native, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		var decoded sbom.SBOM
		if err := json.Unmarshal(native, &decoded); err != nil {
			t.Fatal(err)
		}
		memberRefs := map[string]string{}
		for _, c := range decoded.Components {
			if c.Name == "member" && c.Version == "1.0.0" && len(c.Locations) == 1 {
				memberRefs[c.Locations[0]] = c.DependencyID()
			}
		}
		refA, refB := memberRefs["packages/a/package.json"], memberRefs["packages/b/package.json"]
		if refA == "" || refB == "" || refA == refB || len(decoded.Components) != 4 {
			t.Fatalf("native components = %+v", decoded.Components)
		}
		if refs := [2]string{refA, refB}; ownerA {
			originalRefs = refs
		} else if refs != originalRefs {
			t.Fatalf("owner references changed when a declaration moved: %v to %v", originalRefs, refs)
		}
		want := map[string][]string{
			"pkg:npm/root@1.0.0": {"pkg:npm/root-dep@1.0.0"},
			refA:                 {refB},
		}
		mover := refB
		if ownerA {
			mover = refA
		}
		want[mover] = append(want[mover], "pkg:npm/member-dep@2.0.0")
		nativeEdges := map[string][]string{}
		for _, d := range decoded.Dependencies {
			nativeEdges[d.Ref] = append(nativeEdges[d.Ref], d.DependsOn...)
		}
		checkEdges := func(format string, edges map[string][]string) {
			t.Helper()
			for _, links := range edges {
				slices.Sort(links)
			}
			for _, links := range want {
				slices.Sort(links)
			}
			if !reflect.DeepEqual(edges, want) {
				t.Fatalf("%s links = %v, want %v", format, edges, want)
			}
		}
		checkEdges("native", nativeEdges)

		cdx := buildCycloneDX(doc, "project", time.Unix(0, 0))
		memberCount := 0
		for _, c := range cdx.Components {
			if c.BOMRef == refA || c.BOMRef == refB {
				memberCount++
				if c.Name != "member" || c.Version != "1.0.0" || c.Evidence == nil || len(c.Evidence.Occurrences) != 1 {
					t.Fatalf("CycloneDX member = %+v", c)
				}
			}
		}
		if memberCount != 2 {
			t.Fatalf("CycloneDX ownership = %+v", cdx.Components)
		}
		cdxEdges := map[string][]string{}
		for _, d := range cdx.Dependencies {
			ref := d.Ref
			if ref == cdx.Metadata.Component.BOMRef {
				ref = "pkg:npm/root@1.0.0"
			}
			cdxEdges[ref] = append(cdxEdges[ref], d.DependsOn...)
		}
		checkEdges("CycloneDX", cdxEdges)
	}
}
