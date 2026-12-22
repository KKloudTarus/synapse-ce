package ownsbom

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
)

// previousPnpmProducer is the identity that cached pnpm graphs before v5 peer-context values resolved. The SCA
// cache keys an SBOM by the producer identity, so a graph stored under it must not match the current key.
const previousPnpmProducer = "ownsbom/0.20.0"

// TestPnpmPeerContextGraphSkipsThePreviousCacheEntry pins the producer bump that goes with the v5 peer-context
// parser change. A cache entry written under the previous identity for this tree holds no direct child from
// plugin: 1.0.0_react@18.2.0. The current identity must differ, the tree must stay cacheable, and a fresh
// generation must carry the project edge the old entry lacked.
func TestPnpmPeerContextGraphSkipsThePreviousCacheEntry(t *testing.T) {
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "pnpm-lock.yaml"), pnpmPlainV5Peer)
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"app"}`)

	id, cacheable, err := registry.SBOMProducerIdentity(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if identityProducer(id) == previousPnpmProducer {
		t.Fatalf("producer identity is still %q, so a graph cached before the parser change would be reused", id)
	}
	if identityProducer(id) != ownsbomVersion || !cacheable {
		t.Fatalf("identity %q cacheable=%v, want %q and cacheable", id, cacheable, ownsbomVersion)
	}

	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if doc.GeneratorVersion != identityProducer(id) {
		t.Fatalf("generated under %q, cache key %q", doc.GeneratorVersion, id)
	}
	var direct []string
	for _, row := range doc.Dependencies {
		if row.ProjectRoot && row.Ref == "pkg:npm/app" {
			direct = append(direct, row.DependsOn...)
		}
	}
	slices.Sort(direct)
	if want := []string{"pkg:npm/plugin@1.0.0", "pkg:npm/react@18.2.0"}; !slices.Equal(direct, want) {
		t.Fatalf("project direct children %v, want %v", direct, want)
	}
}
