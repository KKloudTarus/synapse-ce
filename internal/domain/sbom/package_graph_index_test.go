package sbom

import (
	"math/rand"
	"slices"
	"testing"
)

// legacyReach is PackageGraph.Reach as it read before the index: every node of the package rebuilds its own
// walk from the raw edge list.
func legacyReach(g PackageGraph, deps []Dependency, id string) (path []string, direct bool, introducers []string) {
	name := func(node string) string {
		if id, ok := g.identity[node]; ok {
			return id
		}
		return node
	}
	for _, node := range g.nodes[id] {
		if p := legacyPathToRoot(deps, node); p != nil && (path == nil || len(p) < len(path)) {
			path = p
		}
		direct = direct || legacyIsDirect(deps, g.members, node)
		for _, introducer := range legacyIntroducedBy(deps, node) {
			introducers = append(introducers, name(introducer))
		}
	}
	for i, node := range path {
		path[i] = name(node)
	}
	slices.Sort(introducers)
	return path, direct, slices.Compact(introducers)
}

// splitCopyInventory builds components for every ref of a random graph. About one package in five is split
// into two graph nodes: the second copy is named by a DependencyRef, and edges to the package are spread
// across both copies, so the reach of a package is the union over its copies.
func splitCopyInventory(seed int64, nodes int) ([]Component, []Dependency, []string) {
	deps, _ := randomGraph(seed, nodes, nodes*2)
	rng := rand.New(rand.NewSource(seed * 31))
	var components []Component
	var packages []string
	copyOf := map[string]string{}
	seen := map[string]bool{}
	for _, d := range deps {
		for _, ref := range append([]string{d.Ref}, d.DependsOn...) {
			if seen[ref] {
				continue
			}
			seen[ref] = true
			components = append(components, Component{Name: ref, Version: "1"})
			packages = append(packages, ComponentID(ref, "1", ""))
			if rng.Intn(5) == 0 {
				split := ref + "#copy"
				copyOf[ref] = split
				components = append(components, Component{Name: ref, Version: "1", DependencyRef: split})
			}
		}
	}
	// The graph names the first copy by its ComponentID and the second by its DependencyRef.
	rename := func(ref string) string { return ComponentID(ref, "1", "") }
	out := make([]Dependency, 0, len(deps)*2)
	for i, d := range deps {
		next := Dependency{Ref: rename(d.Ref), ProjectRoot: d.ProjectRoot}
		for j, on := range d.DependsOn {
			target := rename(on)
			if split, ok := copyOf[on]; ok && (i+j)%2 == 1 {
				target = split
			}
			next.DependsOn = append(next.DependsOn, target)
		}
		out = append(out, next)
		if split, ok := copyOf[d.Ref]; ok && i%3 == 0 {
			out = append(out, Dependency{Ref: split, DependsOn: slices.Clone(next.DependsOn)})
		}
	}
	return components, out, packages
}

func TestPackageGraphReachIndexedMatchesLegacy(t *testing.T) {
	for seed := int64(1); seed <= 30; seed++ {
		components, deps, packages := splitCopyInventory(seed, 6+int(seed)*3)
		g := NewPackageGraph(components)
		idx := NewDependencyIndex(deps)
		for _, id := range append(packages, "absent@0") {
			wantPath, wantDirect, wantIntroducers := legacyReach(g, deps, id)
			gotPath, gotDirect, gotIntroducers := g.ReachIndexed(idx, id)
			if !slices.Equal(gotPath, wantPath) || (gotPath == nil) != (wantPath == nil) {
				t.Fatalf("seed %d %s: path = %v, legacy %v", seed, id, gotPath, wantPath)
			}
			if gotDirect != wantDirect {
				t.Fatalf("seed %d %s: direct = %v, legacy %v", seed, id, gotDirect, wantDirect)
			}
			if !slices.Equal(gotIntroducers, wantIntroducers) {
				t.Fatalf("seed %d %s: introducers = %v, legacy %v", seed, id, gotIntroducers, wantIntroducers)
			}
			// Reach builds its own index per call and must agree too.
			p, d, in := g.Reach(deps, id)
			if !slices.Equal(p, wantPath) || d != wantDirect || !slices.Equal(in, wantIntroducers) {
				t.Fatalf("seed %d %s: Reach = %v %v %v, legacy %v %v %v", seed, id, p, d, in, wantPath, wantDirect, wantIntroducers)
			}
		}
	}
}

// One index answers for one inventory only. Alternating two inventories and returning to the first must give
// the first inventory's answers again.
func TestPackageGraphReachIndexedStaysWithItsInventory(t *testing.T) {
	compA, depsA, pkgA := splitCopyInventory(3, 20)
	compB, depsB, pkgB := splitCopyInventory(4, 25)
	gA, gB := NewPackageGraph(compA), NewPackageGraph(compB)
	idxA, idxB := NewDependencyIndex(depsA), NewDependencyIndex(depsB)
	for round := 0; round < 3; round++ {
		for _, id := range pkgA {
			wantPath, wantDirect, wantIntroducers := legacyReach(gA, depsA, id)
			p, d, in := gA.ReachIndexed(idxA, id)
			if !slices.Equal(p, wantPath) || d != wantDirect || !slices.Equal(in, wantIntroducers) {
				t.Fatalf("round %d inventory A %s diverged", round, id)
			}
		}
		for _, id := range pkgB {
			wantPath, wantDirect, wantIntroducers := legacyReach(gB, depsB, id)
			p, d, in := gB.ReachIndexed(idxB, id)
			if !slices.Equal(p, wantPath) || d != wantDirect || !slices.Equal(in, wantIntroducers) {
				t.Fatalf("round %d inventory B %s diverged", round, id)
			}
		}
	}
}

// BenchmarkPackageGraphReach is the attachDependencyPaths workload after split copies: one PackageGraph and
// every package of the inventory asked about. Index construction is inside the timed loop.
func BenchmarkPackageGraphReach(b *testing.B) {
	components, deps, packages := splitCopyInventory(7, 1900)
	g := NewPackageGraph(components)
	run := func(name string, targets []string) {
		b.Run("legacy/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				for _, id := range targets {
					_, _, _ = legacyReach(g, deps, id)
				}
			}
		})
		b.Run("index/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				idx := NewDependencyIndex(deps)
				for _, id := range targets {
					_, _, _ = g.ReachIndexed(idx, id)
				}
			}
		})
	}
	run("all", packages)
	run("subset16", packages[len(packages)-16:])
	run("one", packages[len(packages)-1:])
}
