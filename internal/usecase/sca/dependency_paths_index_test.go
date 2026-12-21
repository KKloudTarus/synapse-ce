package sca

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
)

// attachDependencyPaths builds one dependency index for every finding. Each finding must read exactly what
// a fresh per-package walk reads, across split copies, cycles, self-links and a finding absent from the graph.
func TestAttachDependencyPathsMatchesPerPackageReach(t *testing.T) {
	for seed := int64(1); seed <= 20; seed++ {
		rng := rand.New(rand.NewSource(seed))
		n := 8 + int(seed)*2
		name := func(i int) string { return fmt.Sprintf("p%02d", i) }
		var components []sbom.Component
		for i := 0; i < n; i++ {
			components = append(components, sbom.Component{Name: name(i), Version: "1"})
			if i%4 == 1 {
				components = append(components, sbom.Component{Name: name(i), Version: "1", DependencyRef: name(i) + "#b"})
			}
		}
		node := func(i int) string {
			if i%4 == 1 && rng.Intn(2) == 0 {
				return name(i) + "#b"
			}
			return sbom.ComponentID(name(i), "1", "")
		}
		var deps []sbom.Dependency
		for i := 0; i < n; i++ {
			d := sbom.Dependency{Ref: node(i), ProjectRoot: i == 0}
			for e := 0; e < 2; e++ {
				switch r := rng.Intn(10); {
				case r == 0:
					d.DependsOn = append(d.DependsOn, d.Ref) // self-link
				case r < 3:
					d.DependsOn = append(d.DependsOn, node(rng.Intn(n))) // may close a cycle
				case i+1 < n:
					d.DependsOn = append(d.DependsOn, node(i+1+rng.Intn(n-i-1)))
				}
			}
			deps = append(deps, d)
		}
		doc := &sbom.SBOM{Components: components, Dependencies: deps}
		var vulns []vulnerability.Vulnerability
		for i := 0; i < n; i++ {
			vulns = append(vulns, vulnerability.Vulnerability{ID: fmt.Sprintf("V-%d", i), Component: name(i), Version: "1"})
		}
		vulns = append(vulns, vulnerability.Vulnerability{ID: "V-absent", Component: "absent", Version: "1"})
		attachDependencyPaths(doc, vulns)
		graph := sbom.NewPackageGraph(components)
		for _, v := range vulns {
			id := sbom.ComponentID(v.Component, v.Version, "")
			if v.Component == "absent" {
				if v.Path != nil || v.Direct || v.Introducers != nil {
					t.Fatalf("seed %d: a finding outside the inventory got graph facts: %+v", seed, v)
				}
				continue
			}
			path, direct, introducers := graph.Reach(deps, id)
			if !slices.Equal(v.Path, path) || v.Direct != direct || !slices.Equal(v.Introducers, introducers) {
				t.Fatalf("seed %d %s: got path=%v direct=%v introducers=%v, want %v %v %v", seed, id, v.Path, v.Direct, v.Introducers, path, direct, introducers)
			}
		}
	}
}
