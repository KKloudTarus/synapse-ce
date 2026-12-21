package sbom

import "slices"

// PackageGraph indexes the dependency-graph nodes of an inventory by package. A parser can split one package
// version into several nodes, each named by a DependencyRef; the graph lists them under the package's
// ComponentID and names every node back by that ComponentID.
type PackageGraph struct {
	nodes    map[string][]string
	identity map[string]string
	members  map[string]bool
}

// NewPackageGraph indexes the graph nodes of components.
func NewPackageGraph(components []Component) PackageGraph {
	g := PackageGraph{
		nodes:    make(map[string][]string, len(components)),
		identity: make(map[string]string, len(components)),
		members:  make(map[string]bool, len(components)),
	}
	for i := range components {
		c := &components[i]
		id, node := ComponentID(c.Name, c.Version, c.PURL), c.DependencyID()
		if !g.members[node] {
			g.nodes[id] = append(g.nodes[id], node)
			g.identity[node] = id
			g.members[node] = true
		}
	}
	return g
}

// Reach combines the graph facts of every node of the package id names: the shortest path to a root, whether
// any node is direct (IsDirect), and the sorted union of the direct dependencies that introduce it
// (IntroducedBy). Path and introducers name each node by its ComponentID, so a split copy reads as its
// package. An id with no node in deps has a nil path and no introducers.
//
// Reach reads deps once per call. A caller asking about many packages of one inventory builds one
// DependencyIndex and calls ReachIndexed instead.
func (g PackageGraph) Reach(deps []Dependency, id string) (path []string, direct bool, introducers []string) {
	return g.ReachIndexed(NewDependencyIndex(deps), id)
}

// ReachIndexed is Reach over an index of the same inventory's dependencies, so the reverse edges are read once
// for every package asked about. Each call walks only the ancestors of the package's own nodes.
func (g PackageGraph) ReachIndexed(idx *DependencyIndex, id string) (path []string, direct bool, introducers []string) {
	name := func(node string) string {
		if id, ok := g.identity[node]; ok {
			return id
		}
		return node
	}
	for _, node := range g.nodes[id] {
		if p := idx.PathToRoot(node); p != nil && (path == nil || len(p) < len(path)) {
			path = p
		}
		direct = direct || idx.IsDirect(g.members, node)
		for _, introducer := range idx.IntroducedBy(node) {
			introducers = append(introducers, name(introducer))
		}
	}
	for i, node := range path {
		path[i] = name(node)
	}
	slices.Sort(introducers)
	return path, direct, slices.Compact(introducers)
}
