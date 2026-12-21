package sbom

import "sort"

// DependencyIndex answers PathToRoot, IsDirect and IntroducedBy for many targets of one dependency graph
// without rebuilding the reverse edges for each query. Building it reads every edge once; each query then
// walks only the ancestors of its target. It computes nothing for a target until that target is asked about.
//
// Answers are identical to the package functions of the same names, including the choice among equal-length
// paths: dependents are visited in the order the edges appear in the graph.
//
// An index holds per-query scratch space, so one index must not be queried from several goroutines at once.
type DependencyIndex struct {
	ids    map[string]int32
	names  []string
	inEdge [][]int32 // inEdge[n] lists the refs that depend on n, in edge order, duplicates kept
	// declared marks a target that a project root (ProjectRoot with a non-empty Ref) lists directly.
	declared []bool

	// Scratch for one query. stamp[n] == epoch marks n as visited in the current walk; parent[n] is the
	// node that discovered n, so a path is rebuilt once at the end instead of copied at every step.
	stamp  []uint32
	epoch  uint32
	parent []int32
	queue  []int32
}

// NewDependencyIndex reads deps once. The index keeps no reference to deps.
func NewDependencyIndex(deps []Dependency) *DependencyIndex {
	idx := &DependencyIndex{ids: make(map[string]int32, len(deps)*2)}
	for _, d := range deps {
		ref := idx.intern(d.Ref)
		for _, on := range d.DependsOn {
			target := idx.intern(on)
			idx.inEdge[target] = append(idx.inEdge[target], ref)
			if d.ProjectRoot && d.Ref != "" {
				idx.declared[target] = true
			}
		}
	}
	idx.stamp = make([]uint32, len(idx.names))
	idx.parent = make([]int32, len(idx.names))
	return idx
}

func (idx *DependencyIndex) intern(name string) int32 {
	if id, ok := idx.ids[name]; ok {
		return id
	}
	id := int32(len(idx.names))
	idx.ids[name] = id
	idx.names = append(idx.names, name)
	idx.inEdge = append(idx.inEdge, nil)
	idx.declared = append(idx.declared, false)
	return id
}

// begin starts a new walk and returns its epoch. When the counter wraps, every stamp is cleared so no stale
// mark can match.
func (idx *DependencyIndex) begin() uint32 {
	idx.epoch++
	if idx.epoch == 0 {
		clear(idx.stamp)
		idx.epoch = 1
	}
	idx.queue = idx.queue[:0]
	return idx.epoch
}

// PathToRoot matches the package function PathToRoot for the indexed graph.
func (idx *DependencyIndex) PathToRoot(target string) []string {
	t, ok := idx.ids[target]
	if !ok {
		return nil
	}
	if len(idx.inEdge[t]) == 0 {
		return []string{target} // already a root (direct dependency)
	}
	epoch := idx.begin()
	idx.stamp[t] = epoch
	idx.queue = append(idx.queue, t)
	for head := 0; head < len(idx.queue); head++ {
		n := idx.queue[head]
		for _, p := range idx.inEdge[n] {
			if idx.stamp[p] == epoch {
				continue
			}
			idx.stamp[p] = epoch
			idx.parent[p] = n
			if len(idx.inEdge[p]) == 0 {
				return idx.pathFrom(p, t) // reached a root
			}
			idx.queue = append(idx.queue, p)
		}
	}
	return []string{target} // only reachable via a cycle; report the package itself
}

// pathFrom rebuilds [root, ..., target] by following parent links from root down to target.
func (idx *DependencyIndex) pathFrom(root, target int32) []string {
	length := 1
	for n := root; n != target; n = idx.parent[n] {
		length++
	}
	out := make([]string, 0, length)
	for n := root; ; n = idx.parent[n] {
		out = append(out, idx.names[n])
		if n == target {
			return out
		}
	}
}

// IsDirect matches the package function IsDirect for the indexed graph.
func (idx *DependencyIndex) IsDirect(componentIDs map[string]bool, target string) bool {
	t, ok := idx.ids[target]
	if !ok {
		return false
	}
	if idx.declared[t] {
		return true
	}
	for _, p := range idx.inEdge[t] {
		if componentIDs[idx.names[p]] {
			return false
		}
	}
	return true
}

// IntroducedBy matches the package function IntroducedBy for the indexed graph.
func (idx *DependencyIndex) IntroducedBy(target string) []string {
	t, ok := idx.ids[target]
	if !ok {
		return nil
	}
	if len(idx.inEdge[t]) == 0 {
		return []string{target} // already a root (direct dependency)
	}
	epoch := idx.begin()
	idx.stamp[t] = epoch
	idx.queue = append(idx.queue, t)
	var out []string
	for head := 0; head < len(idx.queue); head++ {
		for _, p := range idx.inEdge[idx.queue[head]] {
			if idx.stamp[p] == epoch {
				continue
			}
			idx.stamp[p] = epoch
			if len(idx.inEdge[p]) == 0 {
				out = append(out, idx.names[p]) // a top-level dependency that introduces target
			} else {
				idx.queue = append(idx.queue, p) // keep walking up toward the roots
			}
		}
	}
	if len(out) == 0 {
		return nil // reachable only via a cycle: no clean introducer
	}
	sort.Strings(out)
	return out
}
