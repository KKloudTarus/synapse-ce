package sbom

import "sort"

// The legacy* functions are the implementations PathToRoot, IsDirect and IntroducedBy had before the
// dependency index. They rebuild the reverse edges on every call and copy the partial path at every step,
// and they stay here as the oracle the index must match exactly.

func legacyPathToRoot(deps []Dependency, target string) []string {
	dependents := map[string][]string{} // who depends on X
	hasDependent := map[string]bool{}
	inGraph := map[string]bool{}
	for _, d := range deps {
		inGraph[d.Ref] = true
		for _, on := range d.DependsOn {
			dependents[on] = append(dependents[on], d.Ref)
			hasDependent[on] = true
			inGraph[on] = true
		}
	}
	if !inGraph[target] {
		return nil
	}
	if !hasDependent[target] {
		return []string{target} // already a root (direct dependency)
	}
	visited := map[string]bool{target: true}
	type node struct {
		id   string
		path []string
	}
	queue := []node{{target, []string{target}}}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, p := range dependents[n.id] {
			if visited[p] {
				continue
			}
			visited[p] = true
			np := append([]string{p}, n.path...)
			if !hasDependent[p] {
				return np // reached a root
			}
			queue = append(queue, node{p, np})
		}
	}
	return []string{target} // only reachable via a cycle; report the package itself
}

func legacyIsDirect(deps []Dependency, componentIDs map[string]bool, target string) bool {
	inGraph := false
	hasComponentDependent := false
	for _, d := range deps {
		if d.Ref == target {
			inGraph = true
		}
		for _, on := range d.DependsOn {
			if on == target {
				if d.ProjectRoot && d.Ref != "" {
					return true
				}
				inGraph = true
				if componentIDs[d.Ref] {
					hasComponentDependent = true
				}
			}
		}
	}
	return inGraph && !hasComponentDependent
}

func legacyIntroducedBy(deps []Dependency, target string) []string {
	dependents := map[string][]string{} // who depends on X
	hasDependent := map[string]bool{}
	inGraph := map[string]bool{}
	for _, d := range deps {
		inGraph[d.Ref] = true
		for _, on := range d.DependsOn {
			dependents[on] = append(dependents[on], d.Ref)
			hasDependent[on] = true
			inGraph[on] = true
		}
	}
	if !inGraph[target] {
		return nil
	}
	if !hasDependent[target] {
		return []string{target} // already a root (direct dependency)
	}
	roots := map[string]bool{}
	visited := map[string]bool{target: true}
	queue := []string{target}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, p := range dependents[n] {
			if visited[p] {
				continue
			}
			visited[p] = true
			if hasDependent[p] {
				queue = append(queue, p) // keep walking up toward the roots
			} else {
				roots[p] = true // a top-level dependency that introduces target
			}
		}
	}
	if len(roots) == 0 {
		return nil // reachable only via a cycle: no clean introducer
	}
	out := make([]string, 0, len(roots))
	for r := range roots {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
