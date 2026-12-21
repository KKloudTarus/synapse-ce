package jsprogram

import (
	"cmp"
	"slices"
)

// indexChildren groups child symbol IDs by parent and name, each group sorted. It sorts the
// positions of the parented symbols once by (parent, name, ID), so every group is a contiguous run.
// All groups share one backing array and every map is created with its exact size, so the work is
// O(n log n) in the n parented symbols with three allocations plus one per parent map. Each group is a
// full slice expression (len == cap), so an append by a caller copies it and never touches a neighbour.
func indexChildren(symbols []Symbol) map[string]map[string][]string {
	positions := make([]int32, 0, len(symbols))
	for i := range symbols {
		if symbols[i].ParentID != "" {
			positions = append(positions, int32(i))
		}
	}
	if len(positions) == 0 {
		return map[string]map[string][]string{}
	}
	slices.SortFunc(positions, func(a, b int32) int {
		left, right := &symbols[a], &symbols[b]
		if c := cmp.Compare(left.ParentID, right.ParentID); c != 0 {
			return c
		}
		if c := cmp.Compare(left.Name, right.Name); c != 0 {
			return c
		}
		return cmp.Compare(left.ID, right.ID)
	})
	ids := make([]string, len(positions))
	parents := 0
	for i, position := range positions {
		ids[i] = symbols[position].ID
		if i == 0 || symbols[position].ParentID != symbols[positions[i-1]].ParentID {
			parents++
		}
	}
	children := make(map[string]map[string][]string, parents)
	for start := 0; start < len(positions); {
		parent := symbols[positions[start]].ParentID
		end, names := start, 0
		for end < len(positions) && symbols[positions[end]].ParentID == parent {
			if end == start || symbols[positions[end]].Name != symbols[positions[end-1]].Name {
				names++
			}
			end++
		}
		byName := make(map[string][]string, names)
		for run := start; run < end; {
			name := symbols[positions[run]].Name
			stop := run + 1
			for stop < end && symbols[positions[stop]].Name == name {
				stop++
			}
			byName[name] = ids[run:stop:stop]
			run = stop
		}
		children[parent] = byName
		start = end
	}
	return children
}

// groupCallsByScope groups calls by caller and keeps the document order within each caller. A counting
// pass sizes every group, so all groups share one backing array and the map is created with its exact
// size. The work is O(n) in the calls. Each group has len == cap, so an append by a caller copies it.
func groupCallsByScope(calls []Call) map[string][]Call {
	if len(calls) == 0 {
		return map[string][]Call{}
	}
	counts := make(map[string]int)
	for i := range calls {
		counts[calls[i].CallerID]++
	}
	backing := make([]Call, len(calls))
	byScope := make(map[string][]Call, len(counts))
	offset := 0
	for i := range calls {
		scope := calls[i].CallerID
		group, ok := byScope[scope]
		if !ok {
			n := counts[scope]
			group = backing[offset : offset : offset+n]
			offset += n
		}
		byScope[scope] = append(group, calls[i])
	}
	return byScope
}
