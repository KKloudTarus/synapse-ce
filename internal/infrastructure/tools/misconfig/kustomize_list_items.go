package misconfig

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Which item of a rendered list a patch or the declaration means.
//
// A JSON 6902 operation names an item by its index in the list as the operation found it, and the declaration and a
// merge patch hold their items in their own order. Patches before and after one may add, remove and move items:
// kustomize even puts the items a merge patch names at the front of the list. So an index holds in the render only
// while no other patch changed the list at or below it, and an operation that found the list as the declaration has
// it means the declared item at its index, which the render still knows by its name. Anything else names no item, and
// the finding falls back to the resource rather than to the line of another item.

// k8sListItems answers for the patches of one resource and its render.
type k8sListItems struct {
	steps   *nodeSteps
	r       *k8sAttrResource
	render  *yaml.Node                // the rendered document's root mapping
	changes map[string]k8sListHistory // by listKey
	names   map[string]bool           // whether a name is unique in a rendered list
	last    struct {                  // the list asked about last
		list    []pathSeg
		history k8sListHistory
	}
}

// k8sListChange is one step of a patch that may add, remove, move, replace or rename the items of a list from index
// low on. A merge patch is one step, op 0.
type k8sListChange struct{ order, op, low int }

func (c k8sListChange) after(order, op int) bool {
	return c.order > order || c.order == order && c.op > op
}

// k8sListHistory is what the patches of a resource do to one list, in the order kustomize applies them.
type k8sListHistory struct {
	changes        []k8sListChange
	lowFrom, lowTo []int // the lowest index changes[i:] and changes[:i+1] change
}

// changedAfter reports whether a change after the step at order and op may have moved or replaced the item at index n.
func (h k8sListHistory) changedAfter(order, op, n int) bool {
	i := sort.Search(len(h.changes), func(i int) bool { return h.changes[i].after(order, op) })
	return i < len(h.changes) && h.lowFrom[i] <= n
}

// changedBefore reports whether a change before the step at order and op may have moved or replaced the item at n.
func (h k8sListHistory) changedBefore(order, op, n int) bool {
	i := sort.Search(len(h.changes), func(i int) bool { return h.changes[i].after(order, op-1) })
	return i > 0 && h.lowTo[i-1] <= n
}

// listKey names a list by its keys. Its items stand for any item, as they do for the changes.
func listKey(list []pathSeg) string {
	var b strings.Builder
	for _, s := range list {
		if s.item {
			b.WriteString("\x01")
		}
		b.WriteString(s.key + "\x00")
	}
	return b.String()
}

// of returns what the patches of the resource that reach it, or may, do to the list.
func (v *k8sListItems) of(list []pathSeg) k8sListHistory {
	if v.last.list != nil && slices.Equal(list, v.last.list) { // every operation of one lookup asks about the same list
		return v.last.history
	}
	key := listKey(list)
	h, ok := v.changes[key]
	if !ok {
		h = v.history(list)
		v.changes[key] = h
	}
	v.last.list, v.last.history = list, h
	return h
}

// history reads the changes to the list from the patches, pinned or not, and orders them.
func (v *k8sListItems) history(list []pathSeg) k8sListHistory {
	var h k8sListHistory
scan:
	for _, patches := range []*k8sPatchList{v.r.patches, v.r.unpinned} {
		for p := patches; p != nil; p = p.before {
			if p.smp != nil {
				if mergeReaches(v.steps, p.smp, list, 0) {
					h.changes = append(h.changes, k8sListChange{p.order, 0, 0})
				}
				continue
			}
			for i, op := range p.ops {
				if !v.steps.take(1) {
					break scan // the steps are spent, so the caller keeps the resource
				}
				if low, ok := op.changes(list); ok {
					h.changes = append(h.changes, k8sListChange{p.order, i, low})
				}
			}
		}
	}
	slices.SortFunc(h.changes, func(a, b k8sListChange) int { return cmp.Or(a.order-b.order, a.op-b.op) })
	h.lowFrom, h.lowTo = make([]int, len(h.changes)), make([]int, len(h.changes))
	for i, low := len(h.changes)-1, math.MaxInt; i >= 0; i-- {
		low = min(low, h.changes[i].low)
		h.lowFrom[i] = low
	}
	for i, low := 0, math.MaxInt; i < len(h.changes); i++ {
		low = min(low, h.changes[i].low)
		h.lowTo[i] = low
	}
	return h
}

// itemIndex reads a pointer segment as an index: "-" is past the end, and a negative index, which counts from the end,
// could be any item.
func itemIndex(seg string) (int, bool) {
	if seg == "-" {
		return math.MaxInt, true
	}
	n, err := strconv.Atoi(seg)
	if err != nil {
		return 0, false
	}
	return max(n, 0), true
}

// along reports whether the pointer follows the list for as long as both go, an index of the pointer standing for any
// item of the list.
func along(p []string, list []pathSeg) bool {
	for i := 0; i < len(p) && i < len(list); i++ {
		if _, index := itemIndex(p[i]); list[i].item && !index || !list[i].item && p[i] != list[i].key {
			return false
		}
	}
	return true
}

// changes reports whether the operation may add, remove, move, replace or rename items of the list, and the lowest
// index it may do that at. Appending changes no index.
func (op k8sJSONOp) changes(list []pathSeg) (low int, changed bool) {
	low = math.MaxInt
	at := func(p []string) {
		switch {
		case !along(p, list):
		case len(p) <= len(list): // the list itself, or what holds it
			low, changed = 0, true
		case len(p) == len(list)+1 || len(p) == len(list)+2 && p[len(list)+1] == "name":
			if n, _ := itemIndex(p[len(list)]); n < low {
				low, changed = n, true
			}
		}
	}
	at(op.path)
	if op.verb == "move" {
		for _, from := range op.from {
			at(from) // a move removes what it moves
		}
	}
	return low, changed
}

// mergeReaches reports whether a merge patch may add, remove or move items of the list: it holds the list, or replaces
// or deletes what holds it.
func mergeReaches(steps *nodeSteps, n *yaml.Node, list []pathSeg, depth int) bool {
	if len(list) == 0 || n == nil || depth > maxLocatorDepth || !steps.take(1) {
		return true
	}
	switch {
	case n.Kind == yaml.MappingNode && !list[0].item:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == list[0].key {
				return mergeReaches(steps, n.Content[i+1], list[1:], depth+1)
			}
		}
		return false
	case n.Kind == yaml.SequenceNode && list[0].item:
		for _, c := range n.Content {
			if mergeReaches(steps, c, list[1:], depth+1) {
				return true
			}
		}
		return false
	}
	return true // anything else replaces or deletes what the render holds there
}

// held reports whether every item of path from segment from on that has no name, and so is read by its index, is at
// that index in the render for a patch step at order and op: no change after the step moved one at or below it.
func (v *k8sListItems) held(path []pathSeg, from, order, op int) bool {
	for i := from; i < len(path); i++ {
		if path[i].item && path[i].name == "" &&
			v.of(path[:i]).changedAfter(order, op, path[i].index) {
			return false
		}
	}
	return true
}

// inBase walks the declaration along a rendered path. An item the path names by its index is only read where no patch
// changed the list at or below it.
func (v *k8sListItems) inBase(path []pathSeg) (int, *yaml.Node, bool) {
	if !v.held(path, 0, 0, 0) {
		return 0, nil, false
	}
	return locatePath(v.steps, v.r.decl.node, path, 0)
}

// pointsAt reports whether segment j of the operation at op of the patch at order means path[j] of the render.
func (v *k8sListItems) pointsAt(o k8sJSONOp, order, op, j int, path []pathSeg) bool {
	seg, ps, list := o.path[j], path[j], path[:j]
	if !ps.item {
		return seg == ps.key
	}
	if j == len(o.path)-1 && o.value != nil && o.value.Kind == yaml.MappingNode {
		// The item it writes, by the name it gives it, when no other rendered item has that name.
		if name := scalarChild(o.value, "name"); name != "" {
			if ps.name != name {
				return false
			}
			if v.unique(list, name) {
				return true
			}
		}
	}
	n, err := strconv.Atoi(seg)
	if err != nil || n < 0 {
		return false // an append or an index from the end: which item it is is not known
	}
	history := v.of(list)
	if !history.changedAfter(order, op, n) {
		return n == ps.index
	}
	if j < len(o.path)-1 && !history.changedBefore(order, op, n) {
		// The operation found the item the declaration has at that index, and went into it.
		if name := v.baseName(list, n); name != "" {
			return ps.name == name && v.unique(list, name)
		}
	}
	return false
}

// baseName returns the name of the item the declaration has at index n of the list.
func (v *k8sListItems) baseName(list []pathSeg, n int) string {
	_, seq, ok := v.inBase(list)
	if !ok || seq.Kind != yaml.SequenceNode || n >= len(seq.Content) {
		return ""
	}
	return scalarChild(seq.Content[n], "name")
}

// unique reports whether exactly one item of the rendered list has the name, so the name tells which one it is.
func (v *k8sListItems) unique(list []pathSeg, name string) bool {
	exact := make([]pathSeg, len(list))
	for i, s := range list {
		s.name = "" // in the render an index is exact
		exact[i] = s
	}
	key := fmt.Sprint(exact) + "\x00" + name
	if one, ok := v.names[key]; ok {
		return one
	}
	_, seq, ok := locatePath(v.steps, v.render, exact, 0)
	if !ok || seq.Kind != yaml.SequenceNode {
		return false
	}
	count := 0
	for _, c := range seq.Content {
		if !v.steps.take(1 + len(c.Content)) {
			return false
		}
		if scalarChild(c, "name") == name {
			count++
		}
	}
	v.names[key] = count == 1
	return count == 1
}
