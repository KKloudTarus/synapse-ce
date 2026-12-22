package misconfig

import (
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxListDepth bounds a List nested inside a List. Aliases make nesting cheap to write, so the file-size cap
// does not bound it. A deeper List is reported as not evaluated.
const maxListDepth = 16

// k8sObject is one Kubernetes object to check: a whole document, or one item of a List.
type k8sObject struct {
	doc  k8sDoc
	node *yaml.Node
	// item names a List item, since several can share one line of a compact file. Empty for a document.
	item string
}

// k8sObjects returns the objects a document declares: the document itself, or the items when it is a List
// (kind: List, or a typed list such as DeploymentList). complete is false when a List holds something that
// could not be read, so the caller can say the file was not fully evaluated.
func k8sObjects(node *yaml.Node) (objects []k8sObject, complete bool) {
	nodes, isList, complete := k8sObjectNodes(node)
	for i, n := range nodes {
		var doc k8sDoc
		if err := n.Decode(&doc); err != nil || doc.Kind == "" {
			complete = complete && !isList
			continue // not a manifest we recognise; try the next object
		}
		object := k8sObject{doc: doc, node: n}
		if isList {
			object.item = clip(doc.Metadata.Name)
			if object.item == "" {
				object.item = fmt.Sprintf("#%d", i+1)
			}
			if doc.Metadata.Namespace != "" {
				object.item = clip(doc.Metadata.Namespace) + "/" + object.item
			}
		}
		objects = append(objects, object)
	}
	return objects, complete
}

// k8sObjectNodes is k8sObjects before decoding: the node of each object in declaration order.
func k8sObjectNodes(node *yaml.Node) (nodes []*yaml.Node, isList, complete bool) {
	root := node
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	w := k8sListWalk{seen: map[*yaml.Node]bool{}, walked: map[*yaml.Node]string{}, found: map[k8sLookup]*yaml.Node{}, complete: true}
	if !w.isList(root) {
		return []*yaml.Node{node}, false, true
	}
	w.add(root, 0)
	// The items are decoded one by one, which would give each its own alias budget. Decoding them together
	// first applies the decoder's guard against alias expansion to the List as a whole.
	var all []k8sDoc
	var mismatch *yaml.TypeError
	list := yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: w.items}
	if err := list.Decode(&all); err != nil && !errors.As(err, &mismatch) {
		return nil, true, false
	}
	return w.items, true, w.complete
}

// k8sListWalk collects the items of a List. It runs before the decoder's guard against alias expansion, so it
// visits each mapping and each items sequence of the file once, however often aliases repeat them.
type k8sListWalk struct {
	items    []*yaml.Node
	seen     map[*yaml.Node]bool
	walked   map[*yaml.Node]string // items sequence -> the kind its list gives to items without one
	found    map[k8sLookup]*yaml.Node
	complete bool
}

type k8sLookup struct {
	node *yaml.Node
	key  string
}

func (w *k8sListWalk) add(list *yaml.Node, depth int) {
	items := w.value(list, "items")
	if isNullNode(items) {
		return // an empty List
	}
	items = resolveAlias(items)
	if items == nil || items.Kind != yaml.SequenceNode || depth >= maxListDepth {
		w.complete = false
		return
	}
	itemKind := strings.TrimSuffix(w.kind(list), "List")
	if previous, again := w.walked[items]; again {
		w.complete = w.complete && previous == itemKind
		return
	}
	w.walked[items] = itemKind
	for _, entry := range items.Content {
		if isNullNode(entry) {
			continue
		}
		item := resolveAlias(entry)
		if item == nil || item.Kind != yaml.MappingNode {
			w.complete = false
			continue
		}
		kind := w.kind(item)
		if w.seen[item] {
			// An alias to an object already read is the same object. Without a kind of its own it could be
			// another one here, so it is not claimed as read.
			w.complete = w.complete && kind != ""
			continue
		}
		w.seen[item] = true
		switch {
		case w.isList(item):
			w.add(item, depth+1)
		case kind != "":
			w.items = append(w.items, item)
		case itemKind != "":
			// The API server leaves kind out of the items of a typed list, which declares it for all of them.
			typed := *item
			typed.Content = append([]*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "kind", Line: item.Line, Column: item.Column},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: itemKind, Line: item.Line, Column: item.Column},
			}, item.Content...)
			w.items = append(w.items, &typed)
		default:
			w.complete = false
		}
	}
}

// isList reports whether a mapping is a collection of objects. A kind that only ends in List and has no
// items is an ordinary object.
func (w *k8sListWalk) isList(node *yaml.Node) bool {
	return strings.HasSuffix(w.kind(node), "List") && w.value(node, "items") != nil
}

func (w *k8sListWalk) kind(node *yaml.Node) string {
	kind := resolveAlias(w.value(node, "kind"))
	if kind == nil || kind.Kind != yaml.ScalarNode || isNullNode(kind) {
		return ""
	}
	return kind.Value
}

// value is mappingValue with one search per anchored mapping and key. Only an anchor lets a mapping be reached
// again, through an alias or a merge key.
func (w *k8sListWalk) value(node *yaml.Node, key string) *yaml.Node {
	node = resolveAlias(node)
	if node == nil {
		return nil
	}
	inherited := func(source *yaml.Node) *yaml.Node { return w.value(source, key) }
	if node.Anchor == "" {
		return searchMapping(node, key, inherited)
	}
	at := k8sLookup{node, key}
	if value, done := w.found[at]; done {
		return value
	}
	w.found[at] = nil // a mapping that merges itself adds nothing
	w.found[at] = searchMapping(node, key, inherited)
	return w.found[at]
}
