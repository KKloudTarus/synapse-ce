package misconfig

import (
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

// k8sObjectNode is the node of one object. repeated says that an alias led to it.
type k8sObjectNode struct {
	node     *yaml.Node
	repeated bool
}

// eachK8sObject calls use for every object a document declares: the document itself, or the items when it is a List
// (kind: List, or a typed list such as DeploymentList). Only one object is decoded at a time, since aliases let many
// items share one large value. complete is false when a List holds something that could not be read, so the caller
// can say the file was not fully evaluated.
func eachK8sObject(steps *nodeSteps, node *yaml.Node, use func(k8sObject)) (complete bool) {
	nodes, isList, complete := k8sObjectNodes(steps, node)
	for i, n := range nodes {
		if steps.ctx.Err() != nil {
			return false
		}
		object := k8sObject{node: n.node}
		steps.start(n.node, n.repeated)
		if err := decodeK8sDoc(steps, n.node, &object.doc); err != nil || object.doc.Kind == "" {
			if repeated, covered := repeatedIdentityCovered(steps, n.node); repeated {
				complete = complete && !isList && !covered
				continue
			}
			// The kind is set although another field did not decode, but not when a key occurs twice.
			if object.doc.Kind == "" {
				object.doc.Kind, object.doc.APIVersion = scalarValue(steps, n.node, "kind"), scalarValue(steps, n.node, "apiVersion")
			}
			complete = complete && !isList && !object.doc.isBuiltinWorkload() && !object.doc.isBuiltinRBAC()
			continue // not a manifest we recognise; try the next object
		}
		if doc := object.doc; isList {
			object.item = clip(doc.Metadata.Name)
			if object.item == "" {
				object.item = fmt.Sprintf("#%d", i+1)
			}
			if doc.Metadata.Namespace != "" {
				object.item = clip(doc.Metadata.Namespace) + "/" + object.item
			}
		}
		use(object)
	}
	return complete
}

// k8sObjectNodes is eachK8sObject before decoding: the node of each object in declaration order.
func k8sObjectNodes(steps *nodeSteps, node *yaml.Node) (nodes []k8sObjectNode, isList, complete bool) {
	root := node
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	steps.start(root, false)
	w := k8sListWalk{steps: steps, seen: map[*yaml.Node]string{}, walked: map[*yaml.Node]string{}, complete: true}
	if !w.isList(root) {
		return []k8sObjectNode{{node: node}}, false, !steps.spent()
	}
	w.add(root, 0, false)
	return w.items, true, w.complete
}

// k8sListWalk collects the items of a List, each once however often aliases repeat it.
type k8sListWalk struct {
	steps    *nodeSteps
	items    []k8sObjectNode
	seen     map[*yaml.Node]string // object already read -> its kind
	walked   map[*yaml.Node]string // items sequence -> the kind its list gives to items without one
	complete bool
}

// add collects the items of one list. repeated says that an alias led to it.
func (w *k8sListWalk) add(list *yaml.Node, depth int, repeated bool) {
	if _, covered := repeatedIdentityCovered(w.steps, list); covered {
		// The List wrapper itself never reaches eachK8sObject as an object, so report its repeated identity here.
		w.complete = false
	}
	items := mappingValue(w.steps, list, "items")
	if isNullNode(items) {
		return // an empty List
	}
	repeated = repeated || items != nil && items.Kind == yaml.AliasNode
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
		if !w.steps.take(1) {
			w.complete = false
			return
		}
		if isNullNode(entry) {
			continue
		}
		item := resolveAlias(entry)
		if item == nil || item.Kind != yaml.MappingNode {
			w.complete = false
			continue
		}
		kind, again := w.seen[item]
		if again {
			// An alias to an object already read is the same object. Without a kind of its own it could be
			// another one here, so it is not claimed as read.
			w.complete = w.complete && kind != ""
			continue
		}
		kind = w.kind(item)
		w.seen[item] = kind
		found := k8sObjectNode{node: item, repeated: repeated || entry.Kind == yaml.AliasNode}
		switch {
		case w.isList(item):
			w.add(item, depth+1, found.repeated)
		case kind != "":
			w.items = append(w.items, found)
		case itemKind != "":
			// The API server leaves kind out of the items of a typed list, which declares it for all of them.
			typed := *item
			typed.Content = append([]*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "kind", Line: item.Line, Column: item.Column},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: itemKind, Line: item.Line, Column: item.Column},
			}, item.Content...)
			found.node = &typed
			w.items = append(w.items, found)
		default:
			w.complete = false
		}
	}
}

// isList reports whether a mapping is a collection of objects. A kind that only ends in List and has no
// items is an ordinary object.
func (w *k8sListWalk) isList(node *yaml.Node) bool {
	return strings.HasSuffix(w.kind(node), "List") && mappingValue(w.steps, node, "items") != nil
}

func (w *k8sListWalk) kind(node *yaml.Node) string { return scalarValue(w.steps, node, "kind") }

// scalarValue is the scalar that key has in a mapping or in the document that holds it, or "".
func scalarValue(steps *nodeSteps, node *yaml.Node, key string) string {
	value := resolveAlias(mappingValue(steps, docRoot(node), key))
	if value == nil || value.Kind != yaml.ScalarNode || isNullNode(value) {
		return ""
	}
	return value.Value
}

func docRoot(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		return node.Content[0]
	}
	return node
}

// scalarValues returns the distinct non-null scalar values of key in node, and whether key appears more
// than once in the mapping that defines it.
func scalarValues(steps *nodeSteps, node *yaml.Node, key string) (values []string, repeated bool) {
	nodes := mappingValues(steps, docRoot(node), key)
	repeated = len(nodes) > 1
	seen := make(map[string]struct{}, len(nodes))
	for _, raw := range nodes {
		value := resolveAlias(raw)
		if value == nil || value.Kind != yaml.ScalarNode || isNullNode(value) {
			continue
		}
		if _, ok := seen[value.Value]; !ok {
			seen[value.Value] = struct{}{}
			values = append(values, value.Value)
		}
	}
	return values, repeated
}

// repeatedIdentityCovered reports whether node repeats its top-level kind or apiVersion key and whether any
// (apiVersion, kind) pair among those values is a built-in Kubernetes kind the rules cover.
func repeatedIdentityCovered(steps *nodeSteps, node *yaml.Node) (repeated, covered bool) {
	root := docRoot(node)
	kinds, repeatedKind := scalarValues(steps, root, "kind")
	apiVersions, repeatedAPI := scalarValues(steps, root, "apiVersion")
	if !repeatedKind && !repeatedAPI {
		return false, false
	}
	if len(apiVersions) == 0 {
		apiVersions = []string{""}
	}
	// Filter to distinct known API groups so many repeated unknown keys cannot cause quadratic work.
	groups := make([]string, 0, len(apiVersions))
	seenGroup := make(map[string]struct{}, 9)
	for _, v := range apiVersions {
		group, _, named := strings.Cut(v, "/")
		if named && group == "" {
			continue // a group without a name matches no built-in API
		}
		if !named {
			group = ""
		}
		switch group {
		case "", "apps", "batch", "rbac.authorization.k8s.io", "networking.k8s.io", "extensions", "autoscaling", "policy", "discovery.k8s.io":
		default:
			continue
		}
		if _, ok := seenGroup[group]; !ok {
			seenGroup[group] = struct{}{}
			groups = append(groups, v)
		}
	}
	hasItems := mappingValue(steps, root, "items") != nil
	for _, k := range kinds {
		for _, v := range groups {
			if (k8sDoc{APIVersion: v, Kind: k}).isBuiltinRuleKind() || (hasItems && isBuiltinListKind(v, k)) {
				return true, true
			}
		}
	}
	return true, false
}
