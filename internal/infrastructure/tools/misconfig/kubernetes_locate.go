package misconfig

import "gopkg.in/yaml.v3"

// k8sContainerLoc is where one decoded container's keys are searched and the line used when a key is
// absent. It is the container's own list entry when the YAML has one, otherwise the whole document.
type k8sContainerLoc struct {
	node     *yaml.Node
	fallback int
}

// k8sContainerLocs pairs each decoded container with its YAML list entry, by position, so a finding on
// the second container points at that container rather than at the first container using the same key.
// Null items are dropped before pairing because the decoder drops them. A list that is not a plain
// sequence of mappings (an alias, a short list) keeps the whole-document lookup for the containers it
// cannot pair.
func k8sContainerLocs(node *yaml.Node, list string, n int, docLine int) []k8sContainerLoc {
	items := decodedItems(sequenceItems(mappingValue(podSpecNode(node), list)))
	locs := make([]k8sContainerLoc, n)
	for i := range locs {
		locs[i] = k8sContainerLoc{node: node, fallback: docLine}
		if i < len(items) && items[i].Kind == yaml.MappingNode {
			locs[i] = k8sContainerLoc{node: items[i], fallback: items[i].Line}
		}
	}
	return locs
}

// podSpecNode returns the mapping node of the pod spec, following the same path k8sSpec.podSpec decodes:
// spec.jobTemplate.spec.template.spec (CronJob), spec.template.spec (workload controllers), or spec (Pod).
func podSpecNode(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	spec := mappingValue(node, "spec")
	for depth := 0; spec != nil && depth < 4; depth++ {
		if jt := mappingValue(spec, "jobTemplate"); jt != nil {
			spec = mappingValue(jt, "spec")
			continue
		}
		if tpl := mappingValue(spec, "template"); tpl != nil {
			return mappingValue(tpl, "spec")
		}
		return spec
	}
	return spec
}

// mappingValue returns the value of key in a mapping node, or nil when node is not a mapping or lacks key.
func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

// sequenceItems returns the items of a sequence node, or nil for any other node.
func sequenceItems(node *yaml.Node) []*yaml.Node {
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	return node.Content
}

// decodedItems returns the list items the decoder keeps, in order. yaml.v3 leaves a null item (an empty
// entry, ~ or null, directly or through an alias) out of a slice of structs, so without this a null between
// two containers would shift every later container onto its predecessor's entry and its fallback line.
func decodedItems(items []*yaml.Node) []*yaml.Node {
	out := make([]*yaml.Node, 0, len(items))
	for _, item := range items {
		if isNullNode(item) {
			continue
		}
		out = append(out, item)
	}
	return out
}

// isNullNode reports whether n decodes as null, following up to 8 alias hops.
func isNullNode(n *yaml.Node) bool {
	for depth := 0; n != nil && n.Kind == yaml.AliasNode && depth < 8; depth++ {
		n = n.Alias
	}
	return n == nil || (n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null")
}
