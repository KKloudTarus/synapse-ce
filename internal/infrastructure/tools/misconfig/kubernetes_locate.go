package misconfig

import "gopkg.in/yaml.v3"

// maxAliasHops bounds alias and merge-key chains, so a hostile document cannot loop the locator.
const maxAliasHops = 8

// k8sContainerLoc is where one decoded container's keys are searched and the line used when a key is
// absent. It is the container's own list entry when the YAML has one. A container with no entry has a nil
// node, so no key is searched and its findings use the list's line instead of a sibling's key.
type k8sContainerLoc struct {
	node     *yaml.Node
	fallback int
}

// k8sContainerLocs pairs each decoded container with its YAML list entry, by position, so a finding on
// the second container points at that container rather than at the first container using the same key.
// The list is read the way the decoder reads it: through merge keys (<<) and aliases, with null items
// dropped.
func k8sContainerLocs(steps *nodeSteps, node *yaml.Node, list string, n int, docLine int) []k8sContainerLoc {
	return pairContainerLocs(steps, mappingValue(steps, podSpecNode(steps, node), list), n, docLine)
}

// pairContainerLocs pairs n decoded containers with the items of the YAML list node seq. Entry i is the i-th
// item the decoder keeps, with an alias followed to the mapping it names, so both the key lookup and the
// missing-key line stay inside the decoded entry. A container left without a mapping entry gets no key
// lookup and falls back to the list's line, or to docLine when the list itself cannot be resolved.
func pairContainerLocs(steps *nodeSteps, seq *yaml.Node, n int, docLine int) []k8sContainerLoc {
	unpaired := docLine
	if list := resolveAlias(seq); list != nil && list.Kind == yaml.SequenceNode && list.Line > 0 {
		unpaired = list.Line
	}
	items := sequenceItems(seq)
	if !steps.take(len(items)) {
		items = nil
	}
	items = decodedItems(items)
	locs := make([]k8sContainerLoc, n)
	for i := range locs {
		locs[i] = k8sContainerLoc{fallback: unpaired}
		if i >= len(items) {
			continue
		}
		if entry := resolveAlias(items[i]); entry != nil && entry.Kind == yaml.MappingNode {
			locs[i] = k8sContainerLoc{node: entry, fallback: entry.Line}
		}
	}
	return locs
}

// podSpecNode returns the mapping node of the pod spec, following the same path k8sDoc.podSpec decodes:
// template.spec (PodTemplate), spec.jobTemplate.spec.template.spec (CronJob), spec.template.spec (workload
// controllers), or spec (Pod).
func podSpecNode(steps *nodeSteps, node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	if scalarValue(steps, node, "kind") == "PodTemplate" {
		if apiVersion := scalarValue(steps, node, "apiVersion"); apiVersion == "" || apiVersion == "v1" {
			if tpl := mappingValue(steps, node, "template"); !isNullNode(tpl) {
				return mappingValue(steps, tpl, "spec")
			}
			return nil
		}
	}
	spec := mappingValue(steps, node, "spec")
	for depth := 0; spec != nil && depth < 4; depth++ {
		// A null jobTemplate or template decodes to a nil pointer, which podSpec treats as absent.
		if jt := mappingValue(steps, spec, "jobTemplate"); !isNullNode(jt) {
			spec = mappingValue(steps, jt, "spec")
			continue
		}
		if tpl := mappingValue(steps, spec, "template"); !isNullNode(tpl) {
			return mappingValue(steps, tpl, "spec")
		}
		return spec
	}
	return spec
}

// mappingValue returns the value of key in a mapping node as the decoder sees it. An alias is followed and a
// literal key wins. Otherwise the merge key (<<) is searched: yaml.v3 applies only the last << of a mapping,
// and among the mappings of a merged sequence the first one that has key supplies it. It returns nil when
// node is not a mapping or lacks key, or when the steps ran out.
func mappingValue(steps *nodeSteps, node *yaml.Node, key string) *yaml.Node {
	return mappingValueDepth(steps, node, key, 0)
}

func mappingValueDepth(steps *nodeSteps, node *yaml.Node, key string, depth int) *yaml.Node {
	if depth > maxAliasHops {
		return nil
	}
	node = resolveAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	var merge *yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !steps.take(1) {
			return nil
		}
		k := node.Content[i]
		if isMergeKey(k) {
			merge = node.Content[i+1]
			continue
		}
		if k.Value == key {
			return node.Content[i+1]
		}
	}
	merge = resolveAlias(merge)
	if merge == nil {
		return nil
	}
	sources := []*yaml.Node{merge}
	if merge.Kind == yaml.SequenceNode {
		sources = merge.Content
	}
	for _, source := range sources {
		if !steps.take(1) {
			return nil
		}
		if v := mappingValueDepth(steps, source, key, depth+1); v != nil {
			return v
		}
	}
	return nil
}

// mappingValues returns every value node key has in node: all literal entries of key in node when node
// defines key directly, otherwise the values from the first merged mapping in each << merge key that defines
// key. When neither key nor << is repeated, this returns at most the same single node as mappingValue.
func mappingValues(steps *nodeSteps, node *yaml.Node, key string) []*yaml.Node {
	return mappingValuesDepth(steps, node, key, 0)
}

func mappingValuesDepth(steps *nodeSteps, node *yaml.Node, key string, depth int) []*yaml.Node {
	if depth > maxAliasHops {
		return nil
	}
	node = resolveAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	var out []*yaml.Node
	var merges []*yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !steps.take(1) {
			return nil
		}
		k := resolveAlias(node.Content[i])
		if k == nil {
			continue
		}
		if isMergeKey(k) {
			merges = append(merges, node.Content[i+1])
			continue
		}
		if k.Kind == yaml.ScalarNode && k.Value == key {
			out = append(out, node.Content[i+1])
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, m := range merges {
		merge := resolveAlias(m)
		if merge == nil {
			continue
		}
		sources := []*yaml.Node{merge}
		if merge.Kind == yaml.SequenceNode {
			sources = merge.Content
		}
		for _, source := range sources {
			if !steps.take(1) {
				return nil
			}
			if v := mappingValuesDepth(steps, source, key, depth+1); len(v) > 0 {
				out = append(out, v...)
				break
			}
		}
	}
	return out
}

// isMergeKey reports whether k is a YAML merge key: a plain << that resolves to the !!merge tag. A quoted
// "<<" is an ordinary string key.
func isMergeKey(k *yaml.Node) bool {
	return k != nil && k.Kind == yaml.ScalarNode && k.Value == "<<" && k.ShortTag() == "!!merge"
}

// resolveAlias follows alias nodes to the node they name. It returns nil when the chain is longer than
// maxAliasHops.
func resolveAlias(n *yaml.Node) *yaml.Node {
	for depth := 0; n != nil && n.Kind == yaml.AliasNode; depth++ {
		if depth >= maxAliasHops {
			return nil
		}
		n = n.Alias
	}
	return n
}

// sequenceItems returns the items of a sequence node, following an alias to the sequence it names, or nil
// for any other node.
func sequenceItems(node *yaml.Node) []*yaml.Node {
	node = resolveAlias(node)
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
