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
// A list that is not a plain sequence of mappings (an alias, a short list) keeps the whole-document
// lookup for the containers it cannot pair.
func k8sContainerLocs(node *yaml.Node, list string, n int, docLine int) []k8sContainerLoc {
	items := sequenceItems(mappingValue(podSpecNode(node), list))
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
