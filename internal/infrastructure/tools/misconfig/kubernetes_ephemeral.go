package misconfig

import "gopkg.in/yaml.v3"

// k8sContainerScope says which container rules can be decided for one container.
type k8sContainerScope struct {
	// ephemeral marks an ephemeral (debug) container. The API forbids resources, probes and ports on one,
	// so the rules that read those fields are not evaluated for it.
	ephemeral bool
	// podUnknown marks a container read without its pod spec (the legacy EphemeralContainers update
	// object). A pod-level securityContext may still supply runAsNonRoot, runAsUser, runAsGroup or a
	// seccomp profile, so a setting the container leaves unset is unevaluated, not missing.
	podUnknown bool
}

// podKnown reports whether a rule that inherits a pod-level setting can conclude the setting is absent.
func (s k8sContainerScope) podKnown() bool { return !s.podUnknown }

// k8sContainerRef is one container with the class it was declared in and where its own fields sit.
type k8sContainerRef struct {
	// class is the resource label prefix. App and init containers keep the historical "container" label so
	// their findings and identities do not change; ephemeral containers are labelled "ephemeralContainer".
	class     string
	container k8sContainer
	// node is the YAML subtree the container's keys are located in, and fallback the line used when a key
	// is absent. App and init containers search the whole document, as before.
	node     *yaml.Node
	fallback int
	pod      *podSecCtx
	scope    k8sContainerScope
}

// k8sContainerRefs lists every container the document declares: app, init and ephemeral containers of the
// pod spec, plus the containers of a legacy EphemeralContainers update object.
func k8sContainerRefs(doc k8sDoc, spec k8sSpec, node *yaml.Node, docLine int) []k8sContainerRef {
	refs := make([]k8sContainerRef, 0, len(spec.Containers)+len(spec.InitContainers)+len(spec.EphemeralContainers)+len(doc.EphemeralContainers))
	for _, list := range [][]k8sContainer{spec.Containers, spec.InitContainers} {
		for _, c := range list {
			refs = append(refs, k8sContainerRef{class: "container", container: c, node: node, fallback: docLine, pod: spec.SecurityContext})
		}
	}
	ephemeral, pod, scope := spec.EphemeralContainers, spec.SecurityContext, k8sContainerScope{ephemeral: true}
	if doc.Kind == "EphemeralContainers" {
		ephemeral, pod, scope = doc.EphemeralContainers, nil, k8sContainerScope{ephemeral: true, podUnknown: true}
	}
	items := ephemeralContainerNodes(node)
	for i, c := range ephemeral {
		ref := k8sContainerRef{class: "ephemeralContainer", container: c, node: node, fallback: docLine, pod: pod, scope: scope}
		if i < len(items) && items[i].Kind == yaml.MappingNode {
			ref.node, ref.fallback = items[i], items[i].Line
		}
		refs = append(refs, ref)
	}
	return refs
}

// ephemeralContainerNodes returns the items of the document's ephemeralContainers list, in declaration
// order, so a finding on an ephemeral container points at that container rather than at the first app
// container that happens to use the same key. It returns nil when the list cannot be found.
func ephemeralContainerNodes(node *yaml.Node) []*yaml.Node {
	value := firstKeyValue(node, "ephemeralContainers", 0)
	if value == nil || value.Kind != yaml.SequenceNode {
		return nil
	}
	return value.Content
}

// firstKeyValue returns the value node of the first mapping key named key, searched depth-first with the
// same depth bound as firstKeyLine.
func firstKeyValue(node *yaml.Node, key string, depth int) *yaml.Node {
	if node == nil || depth > maxLocatorDepth {
		return nil
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range node.Content {
			if v := firstKeyValue(c, key, depth+1); v != nil {
				return v
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == key {
				return node.Content[i+1]
			}
			if v := firstKeyValue(node.Content[i+1], key, depth+1); v != nil {
				return v
			}
		}
	}
	return nil
}
