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
	items := ephemeralContainerNodes(node, doc.Kind == "EphemeralContainers")
	for i, c := range ephemeral {
		ref := k8sContainerRef{class: "ephemeralContainer", container: c, node: node, fallback: docLine, pod: pod, scope: scope}
		if i < len(items) && items[i].Kind == yaml.MappingNode {
			ref.node, ref.fallback = items[i], items[i].Line
		}
		refs = append(refs, ref)
	}
	return refs
}

// ephemeralContainerNodes returns the items of the ephemeralContainers list the decoder read, in declaration
// order, so a finding on an ephemeral container points at that container rather than at the first app
// container that happens to use the same key. It walks the same structural path as k8sSpec.podSpec: the
// top-level list of a legacy EphemeralContainers object, otherwise spec, through jobTemplate.spec and
// template.spec, to the pod spec's list. A same-named key elsewhere (an annotation, a ConfigMap entry) is
// never matched. It returns nil when the list is not at that path.
func ephemeralContainerNodes(node *yaml.Node, legacy bool) []*yaml.Node {
	root := node
	if root != nil && root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		root = root.Content[0]
	}
	var list *yaml.Node
	if legacy {
		list = mappingValue(root, "ephemeralContainers")
	} else {
		list = mappingValue(podSpecNode(mappingValue(root, "spec"), 0), "ephemeralContainers")
	}
	if list == nil || list.Kind != yaml.SequenceNode {
		return nil
	}
	return list.Content
}

// podSpecNode mirrors k8sSpec.podSpec on the YAML tree: jobTemplate.spec is resolved first and recursively,
// then template.spec, otherwise the spec itself. A key whose value is not a mapping decodes to a nil
// pointer, so it is skipped here too.
func podSpecNode(spec *yaml.Node, depth int) *yaml.Node {
	if spec == nil || spec.Kind != yaml.MappingNode || depth > maxLocatorDepth {
		return nil
	}
	if job := mappingValue(spec, "jobTemplate"); job != nil && job.Kind == yaml.MappingNode {
		return podSpecNode(mappingValue(job, "spec"), depth+1)
	}
	if tmpl := mappingValue(spec, "template"); tmpl != nil && tmpl.Kind == yaml.MappingNode {
		inner := mappingValue(tmpl, "spec")
		if inner == nil || inner.Kind != yaml.MappingNode {
			return nil
		}
		return inner
	}
	return spec
}

// mappingValue returns the value of key in mapping node m, or nil when m is not a mapping or lacks the key.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
