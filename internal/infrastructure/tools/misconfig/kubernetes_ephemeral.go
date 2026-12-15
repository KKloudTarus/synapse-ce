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
	legacy := doc.Kind == "EphemeralContainers"
	if legacy {
		ephemeral, pod, scope = doc.EphemeralContainers, nil, k8sContainerScope{ephemeral: true, podUnknown: true}
	}
	for i, loc := range ephemeralContainerLocs(node, legacy, len(ephemeral), docLine) {
		refs = append(refs, k8sContainerRef{class: "ephemeralContainer", container: ephemeral[i], node: loc.node, fallback: loc.fallback, pod: pod, scope: scope})
	}
	return refs
}

// ephemeralContainerLocs pairs each decoded ephemeral container with its YAML list entry. It reads the list
// from the same structural path the decoder used: the top-level list of a legacy EphemeralContainers object,
// otherwise the pod spec's list resolved by podSpecNode. A same-named key elsewhere (an annotation, a
// ConfigMap entry) is never matched, and a container without a pairable entry keeps the whole-document
// lookup. Null items are dropped first, as the decoder drops them, so entry i always pairs with decoded
// container i.
func ephemeralContainerLocs(node *yaml.Node, legacy bool, n int, docLine int) []k8sContainerLoc {
	if !legacy {
		return k8sContainerLocs(node, "ephemeralContainers", n, docLine)
	}
	items := decodedItems(ephemeralContainerNodes(node, true))
	locs := make([]k8sContainerLoc, n)
	for i := range locs {
		locs[i] = k8sContainerLoc{node: node, fallback: docLine}
		if i < len(items) && items[i].Kind == yaml.MappingNode {
			locs[i] = k8sContainerLoc{node: items[i], fallback: items[i].Line}
		}
	}
	return locs
}

// ephemeralContainerNodes returns the items of the ephemeralContainers list the decoder read, in declaration
// order, or nil when the list is not at that path.
func ephemeralContainerNodes(node *yaml.Node, legacy bool) []*yaml.Node {
	if !legacy {
		return sequenceItems(mappingValue(podSpecNode(node), "ephemeralContainers"))
	}
	root := node
	if root != nil && root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	return sequenceItems(mappingValue(root, "ephemeralContainers"))
}
