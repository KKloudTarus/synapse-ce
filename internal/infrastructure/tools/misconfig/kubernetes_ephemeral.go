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
	// plainInit marks an init container that is not a sidecar. The API rejects probes on one, so the probe
	// rules are not evaluated for it.
	plainInit bool
}

// podKnown reports whether a rule that inherits a pod-level setting can conclude the setting is absent.
func (s k8sContainerScope) podKnown() bool { return !s.podUnknown }

// ephemeralList is an ephemeralContainers list decoded leniently. The spec field is decoded for every
// kind, and a custom resource may use the name for something else (Argo Rollouts' {enabled: true}), so a
// value that is not a list of containers is ignored rather than failing the whole document's decode.
type ephemeralList []k8sContainer

func (l *ephemeralList) UnmarshalYAML(value *yaml.Node) error {
	var list []k8sContainer
	if value.Decode(&list) != nil {
		items, unread := readableContainers((*yaml.Node).Decode, value)
		list = make([]k8sContainer, len(items))
		for i, item := range items {
			_ = item.Decode(&list[i]) // readableContainers has decoded it
			list[i].unread = unread[i]
		}
		if items == nil { // one entry stands for the list, so the object can say it was not read
			list = []k8sContainer{{unread: []k8sUnreadField{{list: true, line: value.Line}}}}
		}
	}
	*l = list
	return nil
}

// k8sContainerRef is one container with the class it was declared in and where its own fields sit.
type k8sContainerRef struct {
	// class is the resource label prefix. App and init containers keep the historical "container" label so
	// their findings and identities do not change; ephemeral containers are labelled "ephemeralContainer".
	class     string
	container k8sContainer
	// node is the YAML subtree the container's keys are located in, and fallback the line used when a key
	// is absent.
	node     *yaml.Node
	fallback int
	pod      *podSecCtx
	scope    k8sContainerScope
}

// k8sContainerRefs lists every container the document declares: app, init and ephemeral containers of the
// pod spec, plus the containers of a legacy EphemeralContainers update object.
func k8sContainerRefs(steps *nodeSteps, doc k8sDoc, spec k8sSpec, node *yaml.Node, docLine int) []k8sContainerRef {
	refs := make([]k8sContainerRef, 0, len(spec.Containers)+len(spec.InitContainers)+len(spec.EphemeralContainers))
	for _, list := range []struct {
		key        string
		containers []k8sContainer
	}{{"containers", spec.Containers}, {"initContainers", spec.InitContainers}} {
		for i, loc := range k8sContainerLocs(steps, node, list.key, len(list.containers), docLine) {
			c := list.containers[i]
			scope := k8sContainerScope{plainInit: list.key == "initContainers" && c.RestartPolicy.Value != "Always"}
			refs = append(refs, k8sContainerRef{class: "container", container: c, node: loc.node, fallback: loc.fallback, pod: spec.SecurityContext, scope: scope})
		}
	}
	ephemeral, pod, scope := spec.EphemeralContainers, spec.SecurityContext, k8sContainerScope{ephemeral: true}
	legacy := doc.Kind == "EphemeralContainers"
	if legacy {
		// The legacy EphemeralContainers update object (the ephemeralcontainers subresource body before
		// Kubernetes 1.23) carries its list at the top level and no pod spec. It is read only for that kind.
		ephemeral, pod, scope = doc.EphemeralContainers, nil, k8sContainerScope{ephemeral: true, podUnknown: true}
	}
	for i, loc := range ephemeralContainerLocs(steps, node, legacy, len(ephemeral), docLine) {
		refs = append(refs, k8sContainerRef{class: "ephemeralContainer", container: ephemeral[i], node: loc.node, fallback: loc.fallback, pod: pod, scope: scope})
	}
	return refs
}

// ephemeralContainerLocs pairs each decoded ephemeral container with its YAML list entry. It reads the list
// from the same structural path the decoder used: the top-level list of a legacy EphemeralContainers object,
// otherwise the pod spec's list resolved by podSpecNode, following merge keys and aliases as the decoder
// does. A same-named key elsewhere (an annotation, a ConfigMap entry) is never matched. Null items are
// dropped first, as the decoder drops them, so entry i always pairs with decoded container i. A container
// without a pairable entry gets no key lookup, so its findings never land on a sibling's key.
func ephemeralContainerLocs(steps *nodeSteps, node *yaml.Node, legacy bool, n int, docLine int) []k8sContainerLoc {
	if !legacy {
		return k8sContainerLocs(steps, node, "ephemeralContainers", n, docLine)
	}
	return pairContainerLocs(steps, ephemeralContainerList(steps, node, true), n, docLine)
}

// ephemeralContainerNodes returns the items of the ephemeralContainers list the decoder read, in declaration
// order, or nil when the list is not at that path.
func ephemeralContainerNodes(steps *nodeSteps, node *yaml.Node, legacy bool) []*yaml.Node {
	return sequenceItems(ephemeralContainerList(steps, node, legacy))
}

// ephemeralContainerList returns the ephemeralContainers list node the decoder read, or nil when there is
// none at that path.
func ephemeralContainerList(steps *nodeSteps, node *yaml.Node, legacy bool) *yaml.Node {
	if !legacy {
		return mappingValue(steps, podSpecNode(steps, node), "ephemeralContainers")
	}
	root := node
	if root != nil && root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	return mappingValue(steps, root, "ephemeralContainers")
}
