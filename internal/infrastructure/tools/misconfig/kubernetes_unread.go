package misconfig

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// k8sUnreadField is a container field whose value does not decode. The path is empty for a whole entry.
type k8sUnreadField struct {
	path string // "securityContext.runAsUser"
	line int
	list bool // the whole list was not read
}

// yamlDecode is node.Decode, or the decode of nodeSteps, which bounds the work.
type yamlDecode func(node *yaml.Node, out any) error

// decodeK8sDoc decodes one object. A container value of the wrong type costs only its own field, not the
// container, its siblings or the object. Any other value that does not decode still fails the object.
func decodeK8sDoc(steps *nodeSteps, node *yaml.Node, doc *k8sDoc) error {
	err := steps.decode(node, doc)
	var wrongType *yaml.TypeError
	if !errors.As(err, &wrongType) {
		return err
	}
	pod := podSpecNode(steps, node)
	var lists [2]*yaml.Node
	var items [2][]*yaml.Node
	var unread [2][][]k8sUnreadField
	for i, key := range []string{"containers", "initContainers"} {
		lists[i] = resolveAlias(mappingValue(steps, pod, key))
		items[i], unread[i] = readableContainers(steps.decode, lists[i])
	}
	for i, list := range lists {
		if items[i] != nil {
			content := list.Content
			defer func() { list.Content = content }()
			list.Content = items[i]
		}
	}
	*doc = k8sDoc{}
	if err := steps.decode(node, doc); err != nil {
		return err
	}
	spec := doc.podSpec()
	for i, containers := range [][]k8sContainer{spec.Containers, spec.InitContainers} {
		if len(containers) != len(unread[i]) {
			continue
		}
		for j := range containers {
			containers[j].unread = unread[i][j] // the slice is the one doc holds
		}
	}
	return nil
}

// readableContainers returns the entries of a container list without the fields that do not decode, and those
// fields for each entry. Every entry the decoder would keep stays, so entry i still pairs with its node. It
// returns nil for a node that is not a list of containers.
func readableContainers(decode yamlDecode, list *yaml.Node) (items []*yaml.Node, unread [][]k8sUnreadField) {
	mappings := 0
	for _, item := range decodedItems(sequenceItems(list)) {
		if resolveAlias(item).Kind == yaml.MappingNode {
			mappings++
		}
		clean, fields := dropUnread(decode, item, reflect.TypeFor[k8sContainer](), "")
		if clean == nil {
			clean = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: item.Line, Content: nameOnly(resolveAlias(item))}
		}
		items, unread = append(items, clean), append(unread, fields)
	}
	if mappings == 0 {
		return nil, nil
	}
	return items, unread
}

// nameOnly returns the name key and value of a container that could not be read, for the note about it.
func nameOnly(item *yaml.Node) []*yaml.Node {
	for i := 0; item.Kind == yaml.MappingNode && i+1 < len(item.Content); i += 2 {
		if value := resolveAlias(item.Content[i+1]); item.Content[i].Value == "name" && value != nil && value.Kind == yaml.ScalarNode {
			return item.Content[i : i+2]
		}
	}
	return nil
}

// dropUnread returns node with null for each field that does not decode into t, and names those fields. The node is nil when
// nothing of it can be kept.
func dropUnread(decode yamlDecode, node *yaml.Node, t reflect.Type, path string) (*yaml.Node, []k8sUnreadField) {
	if decode(node, reflect.New(t).Interface()) == nil {
		return node, nil
	}
	whole := []k8sUnreadField{{path: path, line: node.Line}}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	mapping := resolveAlias(node)
	if mapping == nil || mapping.Kind != yaml.MappingNode || t.Kind() != reflect.Struct {
		return nil, whole
	}
	types := map[string]reflect.Type{}
	for i := range t.NumField() {
		types[t.Field(i).Tag.Get("yaml")] = t.Field(i).Type
	}
	clean := *mapping
	clean.Content = nil
	var unread []k8sUnreadField
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key, value := mapping.Content[i], mapping.Content[i+1]
		if ft, known := types[key.Value]; known && key.Value != "" {
			kept, dropped := dropUnread(decode, value, ft, strings.TrimPrefix(path+"."+key.Value, "."))
			unread = append(unread, dropped...)
			if value = kept; kept == nil {
				// A null keeps the key, so a merge key does not supply the value that this one overrides.
				value = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
			}
		}
		clean.Content = append(clean.Content, key, value)
	}
	if decode(&clean, reflect.New(t).Interface()) != nil {
		return nil, whole // the fault is not in one field, such as a key that occurs twice
	}
	return &clean, unread
}

// cannotRead reports whether one of the fields, a field inside it or a field around it was not read. The
// empty field asks for the whole entry.
func (c k8sContainer) cannotRead(fields ...string) bool {
	for _, u := range c.unread {
		for _, field := range fields {
			if u.path == field || field != "" && (u.path == "" ||
				strings.HasPrefix(field, u.path+".") || strings.HasPrefix(u.path, field+".")) {
				return true
			}
		}
	}
	return false
}

// unreadContainerFields lists the unread fields of every container of doc. The path starts with the object
// and the container, as the resource of a finding does. A container without a name is given by its position. A
// custom resource may use the name ephemeralContainers for something else, so that list gives no note there.
func unreadContainerFields(doc k8sDoc) []k8sUnreadField {
	spec := doc.podSpec()
	ephemeral := spec.EphemeralContainers
	if doc.Kind == "EphemeralContainers" {
		ephemeral = doc.EphemeralContainers
	}
	var out []k8sUnreadField
	for _, list := range []struct {
		class      string
		containers []k8sContainer
	}{{"container", spec.Containers}, {"container", spec.InitContainers}, {"ephemeralContainer", ephemeral}} {
		for i, c := range list.containers {
			for _, u := range c.unread {
				path := resourceName(doc) + " " + list.class + "=" + cmp.Or(clip(c.Name), fmt.Sprintf("#%d", i+1))
				if u.list {
					if !doc.isBuiltinWorkload() && doc.Kind != "EphemeralContainers" && !doc.isCorePodTemplate() {
						continue
					}
					path = resourceName(doc) + " ephemeralContainers"
				}
				out = append(out, k8sUnreadField{path: strings.TrimSpace(path + " " + u.path), line: u.line})
			}
		}
	}
	return out
}

// isBuiltinWorkload reports whether doc is a workload of Kubernetes itself. A custom resource can share the kind.
func (d k8sDoc) isBuiltinWorkload() bool {
	group, _, named := strings.Cut(d.APIVersion, "/")
	return isWorkloadKind(d.Kind) && (!named || group == "apps" || group == "batch")
}

// isBuiltinRBAC is isBuiltinWorkload for roles and bindings.
func (d k8sDoc) isBuiltinRBAC() bool {
	return (isRBACRoleKind(d.Kind) || isRBACBindingKind(d.Kind)) && strings.HasPrefix(d.APIVersion, "rbac.authorization.k8s.io/")
}

// isBuiltinRuleKind reports whether doc has a built-in Kubernetes kind and API group that the rules cover.
func (d k8sDoc) isBuiltinRuleKind() bool {
	if d.isBuiltinWorkload() || d.isBuiltinRBAC() {
		return true
	}
	group, _, named := strings.Cut(d.APIVersion, "/")
	switch d.Kind {
	case "Service", "Secret", "ConfigMap", "ServiceAccount", "EphemeralContainers",
		"PersistentVolumeClaim", "ResourceQuota", "LimitRange", "Endpoints", "PodTemplate":
		return !named
	case "Ingress", "NetworkPolicy":
		return group == "networking.k8s.io" || group == "extensions"
	case "HorizontalPodAutoscaler":
		return group == "autoscaling"
	case "PodDisruptionBudget":
		return group == "policy"
	case "EndpointSlice":
		return group == "discovery.k8s.io"
	}
	return false
}

// isBuiltinListKind reports whether kind is a built-in Kubernetes List or a typed list of a rule-covered kind.
func isBuiltinListKind(apiVersion, kind string) bool {
	if kind == "List" {
		_, _, named := strings.Cut(apiVersion, "/")
		return !named
	}
	if elem, ok := strings.CutSuffix(kind, "List"); ok && elem != "" {
		return k8sDoc{APIVersion: apiVersion, Kind: elem}.isBuiltinRuleKind()
	}
	return false
}

// k8sRootFields are the container fields that decide whether it runs as root.
var k8sRootFields = []string{"securityContext.runAsUser", "securityContext.runAsNonRoot", "securityContext.windowsOptions"}

// k8sRuleFields names the container fields a hardening rule reads before it reports a setting as missing or
// takes it from the pod. When one was not read, the rule has no answer for that container.
var k8sRuleFields = map[string][]string{
	"kubernetes-no-run-as-non-root":          {"securityContext.runAsNonRoot", "securityContext.runAsUser"},
	"kubernetes-no-priv-escalation-disabled": {"securityContext.allowPrivilegeEscalation"},
	"kubernetes-no-read-only-root-fs":        {"securityContext.readOnlyRootFilesystem"},
	"kubernetes-caps-not-dropped":            {"securityContext.capabilities"},
	"kubernetes-no-seccomp":                  {"securityContext.seccompProfile"},
	"kubernetes-no-cpu-limit":                {"resources.limits"},
	"kubernetes-no-memory-limit":             {"resources.limits"},
	"kubernetes-no-cpu-request":              {"resources.requests"},
	"kubernetes-no-memory-request":           {"resources.requests"},
	"kubernetes-low-run-as-user":             {"securityContext.runAsUser"},
	"kubernetes-no-liveness-probe":           {"livenessProbe"},
	"kubernetes-no-readiness-probe":          {"readinessProbe"},
	"kubernetes-no-run-as-user":              {"securityContext.runAsUser"},
	"kubernetes-no-run-as-group":             {"securityContext.runAsGroup"},
	"kubernetes-image-pull-policy-cached":    {"imagePullPolicy"},
}
