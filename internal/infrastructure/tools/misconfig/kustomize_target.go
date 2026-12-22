package misconfig

import (
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/labels"
)

// attrTarget is a patch target compiled the way kustomize reads it: every criterion is optional, all of them
// must hold, and group, version, kind, name and namespace are regular expressions over the whole value.
// Source: https://github.com/kubernetes-sigs/kustomize/blob/kustomize/v5.8.3/api/types/selector.go
type attrTarget struct {
	group, version, kind, name, namespace *regexp.Regexp // nil matches anything
	labels, annotations                   labels.Selector
	named                                 bool // one literal kind and name, and no selector
}

// newAttrTarget reports false for a target kustomize would refuse.
func newAttrTarget(sel attrSelector) (*attrTarget, bool) {
	t := &attrTarget{named: sel.Kind != "" && !hasPattern(sel.Kind) && sel.Name != "" && !hasPattern(sel.Name) &&
		sel.LabelSelector == "" && sel.AnnotationSelector == ""}
	for _, c := range []struct {
		pattern string
		into    **regexp.Regexp
	}{{sel.Group, &t.group}, {sel.Version, &t.version}, {sel.Kind, &t.kind}, {sel.Name, &t.name}, {sel.Namespace, &t.namespace}} {
		if c.pattern == "" {
			continue
		}
		re, err := regexp.Compile("^(?:" + c.pattern + ")$")
		if err != nil {
			return nil, false
		}
		*c.into = re
	}
	for _, c := range []struct {
		selector string
		into     *labels.Selector
	}{{sel.LabelSelector, &t.labels}, {sel.AnnotationSelector, &t.annotations}} {
		if c.selector == "" {
			continue
		}
		parsed, err := labels.Parse(c.selector)
		if err != nil {
			return nil, false
		}
		*c.into = parsed
	}
	return t, true
}

func matchesPattern(re *regexp.Regexp, values ...string) bool {
	if re == nil {
		return true
	}
	for _, v := range values {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func (t *attrTarget) reachesKind(kind string) bool { return matchesPattern(t.kind, kind) }

// matches reports whether the target selects r at the current level. A name or namespace may be the one the
// resource was declared with or the one it has now. known is false when only labels or annotations decide and
// this reader cannot tell what they are.
func (t *attrTarget) matches(r *k8sAttrResource) (selected, known bool) {
	_, namespace, name := splitDocKey(r.key)
	group, version, versioned := strings.Cut(r.apiVersion, "/")
	if !versioned {
		group, version = "", r.apiVersion
	}
	declaredNamespace := r.declaredNamespace
	if clusterScopedKinds[r.kind] {
		// What kustomize compares for a cluster-scoped kind.
		namespace, declaredNamespace = "_non_namespaceable_", "_non_namespaceable_"
	}
	if !matchesPattern(t.group, group) || !matchesPattern(t.version, version) || !matchesPattern(t.kind, r.kind) ||
		!matchesPattern(t.name, r.declaredName, name) || !matchesPattern(t.namespace, declaredNamespace, namespace) {
		return false, true
	}
	if t.labels == nil && t.annotations == nil {
		return true, true
	}
	if r.metadataChanged {
		return false, false
	}
	return (t.labels == nil || t.labels.Matches(labels.Set(r.labels))) &&
		(t.annotations == nil || t.annotations.Matches(labels.Set(r.annotations))), true
}

// selects returns the resources the target may select. pinned is true when it certainly selects those and no
// other resource of the level: exactly one, or any number for a target that names one kind and name. hidden
// lists the kinds of the resources at this level that no file read here declares, with "" for an unknown kind.
func (t *attrTarget) selects(resources []*k8sAttrResource, hidden []string) (reached []*k8sAttrResource, pinned bool) {
	certain := true
	for _, r := range resources {
		selected, known := t.matches(r)
		if selected || !known {
			reached = append(reached, r)
		}
		certain = certain && known
	}
	if t.named {
		return reached, len(reached) != 0
	}
	for _, kind := range hidden {
		certain = certain && kind != "" && !t.reachesKind(kind)
	}
	return reached, certain && len(reached) == 1
}
