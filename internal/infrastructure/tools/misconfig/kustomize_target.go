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
func (t *attrTarget) matches(r *k8sAttrResource, metadataKnown bool) (selected, known bool) {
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
	if !metadataKnown {
		return false, false
	}
	return (t.labels == nil || t.labels.Matches(labels.Set(r.labels))) &&
		(t.annotations == nil || t.annotations.Matches(labels.Set(r.annotations))), true
}

// selectTargets returns the resources a target certainly selects, or nil when its patch cannot be pinned to
// one resource. hidden lists the kinds of resources at this level that no file read here declares, with "" for
// a resource of unknown kind. A target that names one kind and name is pinned to every resource it selects.
func (a *kustomizeAttribution) selectTargets(t *attrTarget, resources []*k8sAttrResource, hidden []string) []*k8sAttrResource {
	var selected []*k8sAttrResource
	for _, r := range resources {
		ok, known := t.matches(r, a.metadataKnown(r))
		if !known {
			return nil
		}
		if ok {
			selected = append(selected, r)
		}
	}
	if t.named {
		return selected
	}
	if len(selected) != 1 {
		return nil
	}
	for _, kind := range hidden {
		if kind == "" || t.reachesKind(kind) {
			return nil
		}
	}
	return selected
}

// metadataKnown reports whether r still has the labels and annotations its file declares.
func (a *kustomizeAttribution) metadataKnown(r *k8sAttrResource) bool {
	if r.metadataChanged {
		return false
	}
	for _, amb := range a.ambiguous {
		if amb.layer.editsMetadata && amb.reaches(r.kind) {
			return false
		}
	}
	return true
}
