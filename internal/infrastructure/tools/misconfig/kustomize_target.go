package misconfig

import (
	"regexp"
	"slices"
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
// resource was declared with or the one it has now. known is false when this reader cannot tell what decides: the
// labels or annotations, or a name or namespace that something else may have changed.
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
	// kustomize matches the key it recorded first, or the one the resource has now when it recorded none.
	recorded := len(r.earlier) != 0 || !r.changed.name && !r.changed.namespace
	id := func(re *regexp.Regexp, declared, current string, changed bool) (selected, known bool) {
		if re == nil || recorded && re.MatchString(declared) {
			return true, true
		}
		return !changed && re.MatchString(current), !changed
	}
	named, nameKnown := id(t.name, r.declaredName, name, r.changed.name)
	placed, placeKnown := id(t.namespace, declaredNamespace, namespace, r.changed.namespace)
	if !matchesPattern(t.group, group) || !matchesPattern(t.version, version) || !matchesPattern(t.kind, r.kind) ||
		nameKnown && !named || placeKnown && !placed {
		return false, true
	}
	if t.labels != nil && !r.changed.labels && !t.labels.Matches(labels.Set(r.labels)) ||
		t.annotations != nil && !r.changed.annotations && !t.annotations.Matches(labels.Set(r.annotations)) {
		return false, true
	}
	known = nameKnown && placeKnown && (t.labels == nil || !r.changed.labels) && (t.annotations == nil || !r.changed.annotations)
	return known, known
}

// selects returns the resources the target reaches. The pinned ones are those it certainly selects, when it selects
// no other resource of the level: exactly one, or any number for a target that names one kind and name. The others
// it may select. hidden lists the kinds of the resources at this level that no file read here declares, with "" for
// an unknown kind.
func (t *attrTarget) selects(resources []*k8sAttrResource, hidden []string) (pinned, unpinned []*k8sAttrResource) {
	for _, r := range resources {
		if selected, known := t.matches(r); selected {
			pinned = append(pinned, r)
		} else if !known {
			unpinned = append(unpinned, r)
		}
	}
	if t.named {
		return pinned, unpinned
	}
	if len(pinned) == 1 && len(unpinned) == 0 && !slices.ContainsFunc(hidden, func(kind string) bool { return kind == "" || t.reachesKind(kind) }) {
		return pinned, nil
	}
	return nil, slices.Concat(pinned, unpinned)
}
