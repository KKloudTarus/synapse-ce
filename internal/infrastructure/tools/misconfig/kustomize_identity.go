package misconfig

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// What patches, replacements and transformers do to the names, namespaces, labels and annotations of resources. What
// they may change is marked and not followed, so a later target that depends on it reaches the resource without
// certainty.

// add records that something writes at path.
func (e *k8sEdits) add(path []string) {
	writes := func(key string) bool {
		return len(path) == 0 || path[0] == "metadata" && (len(path) == 1 || path[1] == key)
	}
	e.labels, e.annotations = e.labels || writes("labels"), e.annotations || writes("annotations")
	e.name, e.namespace = e.name || writes("name"), e.namespace || writes("namespace")
}

// mark records what may have changed. recorded says that kustomize keeps the key the resource had, so that later
// targets still match it.
func (r *k8sAttrResource) mark(edits k8sEdits, recorded bool) {
	if (edits.name || edits.namespace) && recorded && !r.moved() {
		r.earlier = append(r.earlier, r.key)
	}
	r.changed.labels, r.changed.annotations = r.changed.labels || edits.labels, r.changed.annotations || edits.annotations
	r.changed.name, r.changed.namespace = r.changed.name || edits.name, r.changed.namespace || edits.namespace
}

// setsIdentity reports whether the op, an add or a replace, gives one value that later targets can select on.
func (op k8sJSONOp) setsIdentity() bool {
	value := resolveAlias(op.value)
	if value == nil || value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" || value.Value == "" || len(op.path) < 2 || op.path[0] != "metadata" {
		return false
	}
	switch op.path[1] {
	case "name", "namespace":
		return len(op.path) == 2
	case "labels", "annotations":
		return len(op.path) == 3
	}
	return false
}

// isOldBool reports whether YAML 1.1 reads the value as a boolean and YAML 1.2 as text. kustomize reads a list of ops
// by the older version, so such a value does not become the text.
func isOldBool(value *yaml.Node) bool {
	value = resolveAlias(value)
	if value.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle|yaml.TaggedStyle) != 0 {
		return false
	}
	switch strings.ToLower(value.Value) {
	case "y", "n", "yes", "no", "on", "off":
		return true
	}
	return false
}

// set applies the ops of one patch for which setsIdentity holds.
func (r *k8sAttrResource) set(ops []k8sJSONOp) {
	_, namespace, name := splitDocKey(r.key)
	for _, op := range ops {
		value := resolveAlias(op.value).Value
		switch op.path[1] {
		case "name":
			name = value
		case "namespace":
			namespace = value
		default:
			r.setPair(op.path[1], op.path[2], value)
		}
	}
	r.rekey(namespace, name)
}

// maxKnownPairs is how many labels or annotations of a resource are followed. Every resource holds its own, so many
// patches that each add one to many resources would take much memory.
const maxKnownPairs = 64

// setPair gives a label or an annotation, as field says, its value. Behind too many they count as changed.
func (r *k8sAttrResource) setPair(field, key, value string) {
	pairs, unknown := &r.labels, &r.changed.labels
	if field == "annotations" {
		pairs, unknown = &r.annotations, &r.changed.annotations
	}
	if _, has := (*pairs)[key]; !has && len(*pairs) >= maxKnownPairs {
		*unknown = true
		return
	}
	if *pairs == nil {
		*pairs = map[string]string{}
	}
	(*pairs)[key] = value
}

// rekey gives the resource its new namespace and name, and records the key it had.
func (r *k8sAttrResource) rekey(namespace, name string) {
	key := r.kind + "\x00" + namespace + "\x00" + name
	if key != r.key && !r.moved() {
		r.earlier = append(r.earlier, r.key)
	}
	r.key = key
}

// label applies the labels and annotations that one level sets on all of its resources.
func (r *k8sAttrResource) label(kd attrKustomization) {
	if r.labels == nil {
		r.labels = map[string]string{}
	}
	if r.annotations == nil {
		r.annotations = map[string]string{}
	}
	for _, l := range kd.Labels {
		maps.Copy(r.labels, l.Pairs)
	}
	maps.Copy(r.labels, kd.CommonLabels)
	maps.Copy(r.annotations, kd.CommonAnnotations)
}

// moved reports whether the name or namespace may have changed in a way that key does not follow.
func (r *k8sAttrResource) moved() bool { return r.changed.name || r.changed.namespace }

// hasKey reports whether the resource certainly has, or had, the key.
func (r *k8sAttrResource) hasKey(key string) bool {
	return slices.Contains(r.earlier, key) || key == r.key && !r.moved()
}

// mayHaveKey reports whether something may have given the resource the key.
func (r *k8sAttrResource) mayHaveKey(key string) bool {
	_, namespace, name := splitDocKey(r.key)
	_, otherNamespace, otherName := splitDocKey(key)
	return r.moved() && (r.changed.name || name == otherName) && (r.changed.namespace || namespace == otherNamespace)
}

// markTakenKeys marks each resource whose key another one may have taken over. That takes two resources of a kind
// whose names or namespaces may both have changed.
func markTakenKeys(resources []*k8sAttrResource) {
	const any = "*" // in no name or namespace
	pattern := func(r *k8sAttrResource) [3]string {
		_, namespace, name := splitDocKey(r.key)
		if r.changed.name {
			name = any
		}
		if r.changed.namespace {
			namespace = any
		}
		return [3]string{r.kind, namespace, name}
	}
	changed := map[[3]string]int{}
	for _, r := range resources {
		if r.moved() {
			changed[pattern(r)]++
		}
	}
	for _, r := range resources {
		if !r.moved() {
			continue
		}
		_, namespace, name := splitDocKey(r.key)
		if changed[[3]string{r.kind, namespace, name}]+changed[[3]string{r.kind, any, name}]+
			changed[[3]string{r.kind, namespace, any}]+changed[[3]string{r.kind, any, any}] > 1 {
			r.dup = true
		}
	}
}

// markReplaced marks what replacements may change.
func (a *kustomizeAttribution) markReplaced(ctx context.Context, root, dir string, replacements []attrReplacement, resources []*k8sAttrResource) {
	for _, replacement := range replacements {
		if replacement.Path != "" {
			read, ok := readReplacements(ctx, root, dir, replacement.Path)
			if !ok || slices.ContainsFunc(read, func(r attrReplacement) bool { return r.Path != "" }) { // a file names no other file
				a.kindChanged = true
				for _, r := range resources {
					r.mark(k8sEdits{true, true, true, true}, false)
					r.nsSetOrder, r.nsOverwritten = a.applied, true
				}
				continue
			}
			a.markReplaced(ctx, root, dir, read, resources)
			continue
		}
		for _, target := range replacement.Targets {
			edits := k8sEdits{name: len(target.FieldPaths) == 0} // without a field path the name is replaced
			for _, p := range target.FieldPaths {
				path := strings.Split(strings.TrimPrefix(p, "."), ".")
				edits.add(path)
				a.kindChanged = a.kindChanged || path[0] == "kind" || path[0] == "apiVersion"
			}
			selector, ok := newAttrTarget(target.Select)
			for _, r := range resources {
				if edits != (k8sEdits{}) && (!ok || selector.mayReplace(r)) && !r.rejectedBy(target.Reject) {
					r.mark(edits, false)
					if edits.namespace {
						r.nsSetOrder, r.nsOverwritten = a.applied, true
					}
				}
			}
		}
	}
}

// mayReplace is matches for a replacement, which also selects on every name and namespace the resource had before.
func (t *attrTarget) mayReplace(r *k8sAttrResource) bool {
	return slices.ContainsFunc(append([]string{r.key}, r.earlier...), func(key string) bool {
		had := *r
		had.key = key
		selected, known := t.matches(&had)
		return selected || !known
	})
}

// rejectedBy reports whether a replacement certainly leaves the resource out. Unlike a target, it compares whole values.
func (r *k8sAttrResource) rejectedBy(reject []attrSelector) bool {
	return slices.ContainsFunc(reject, func(sel attrSelector) bool {
		if sel == (attrSelector{}) || sel != (attrSelector{Kind: sel.Kind, Name: sel.Name, Namespace: sel.Namespace}) || r.moved() {
			return false
		}
		return slices.ContainsFunc(append([]string{r.key}, r.earlier...), func(key string) bool {
			kind, namespace, name := splitDocKey(key)
			return (sel.Kind == "" || sel.Kind == kind) && (sel.Name == "" || sel.Name == name) && (sel.Namespace == "" || sel.Namespace == namespace)
		})
	})
}

// attrTransformer is the configuration of one built-in transformer.
type attrTransformer struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
	UnsetOnly   bool              `yaml:"unsetOnly"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
	FieldSpecs  []struct {
		Group   string `yaml:"group"`
		Version string `yaml:"version"`
		Kind    string `yaml:"kind"`
		Path    string `yaml:"path"`
		Create  bool   `yaml:"create"`
	} `yaml:"fieldSpecs"`
	Replacements    []attrReplacement `yaml:"replacements"`
	attrPatchTarget `yaml:",inline"`
}

// changesKind reports whether a field that the transformer writes is the kind or API version.
func (t attrTransformer) changesKind() bool {
	for _, spec := range t.FieldSpecs {
		if path := strings.TrimPrefix(spec.Path, "/"); path == "kind" || path == "apiVersion" {
			return true
		}
	}
	return false
}

// markChanged marks what the transformer may change. The namespace, labels and annotations it certainly sets
// are applied, since the values are known. It reports false for a transformer whose effect is not known.
func (t attrTransformer) markChanged(resources []*k8sAttrResource, order int) bool {
	switch t.Kind {
	case "NamespaceTransformer", "PrefixTransformer", "SuffixTransformer",
		"LabelTransformer", "AnnotationsTransformer", "ImageTagTransformer", "ReplicaCountTransformer":
	default:
		return false
	}
	for _, r := range resources {
		var edits k8sEdits
		moves := t.Kind == "NamespaceTransformer"
		switch {
		case moves && t.UnsetOnly:
			edits.namespace = !clusterScopedKinds[r.kind]
		case moves:
			r.rename(t.Metadata.Namespace, "", "")
			if t.Metadata.Namespace != "" && !clusterScopedKinds[r.kind] {
				r.nsSetOrder = order
			}
		}
		for _, spec := range t.FieldSpecs {
			certain := spec.Group == "" && spec.Version == ""
			switch {
			case spec.Kind != "" && spec.Kind != r.kind || moves && spec.Path == "metadata/namespace":
			case t.Kind == "LabelTransformer" && spec.Path == "metadata/labels" && certain && (spec.Create || len(r.labels) != 0):
				for key, value := range t.Labels {
					r.setPair("labels", key, value)
				}
			case t.Kind == "AnnotationsTransformer" && spec.Path == "metadata/annotations" && certain && (spec.Create || len(r.annotations) != 0):
				for key, value := range t.Annotations {
					r.setPair("annotations", key, value)
				}
			default:
				edits.add(strings.Split(strings.TrimPrefix(spec.Path, "/"), "/"))
			}
		}
		r.mark(edits, true)
		if edits.namespace {
			r.nsSetOrder, r.nsOverwritten = order, true
		}
	}
	return true
}

// readTransformers reads an entry of transformers: the path of a file, or the configuration itself. ok is false when
// not all of it was read.
func readTransformers(ctx context.Context, root, dir, entry string) (out []attrTransformer, ok bool) {
	body := []byte(entry)
	if !strings.Contains(entry, "\n") {
		if body, ok = readReferenced(root, dir, entry); !ok {
			return nil, false
		}
	}
	ok = eachDocument(ctx, body, func(steps *nodeSteps, node *yaml.Node) bool {
		var t attrTransformer
		if steps.decode(node, &t) != nil {
			return false
		}
		out = append(out, t)
		return true
	})
	return out, ok
}

// configurationChangesKind reports whether a file of transformer configurations may make a transformer write the kind or
// API version: one of its paths names either, or the file was not read. Most files only add name references.
func configurationChangesKind(ctx context.Context, root, dir, ref string) bool {
	names := func(n *yaml.Node) bool {
		for i := 0; n.Kind == yaml.MappingNode && i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.ShortTag() == "!!binary" {
				return true
			}
			if !strings.EqualFold(key.Value, "path") {
				continue
			}
			path := strings.Trim(value.Value, "/")
			if value.Kind != yaml.ScalarNode || value.ShortTag() == "!!binary" || path == "kind" || path == "apiVersion" {
				return true
			}
		}
		return false
	}
	body, ok := readReferenced(root, dir, ref)
	return !ok || !eachDocument(ctx, body, func(_ *nodeSteps, node *yaml.Node) bool { return !anyNode(node, names) })
}

// readReplacements reads a file of replacements, which holds one or a list of them.
func readReplacements(ctx context.Context, root, dir, ref string) (out []attrReplacement, ok bool) {
	body, ok := readReferenced(root, dir, ref)
	return out, ok && eachDocument(ctx, body, func(steps *nodeSteps, node *yaml.Node) bool {
		if node.Content[0].Kind == yaml.SequenceNode {
			return steps.decode(node, &out) == nil
		}
		var one attrReplacement
		if steps.decode(node, &one) != nil {
			return false
		}
		out = append(out, one)
		return true
	})
}

func readReferenced(root, dir, ref string) ([]byte, bool) {
	abs, inside := resolveRef(root, dir, ref)
	if !inside {
		return nil, false
	}
	body, err := os.ReadFile(filepath.Clean(abs))
	return body, err == nil
}

// eachDocument calls read for every document of body until one fails. It reports whether all of them were read.
func eachDocument(ctx context.Context, body []byte, read func(*nodeSteps, *yaml.Node) bool) bool {
	if len(body) == 0 || int64(len(body)) > maxFileBytes || tooDeepYAML(body) {
		return false
	}
	steps := newNodeSteps(ctx, len(body))
	dec := yaml.NewDecoder(bytes.NewReader(body))
	for ctx.Err() == nil {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			return errors.Is(err, io.EOF)
		}
		if len(node.Content) != 1 || isNullNode(node.Content[0]) {
			continue
		}
		if steps.start(&node, false); !read(steps, &node) {
			return false
		}
	}
	return false
}
