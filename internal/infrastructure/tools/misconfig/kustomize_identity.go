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
	if (edits.name || edits.namespace) && recorded && !r.changed.name && !r.changed.namespace {
		r.earlier = append(r.earlier, r.key)
	}
	r.changed.labels, r.changed.annotations = r.changed.labels || edits.labels, r.changed.annotations || edits.annotations
	r.changed.name, r.changed.namespace = r.changed.name || edits.name, r.changed.namespace || edits.namespace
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

// hasKey reports whether the resource certainly has, or had, the key.
func (r *k8sAttrResource) hasKey(key string) bool {
	return slices.Contains(r.earlier, key) || key == r.key && !r.changed.name && !r.changed.namespace
}

// mayHaveKey reports whether something may have given the resource the key.
func (r *k8sAttrResource) mayHaveKey(key string) bool {
	_, namespace, name := splitDocKey(r.key)
	_, otherNamespace, otherName := splitDocKey(key)
	return (r.changed.name || r.changed.namespace) && (r.changed.name || name == otherName) && (r.changed.namespace || namespace == otherNamespace)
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
		if r.changed.name || r.changed.namespace {
			changed[pattern(r)]++
		}
	}
	for _, r := range resources {
		if !r.changed.name && !r.changed.namespace {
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
func markReplaced(ctx context.Context, root, dir string, replacements []attrReplacement, resources []*k8sAttrResource) {
	for _, replacement := range replacements {
		if replacement.Path != "" {
			read, ok := readReplacements(ctx, root, dir, replacement.Path)
			if !ok || slices.ContainsFunc(read, func(r attrReplacement) bool { return r.Path != "" }) { // a file names no other file
				for _, r := range resources {
					r.mark(k8sEdits{true, true, true, true}, false)
				}
				continue
			}
			markReplaced(ctx, root, dir, read, resources)
			continue
		}
		for _, target := range replacement.Targets {
			edits := k8sEdits{name: len(target.FieldPaths) == 0} // without a field path the name is replaced
			for _, p := range target.FieldPaths {
				edits.add(strings.Split(p, "."))
			}
			selector, ok := newAttrTarget(target.Select)
			for _, r := range resources {
				if edits != (k8sEdits{}) && (!ok || selector.mayReplace(r)) && !r.rejectedBy(target.Reject) {
					r.mark(edits, false)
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
		if sel == (attrSelector{}) || sel != (attrSelector{Kind: sel.Kind, Name: sel.Name, Namespace: sel.Namespace}) || r.changed.name || r.changed.namespace {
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
	FieldSpecs []struct {
		Kind string `yaml:"kind"`
		Path string `yaml:"path"`
	} `yaml:"fieldSpecs"`
	Replacements    []attrReplacement `yaml:"replacements"`
	attrPatchTarget `yaml:",inline"`
}

// markChanged marks what the transformer may change. It reports false for a
// transformer whose effect is not known.
func (t attrTransformer) markChanged(resources []*k8sAttrResource) bool {
	switch t.Kind {
	case "NamespaceTransformer", "PrefixTransformer", "SuffixTransformer",
		"LabelTransformer", "AnnotationsTransformer", "ImageTagTransformer", "ReplicaCountTransformer":
	default:
		return false
	}
	for _, r := range resources {
		edits := k8sEdits{namespace: t.Kind == "NamespaceTransformer" && !clusterScopedKinds[r.kind]}
		for _, spec := range t.FieldSpecs {
			if spec.Kind == "" || spec.Kind == r.kind {
				edits.add(strings.Split(spec.Path, "/"))
			}
		}
		r.mark(edits, true)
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
