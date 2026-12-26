package misconfig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Field-level attribution for rendered kustomizations.
//
// `kustomize build` merges bases and patches into one stream, and the rules evaluate that stream, which is
// the accurate view of what the cluster receives. Where a finding should POINT is a different question: the
// file and line a maintainer edits to change the reported field. That is the patch that last set the field,
// or the base that declared it when no patch touched it. Pointing every finding of a resource at its base
// declaration sends a reader to a file that does not contain the setting the overlay introduced.
//
// The model is a list of layers per resource, in the order kustomize applies them: the declaring manifest,
// then every patch that targets the resource, innermost kustomization first. A finding's line in the render
// identifies one key, and therefore one path, in the rendered document. The last layer that sets that path
// with the rendered value supplies the location. When the provenance cannot be pinned (a selector-targeted
// or component patch touches the path, two files declare the resource, a transformer changed the value, or the
// finding is about the resource as a whole) the finding keeps the resource declaration and says so. A folded
// inline patch that set the value hides the line inside it, so the finding points at the patch's entry in the
// kustomization and is labelled as a patch location. A document no file declares keeps the kustomization path
// and says so. Nothing here changes which findings exist.

const maxAttributionDepth = 32 // nested kustomization levels followed; a deeper chain resolves nothing

// maxBlockReRuns bounds how many patched blocks of one rendered document are re-evaluated with the base's
// version of the block. Each re-run decodes and checks the whole document, so an unbounded count is quadratic in
// the document's size.
// shortcut: past this many blocks a document's remaining block findings keep the declaration; raise it if real
// overlays patch more blocks of one resource.
const maxBlockReRuns = 64

// pathSeg is one step into a manifest: a mapping key, or a sequence item identified by its `name` when it
// has one (the strategic-merge key for containers, volumes and env) and by its index otherwise.
type pathSeg struct {
	key   string
	item  bool
	index int
	name  string
}

// k8sDecl is the manifest document that declared a resource, in the file a maintainer edits.
type k8sDecl struct {
	file     string
	node     *yaml.Node // the document's root mapping
	kindLine int
}

// k8sPatchLayer is one patch applied to a resource. Exactly one of smp/ops is set.
type k8sPatchLayer struct {
	file       string
	smp        *yaml.Node // strategic-merge patch root mapping
	ops        []k8sJSONOp
	lineOffset int         // added to node lines when the patch is inline text inside the kustomization file
	entryLine  int         // the kustomization line that holds an inline patch whose own lines are not recoverable
	lineless   bool        // an inline patch in a folded scalar: the file is known, the line inside it is not
	order      int         // its place among all patches
	sets       []k8sJSONOp // the ops that give the name, the namespace, a label or an annotation a known value
	edits      k8sEdits    // what else it may change
	kind       bool        // an op of it may change the kind or API version
	cuts       []k8sCut    // what its ops may replace or take away
	directive  bool        // it may replace or delete what it names instead of merging into it
	ownSchema  bool        // a comment in it may bring a schema
	deduced    bool        // it reaches the only resource that can be meant, by a name that is not known
}

// k8sPatchList is a list of patches, the last one first. Resources that the same patches reach share it.
type k8sPatchList struct {
	*k8sPatchLayer
	before *k8sPatchList
}

// k8sEdits names the parts of a resource that later targets can select on.
type k8sEdits struct{ labels, annotations, name, namespace bool }

// k8sCut is a pointer that an op writes or takes away. With inside set it may do that to a whole block.
type k8sCut struct {
	path   []string
	inside bool
}

type k8sJSONOp struct {
	verb  string // add, replace, copy, move or remove
	path  []string
	from  [][]string // where a move or a copy reads
	value *yaml.Node
	line  int
}

type k8sAttrResource struct {
	key      string
	earlier  []string // the keys it certainly had before, the declared one first
	kind     string
	decl     k8sDecl
	patches  *k8sPatchList
	unpinned *k8sPatchList // patches that reach it, or may, and that cannot be pinned to one resource
	dup      bool          // another resource declares the same key or may have taken it: neither is a trustworthy origin
	unsure   bool          // a patch, transformer or component that may change any field of it was not read

	ownSchema bool // a comment in its document may bring a schema

	changed k8sEdits // what may have changed in a way that key, labels and annotations do not follow

	nsSetOrder    int  // highest patch order at which a non-patch source changed namespace
	nsOverwritten bool // a non-patch source moved namespace away from default or replaced a non-default namespace

	// What a patch target can select on besides kind and the current name and namespace in key.
	apiVersion                      string
	declaredName, declaredNamespace string
	labels, annotations             map[string]string
}

// kustomizeAttribution resolves rendered documents and their fields back to authored files.
type kustomizeAttribution struct {
	byKey   map[string]*k8sAttrResource
	applied int // patches read so far
	// kindChanged says that something may have changed the kind or API version of a resource, which is not followed.
	kindChanged bool
	ownSchema   bool // some kustomization or comment may bring a schema, which can change how kustomize merges lists
	reRuns      int  // documents re-evaluated with a base block, over the whole render; read by tests
}

// attrKustomization is the subset of a kustomization file attribution reads. It is separate from
// kustomizeDoc on purpose: the raw-scan coverage logic must keep reading exactly what it reads today.
type attrKustomization struct {
	Resources             []string          `yaml:"resources"`
	Bases                 []string          `yaml:"bases"`
	Components            []string          `yaml:"components"`
	PatchesStrategicMerge []string          `yaml:"patchesStrategicMerge"`
	PatchesJSON6902       []attrPatchTarget `yaml:"patchesJson6902"`
	Patches               []attrPatchTarget `yaml:"patches"`
	Namespace             string            `yaml:"namespace"`
	NamePrefix            string            `yaml:"namePrefix"`
	NameSuffix            string            `yaml:"nameSuffix"`

	Labels []struct {
		Pairs map[string]string `yaml:"pairs"`
	} `yaml:"labels"`
	CommonLabels      map[string]string `yaml:"commonLabels"`
	CommonAnnotations map[string]string `yaml:"commonAnnotations"`

	// Only the presence of these is read. They add resources no file declares.
	ConfigMapGenerator          []yaml.Node `yaml:"configMapGenerator"`
	SecretGenerator             []yaml.Node `yaml:"secretGenerator"`
	HelmCharts                  []yaml.Node `yaml:"helmCharts"`
	HelmChartInflationGenerator []yaml.Node `yaml:"helmChartInflationGenerator"`
	Generators                  []yaml.Node `yaml:"generators"`

	OpenAPI        map[string]string `yaml:"openapi"`
	Configurations []string          `yaml:"configurations"`
	Transformers   []yaml.Node       `yaml:"transformers"`
	Replacements   []attrReplacement `yaml:"replacements"`
}

type attrReplacement struct {
	Path    string `yaml:"path"`
	Targets []struct {
		Select     attrSelector   `yaml:"select"`
		Reject     []attrSelector `yaml:"reject"`
		FieldPaths []string       `yaml:"fieldPaths"`
	} `yaml:"targets"`
}

type attrPatchTarget struct {
	Path   string        `yaml:"path"`
	Patch  string        `yaml:"patch"`
	Target *attrSelector `yaml:"target"`
	// Options can let a merge patch change the name or kind of what it patches.
	Options map[string]bool `yaml:"options"`
}

type attrSelector struct {
	Group              string `yaml:"group"`
	Version            string `yaml:"version"`
	Kind               string `yaml:"kind"`
	Name               string `yaml:"name"`
	Namespace          string `yaml:"namespace"`
	LabelSelector      string `yaml:"labelSelector"`
	AnnotationSelector string `yaml:"annotationSelector"`
}

// buildKustomizeAttribution reads the kustomization in dir and everything it references under root. It
// returns nil when the kustomization cannot be read, so the caller keeps its previous behaviour.
func buildKustomizeAttribution(ctx context.Context, root, dir string) *kustomizeAttribution {
	a := &kustomizeAttribution{byKey: map[string]*k8sAttrResource{}}
	resources, _, ok := a.collect(ctx, root, dir, 0, map[string]bool{}, nil, nil)
	if !ok {
		return nil
	}
	for _, r := range resources {
		a.ownSchema = a.ownSchema || r.ownSchema
		if r.key == "" {
			continue
		}
		// A resource whose name or namespace may have changed has a key that may be out of date, so it does not dispute
		// one that is certain.
		if prev, taken := a.byKey[r.key]; taken && (r.moved() || !prev.moved()) {
			if r.moved() == prev.moved() {
				prev.dup = true // first declaration is kept for the resource-level line, but no field resolves to it
			}
			continue
		}
		a.byKey[r.key] = r
	}
	markTakenKeys(resources)
	return a
}

func readKustomizationFile(dir string) (string, []byte, bool) {
	for _, name := range []string{"kustomization.yaml", "kustomization.yml", "Kustomization"} {
		p := filepath.Join(dir, name)
		if data, err := os.ReadFile(p); err == nil {
			return p, data, true
		}
	}
	return "", nil, false
}

// collect adds one level to the resources in out, applies its patches and name changes to all of them, and returns
// them. hidden lists the kinds of the resources that no file read here declares, with "" for an unknown kind. A
// component starts from the resources of the kustomization that includes it, any other level from none.
func (a *kustomizeAttribution) collect(ctx context.Context, root, dir string, depth int, visiting map[string]bool, out []*k8sAttrResource, hidden []string) (_ []*k8sAttrResource, _ []string, ok bool) {
	if depth > maxAttributionDepth || visiting[dir] {
		return nil, nil, false
	}
	visiting[dir] = true
	defer delete(visiting, dir)

	kpath, data, ok := readKustomizationFile(dir)
	if !ok || int64(len(data)) > maxFileBytes || tooDeepYAML(data) {
		return nil, nil, false
	}
	var kd attrKustomization
	var knode yaml.Node
	if yaml.Unmarshal(data, &knode) != nil || decodeAlone(ctx, &knode, len(data), &kd) != nil {
		return nil, nil, false
	}
	krel, err := filepath.Rel(root, kpath)
	if err != nil {
		return nil, nil, false
	}
	krelSlash := filepath.ToSlash(krel)
	a.ownSchema = a.ownSchema || kd.OpenAPI["path"] != ""
	for _, ref := range kd.Configurations {
		a.kindChanged = a.kindChanged || configurationChangesKind(ctx, root, dir, ref)
	}

	notRead := func() { // a level that was not read may declare any resource and bring a schema
		hidden, a.ownSchema = append(hidden, ""), true
	}
	refs := slices.Concat(kd.Resources, kd.Bases)
	for _, ref := range refs {
		abs, inside := resolveRef(root, dir, ref)
		if !inside {
			notRead()
			continue
		}
		info, statErr := os.Stat(abs)
		if statErr != nil {
			notRead()
			continue
		}
		if info.IsDir() {
			sub, subHidden, subOK := a.collect(ctx, root, abs, depth+1, visiting, nil, nil)
			if !subOK {
				notRead()
			}
			out, hidden = append(out, sub...), append(hidden, subHidden...)
			continue
		}
		declared, complete := declarationsIn(ctx, root, abs)
		if !complete {
			hidden = append(hidden, "")
		}
		out = append(out, declared...)
	}
	if len(kd.ConfigMapGenerator) != 0 {
		hidden = append(hidden, "ConfigMap")
	}
	if len(kd.SecretGenerator) != 0 {
		hidden = append(hidden, "Secret")
	}
	if len(kd.HelmCharts)+len(kd.HelmChartInflationGenerator)+len(kd.Generators) != 0 {
		hidden = append(hidden, "")
	}
	for _, ref := range kd.Components {
		if abs, inside := resolveRef(root, dir, ref); inside {
			if with, withHidden, read := a.collect(ctx, root, abs, depth+1, visiting, out, hidden); read {
				out, hidden = with, withHidden
				continue
			}
		}
		notRead()
		a.kindChanged = true
		for _, r := range out {
			r.unsure = true // by a component that was not read
			r.mark(k8sEdits{true, true, true, true}, false)
			r.nsSetOrder, r.nsOverwritten = a.applied, true
		}
	}

	unread := func(sel *attrSelector) { // a patch that was not read may have changed any field of what it reaches
		a.kindChanged = true
		reached := out
		if sel != nil {
			if target, ok := newAttrTarget(*sel); ok {
				certain, possible, _ := target.selects(out, hidden)
				reached = slices.Concat(certain, possible)
			}
		}
		for _, r := range reached {
			r.unsure = true
		}
	}
	linesKnown := true
	// certain says that the patch changes all of reached, pinned that its lines can be named as well.
	attach := func(layer k8sPatchLayer, reached []*k8sAttrResource, certain, pinned bool) {
		longer := map[*k8sPatchList]*k8sPatchList{}
		a.applied++
		layer.order = a.applied
		a.kindChanged, a.ownSchema = a.kindChanged || layer.kind, a.ownSchema || layer.ownSchema
		edits := layer.edits
		if !certain {
			for _, op := range layer.sets {
				edits.add(op.path)
			}
		}
		for _, r := range reached {
			if certain {
				r.set(layer.sets)
			}
			r.mark(edits, true)
			list := &r.unpinned
			if pinned && linesKnown {
				list = &r.patches
			}
			if longer[*list] == nil {
				longer[*list] = &k8sPatchList{&layer, *list}
			}
			*list = longer[*list]
		}
	}
	apply := func(sel *attrSelector, layer k8sPatchLayer, smpTarget *k8sDoc) {
		if sel != nil {
			target, ok := newAttrTarget(*sel)
			if !ok {
				attach(layer, out, false, false)
				return
			}
			certain, possible, pinned := target.selects(out, hidden)
			attach(layer, certain, true, pinned)
			attach(layer, possible, false, false)
			return
		}
		// A patch without a target names one resource, by its current name and namespace or by earlier ones.
		var kind, key string
		if smpTarget != nil {
			kind, key = smpTarget.Kind, k8sDocKey(*smpTarget)
		}
		var named, changed, sameKind []*k8sAttrResource
		for _, r := range out {
			if kind != "" && kind != r.kind {
				continue
			}
			sameKind = append(sameKind, r)
			id := key
			if key != "" && clusterScopedKinds[r.kind] { // kustomize ignores the namespace of such a kind
				_, namespace, _ := splitDocKey(r.key)
				id = r.kind + "\x00" + namespace + "\x00" + smpTarget.Metadata.Name
			}
			if id != "" && r.hasKey(id) {
				named = append(named, r)
			} else if id != "" && r.mayHaveKey(id) {
				changed = append(changed, r)
			}
		}
		if len(named) == 0 && len(changed) == 1 && !layer.directive && !a.kindChanged && !hiddenOfKind(hidden, func(k string) bool { return k == kind }) &&
			!slices.ContainsFunc(sameKind, func(r *k8sAttrResource) bool { return r.unsure }) {
			// kustomize does not build when no resource has the key the patch names, so the only one that can have it does.
			named, layer.deduced = changed, true
		}
		if len(named) == 1 {
			attach(layer, named, true, true)
			return
		}
		if len(named) == 0 && len(changed) != 0 {
			attach(layer, changed, false, false)
			return
		}
		attach(layer, sameKind, false, false) // a resource that was not read, or several: it may be any of this kind
	}

	for _, p := range kd.PatchesStrategicMerge {
		if !a.addPatch(ctx, root, dir, krelSlash, nil, attrPatchTarget{Path: p}, apply) {
			unread(nil)
		}
	}
	for i, p := range kd.Patches {
		if !a.addPatch(ctx, root, dir, krelSlash, inlinePatchValueNode(&knode, "patches", i), p, apply) {
			unread(p.Target)
		}
	}

	for _, r := range out {
		r.rename(kd.Namespace, kd.NamePrefix, kd.NameSuffix)
		if kd.Namespace != "" && !clusterScopedKinds[r.kind] {
			r.nsSetOrder = a.applied
		}
		r.label(kd)
	}
	// kustomize applies patchesJson6902 after that, to the names the level has just given its resources.
	for i, p := range kd.PatchesJSON6902 {
		if !a.addPatch(ctx, root, dir, krelSlash, inlinePatchValueNode(&knode, "patchesJson6902", i), p, apply) {
			unread(p.Target)
		}
	}
	// Replacements come after the patches of a level, and transformers last.
	a.markReplaced(ctx, root, dir, kd.Replacements, out)
	linesKnown = false
	// kustomize runs the transformers written in the kustomization before those it reads from files.
	var entries, files []string
	for _, entry := range kd.Transformers {
		if strings.Contains(entry.Value, "\n") {
			entries = append(entries, entry.Value)
		} else {
			files = append(files, entry.Value)
		}
	}
	for _, entry := range append(entries, files...) {
		transformers, complete := readTransformers(ctx, root, dir, entry)
		for _, t := range transformers {
			a.kindChanged = a.kindChanged || t.changesKind()
			switch {
			case t.APIVersion != "builtin":
				complete = false
			case t.Kind == "PatchTransformer":
				if !a.addPatch(ctx, root, dir, krelSlash, nil, t.attrPatchTarget, apply) {
					unread(t.Target)
				}
			case t.Kind == "ReplacementTransformer":
				a.markReplaced(ctx, root, dir, t.Replacements, out)
			case !t.markChanged(out, a.applied):
				complete = false
			}
		}
		if !complete {
			unread(nil)
		}
	}
	return out, hidden, true
}

// addPatch applies one patch entry and reports whether all of it was read.
func (a *kustomizeAttribution) addPatch(ctx context.Context, root, dir, krel string, entry *yaml.Node, p attrPatchTarget, apply func(*attrSelector, k8sPatchLayer, *k8sDoc)) bool {
	a.kindChanged = a.kindChanged || p.Options["allowKindChange"]
	switch {
	case p.Path != "":
		abs, inside := resolveRef(root, dir, p.Path)
		if !inside {
			return false
		}
		layers, complete := patchLayersInFile(ctx, root, abs)
		for _, layer := range layers {
			layer.layer.allowName(p.Options["allowNameChange"], layer.smpTarget)
			apply(p.Target, layer.layer, layer.smpTarget)
		}
		return complete
	case p.Patch != "":
		layers, complete := patchLayers(ctx, []byte(p.Patch), krel)
		for _, layer := range layers {
			layer.layer.allowName(p.Options["allowNameChange"], layer.smpTarget)
			if entry != nil && entry.Style == yaml.LiteralStyle {
				layer.layer.lineOffset = entry.Line // a literal block starts on the line after its indicator
			} else {
				layer.layer.lineless = true
				if entry != nil {
					layer.layer.entryLine = entry.Line
				}
			}
			apply(p.Target, layer.layer, layer.smpTarget)
		}
		return complete
	}
	return true
}

// allowName adds the name of a merge patch that may change the name of what it patches.
func (l *k8sPatchLayer) allowName(allowed bool, smpTarget *k8sDoc) {
	if allowed && smpTarget != nil && smpTarget.Metadata.Name != "" {
		l.sets = append(l.sets, k8sJSONOp{path: []string{"metadata", "name"}, value: &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: smpTarget.Metadata.Name}})
	}
}

// inlinePatchValueNode returns the `patch:` scalar of entry index under the kustomization's top-level key,
// so an inline patch's own lines can be offset into the kustomization file. Entries are read by position,
// the order the decoded list has, so two identical inline patches still map to their own lines.
func inlinePatchValueNode(knode *yaml.Node, key string, index int) *yaml.Node {
	root := knode
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != key {
			continue
		}
		list := root.Content[i+1]
		if list.Kind != yaml.SequenceNode || index >= len(list.Content) {
			return nil
		}
		item := list.Content[index]
		for k := 0; k+1 < len(item.Content); k += 2 {
			if item.Content[k].Value == "patch" && item.Content[k+1].Kind == yaml.ScalarNode {
				return item.Content[k+1]
			}
		}
		return nil
	}
	return nil
}

type parsedPatch struct {
	layer     k8sPatchLayer
	smpTarget *k8sDoc
}

// patchLayersInFile reads every patch document of a file. complete is false when one could not be read.
func patchLayersInFile(ctx context.Context, root, abs string) (out []parsedPatch, complete bool) {
	body, err := os.ReadFile(abs)
	if err != nil || isBinary(body) {
		return nil, false
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return nil, false
	}
	return patchLayers(ctx, body, filepath.ToSlash(rel))
}

// patchLayers reads every patch document of body, which file holds. Without a document there is nothing to apply.
func patchLayers(ctx context.Context, body []byte, file string) (out []parsedPatch, complete bool) {
	if int64(len(body)) > maxFileBytes || tooDeepYAML(body) {
		return nil, false
	}
	complete = true
	steps := newNodeSteps(ctx, len(body))
	dec := yaml.NewDecoder(bytes.NewReader(body))
	operations := false // whether any document is a list of operations that is not empty
	for first := true; ctx.Err() == nil; first = false {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if operations { // kustomize applies no merge patch of a body that also holds operations
				out = slices.DeleteFunc(out, func(p parsedPatch) bool { return p.layer.smp != nil })
			}
			return out, complete && errors.Is(err, io.EOF)
		}
		layer, target, ok := patchFromNode(steps, &node, file)
		if first && ok && layer.smp == nil && len(node.Content[0].Content) != 0 {
			return []parsedPatch{{layer: layer}}, true // kustomize then ignores the rest, also when it is broken
		}
		operations = operations || ok && layer.smp == nil && len(node.Content[0].Content) != 0
		if ok && layer.smp == nil && !first {
			continue // kustomize reads JSON 6902 operations from the first document only
		}
		if ok {
			layer.directive, layer.ownSchema = anyNode(&node, namesDirective), anyNode(&node, bringsSchema)
			out = append(out, parsedPatch{layer: layer, smpTarget: target})
		} else if root := node.Content; len(root) != 1 || !isNullNode(root[0]) {
			complete = false // not a document that holds only comments
		}
	}
	return out, false
}

// patchFromNode reads one patch document: a JSON 6902 operation list or a strategic-merge mapping.
func patchFromNode(steps *nodeSteps, node *yaml.Node, file string) (k8sPatchLayer, *k8sDoc, bool) {
	root := node
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	switch root.Kind {
	case yaml.SequenceNode:
		layer := k8sPatchLayer{file: file}
		for _, item := range root.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			op := k8sJSONOp{line: item.Line}
			for i := 0; i+1 < len(item.Content); i += 2 {
				var text string // what an alias names, not the name of its anchor
				if v := resolveAlias(item.Content[i+1]); v != nil {
					text = v.Value
				}
				switch item.Content[i].Value {
				case "op":
					op.verb = text
				case "path":
					op.path = splitPointer(text)
				case "from":
					op.from = append(op.from, splitPointer(text))
				case "value":
					op.value = item.Content[i+1]
				}
			}
			verb := op.verb
			writes := verb == "add" || verb == "replace" || verb == "copy" || verb == "move"
			if writes || verb == "remove" { // locate and touch skip a remove; the list history reads it
				layer.ops = append(layer.ops, op)
			}
			if verb != "test" && !(verb == "add" && op.value != nil && op.insertsItem()) {
				layer.cuts = append(layer.cuts, k8sCut{op.path, !writes || op.value == nil || op.value.Kind != yaml.ScalarNode || isNullNode(op.value)})
			}
			if verb != "test" && verb != "copy" {
				for _, path := range op.from {
					layer.cuts = append(layer.cuts, k8sCut{path, true})
				}
			}
			if (verb == "add" || verb == "replace") && op.setsIdentity() && !isOldBool(op.value) {
				layer.sets = append(layer.sets, op)
				continue
			}
			if verb == "remove" && len(op.path) == 2 && op.path[0] == "metadata" && op.path[1] == "namespace" {
				layer.sets = append(layer.sets, k8sJSONOp{
					path:  op.path,
					value: &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "default"},
				})
				continue
			}
			if verb == "test" {
				continue // reads the field and changes nothing
			}
			layer.kind = layer.kind || len(op.path) == 0 || op.path[0] == "kind" || op.path[0] == "apiVersion"
			layer.edits.add(op.path)
			if verb != "copy" { // a copy leaves its source as it is; an unread verb may be a move
				for _, path := range op.from {
					layer.edits.add(path)
				}
			}
		}
		return layer, nil, true
	case yaml.MappingNode:
		// Only the identity is decoded, so a patch whose spec does not fit the rules' shape is still applied.
		var id struct {
			Kind     string
			Metadata struct{ Name, Namespace string }
		}
		if steps.start(root, false); steps.decode(root, &id) != nil {
			return k8sPatchLayer{}, nil, false
		}
		doc := k8sDoc{Kind: id.Kind}
		doc.Metadata.Name, doc.Metadata.Namespace = id.Metadata.Name, id.Metadata.Namespace
		layer := k8sPatchLayer{file: file, smp: root}
		layer.sets, layer.edits = mergeEdits(steps, root)
		return layer, &doc, true
	}
	return k8sPatchLayer{}, nil, false
}

// anyNode reports whether is holds for n or a node under it. It reads each node once and follows no alias, since what
// an alias names is in the same document.
func anyNode(n *yaml.Node, is func(*yaml.Node) bool) bool {
	return is(n) || slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return anyNode(c, is) })
}

// namesDirective reports whether n may be the key of a directive, however it is written.
func namesDirective(n *yaml.Node) bool { return n.Value == "$patch" || n.ShortTag() == "!!binary" }

// bringsSchema reports whether a mapping has a list or mapping with a comment that holds a JSON object, which
// kustomize reads as the schema of that field. The comment of a scalar, where other tools keep markers, changes no
// list.
func bringsSchema(n *yaml.Node) bool {
	object := func(comment string) bool {
		return strings.HasPrefix(strings.TrimSpace(strings.TrimLeft(comment, "#")), "{")
	}
	for i := 0; n.Kind == yaml.MappingNode && i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if value.Kind != yaml.ScalarNode && (object(key.HeadComment) || object(key.LineComment) || object(value.LineComment)) {
			return true
		}
	}
	return false
}

// mergeEdits returns the labels and annotations a strategic-merge patch sets, and what else it may change besides the
// name and namespace it is matched by. A directive replaces or deletes instead of merging, so it may change both labels
// and annotations. So may anything when the steps ran out.
func mergeEdits(steps *nodeSteps, root *yaml.Node) (sets []k8sJSONOp, edits k8sEdits) {
	metadata := resolveAlias(mappingValue(steps, root, "metadata"))
	if metadata != nil && metadata.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(metadata.Content); i += 2 {
			switch key := metadata.Content[i].Value; key {
			case "name", "namespace":
			case "labels", "annotations":
				pairs := resolveAlias(metadata.Content[i+1])
				if pairs == nil || pairs.Kind != yaml.MappingNode {
					edits.add([]string{"metadata", key})
					continue
				}
				for k := 0; k+1 < len(pairs.Content); k += 2 {
					name := pairs.Content[k]
					op := k8sJSONOp{path: []string{"metadata", key, name.Value}, value: pairs.Content[k+1]}
					if name.Kind == yaml.ScalarNode && !isMergeKey(name) && name.Value != "$patch" && op.setsIdentity() {
						sets = append(sets, op)
					} else {
						edits.add(op.path)
					}
				}
			default:
				edits.labels, edits.annotations = true, true
			}
		}
	}
	if mappingValue(steps, root, "$patch") != nil || steps.spent() {
		edits.labels, edits.annotations = true, true
	}
	return sets, edits
}

// insertsItem reports whether the op writes to a position in a list, where add moves the others and replaces none.
func (op k8sJSONOp) insertsItem() bool {
	if len(op.path) == 0 {
		return false
	}
	last := op.path[len(op.path)-1]
	return last == "-" || last != "" && strings.Trim(last, "0123456789") == ""
}

func splitPointer(p string) []string {
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return nil
	}
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
	}
	return parts
}

func hasPattern(name string) bool {
	return strings.ContainsAny(name, "*?[]()|^$+\\")
}

// resolveRef joins a reference to its kustomization directory and refuses one that leaves root, by its
// path or through a symlink.
func resolveRef(root, dir, ref string) (string, bool) {
	abs := ref
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(dir, ref)
	}
	if !within(root, abs) {
		return abs, false
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return abs, false
	}
	realAbs, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs, true // a missing target is skipped by the caller's read, never followed elsewhere
	}
	return abs, within(realRoot, realAbs)
}

// declarationsIn decodes every manifest document in one resource file. complete is false when the file may
// declare a resource that is not returned.
func declarationsIn(ctx context.Context, root, abs string) (out []*k8sAttrResource, complete bool) {
	body, err := os.ReadFile(abs)
	if err != nil || len(body) == 0 || int64(len(body)) > maxFileBytes || isBinary(body) || tooDeepYAML(body) {
		return nil, false // an unreadable file contributes no origin, never a wrong one
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return nil, false
	}
	relSlash := filepath.ToSlash(rel)
	complete = true
	steps := newNodeSteps(ctx, len(body))
	dec := yaml.NewDecoder(bytes.NewReader(body))
	for {
		if ctx.Err() != nil {
			return out, false
		}
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			return out, complete && errors.Is(err, io.EOF)
		}
		ownSchema := anyNode(&node, bringsSchema)
		// kustomize replaces a List with its items, so each item is a resource of its own.
		objects, _, readAll := k8sObjectNodes(steps, &node)
		complete = complete && readAll
		for _, object := range objects {
			rootMap := object.node
			if rootMap.Kind == yaml.DocumentNode && len(rootMap.Content) == 1 {
				rootMap = rootMap.Content[0]
			}
			if isNullNode(rootMap) {
				continue // a document that holds only comments
			}
			// Only the identity is decoded, so a custom resource whose spec does not fit the rules' shape is
			// still known to exist.
			var id struct {
				APIVersion string `yaml:"apiVersion"`
				Kind       string `yaml:"kind"`
				Metadata   struct {
					Name        string            `yaml:"name"`
					Namespace   string            `yaml:"namespace"`
					Labels      map[string]string `yaml:"labels"`
					Annotations map[string]string `yaml:"annotations"`
				} `yaml:"metadata"`
			}
			steps.start(rootMap, object.repeated)
			if steps.decode(rootMap, &id) != nil || id.Kind == "" || id.Metadata.Name == "" {
				complete = false
				continue
			}
			namespace := k8sNamespace(id.Metadata.Namespace)
			out = append(out, &k8sAttrResource{
				key: id.Kind + "\x00" + namespace + "\x00" + id.Metadata.Name, kind: id.Kind,
				decl:       k8sDecl{file: relSlash, node: rootMap, kindLine: max(firstKeyLine(steps, rootMap, "kind"), 1)},
				apiVersion: id.APIVersion, declaredName: id.Metadata.Name, declaredNamespace: namespace,
				labels: id.Metadata.Labels, annotations: id.Metadata.Annotations, ownSchema: ownSchema,
			})
		}
	}
}

// clusterScopedKinds lists the built-in kinds a kustomization `namespace:` does not touch.
var clusterScopedKinds = map[string]bool{
	"Namespace": true, "ClusterRole": true, "ClusterRoleBinding": true, "CustomResourceDefinition": true,
	"PersistentVolume": true, "StorageClass": true, "PriorityClass": true, "IngressClass": true,
	"MutatingWebhookConfiguration": true, "ValidatingWebhookConfiguration": true, "APIService": true,
	"RuntimeClass": true, "PodSecurityPolicy": true, "CSIDriver": true, "VolumeAttachment": true,
}

// k8sPodSchemas lists built-in workload kinds whose pod-spec lists kustomize merges by name.
var k8sPodSchemas = map[string][]string{
	"v1":       {"Pod", "PodTemplate", "ReplicationController"},
	"batch/v1": {"Job", "CronJob"},
	"apps/v1":  {"Deployment", "DaemonSet", "ReplicaSet", "StatefulSet"},
}

// rename applies one level's namespace and name affixes, which kustomize applies after that level's patches, so
// patches at a level match the names the resources had before it. Each change leaves an earlier key.
func (r *k8sAttrResource) rename(namespace, prefix, suffix string) {
	kind, ns, name := splitDocKey(r.key)
	change := func() { r.rekey(ns, name) }
	if namespace != "" && !clusterScopedKinds[kind] {
		newNS := k8sNamespace(namespace)
		if ns != "default" || newNS != "default" {
			r.nsOverwritten = true
		}
		ns = newNS
		change()
	}
	if kind != "Namespace" {
		name = prefix + name
		change()
		name += suffix
		change()
	}
}

// origin resolves a rendered document to its declaring file and line, for facts that are about the
// resource as a whole (workload and binding facts).
func (a *kustomizeAttribution) origin() k8sOrigin {
	if a == nil || len(a.byKey) == 0 {
		return nil
	}
	return func(doc k8sDoc) (string, int) {
		r := a.byKey[k8sDocKey(doc)]
		if r == nil {
			return "", 0
		}
		return r.decl.file, r.decl.kindLine
	}
}

// resolveField returns the file, line and attribution for one finding on a rendered document. renderLine is
// the line the rule computed inside the render stream; aggRel is the kustomization path a document no file
// declares is reported against.
func (a *kustomizeAttribution) resolveField(ctx context.Context, aggRel string) k8sFieldOrigin {
	steps := newLocateSteps(ctx)
	// Findings of one document arrive together, so the re-run results are kept for the current document only.
	var runsDoc *yaml.Node
	var runs map[string]map[string]bool
	var resets map[string]bool // by block, as many findings of a document are about the same one
	firedWithBase := func(rootMap *yaml.Node, block []pathSeg, baseBlock *yaml.Node) (map[string]bool, bool) {
		key := fmt.Sprint(block)
		if fired, ok := runs[key]; ok {
			return fired, fired != nil
		}
		if len(runs) >= maxBlockReRuns {
			return nil, false
		}
		a.reRuns++
		fired, _ := firedWithBlock(steps, rootMap, block, baseBlock)
		runs[key] = fired // nil when the copy failed, so it is not retried
		return fired, fired != nil
	}
	var items *k8sListItems // of the current document
	mayReset := func(r *k8sAttrResource, path []pathSeg) bool {
		key := fmt.Sprint(path)
		reset, known := resets[key]
		if !known {
			reset = r.mayReset(items, path)
			resets[key] = reset
		}
		return reset
	}
	locate := func(r *k8sAttrResource, doc k8sDoc, docNode *yaml.Node, renderLine int, rule, resourceName string) (string, int, string) {
		resource := func() (string, int, string) { return r.decl.file, r.decl.kindLine, ports.MisconfigLocationResource }
		rootMap := docNode
		if rootMap != nil && rootMap.Kind == yaml.DocumentNode && len(rootMap.Content) == 1 {
			rootMap = rootMap.Content[0]
		}
		path, leaf, found := pathAtLine(steps, rootMap, renderLine, itemKeyRules[rule])
		if !found || len(path) == 0 || (len(path) == 1 && !path[0].item && (path[0].key == "kind" || path[0].key == "apiVersion")) {
			return resource()
		}
		// The first verbs key can belong to a rule that did not cause the finding.
		if rule == "kubernetes-rbac-escalation-verbs" {
			items := sequenceItems(mappingValue(steps, rootMap, "rules"))
			if len(path) != 3 || path[0].key != "rules" || !path[1].item || path[2].key != "verbs" ||
				len(items) != len(doc.Rules) || path[1].index >= len(doc.Rules) ||
				!rbacHasEscalationVerb(doc.Rules[path[1].index:path[1].index+1]) {
				return resource()
			}
		}
		if r.dup || r.unsure {
			return resource()
		}
		if items == nil || items.r != r || items.render != rootMap {
			items = &k8sListItems{steps: steps, r: r, render: rootMap, ownSchema: a.ownSchema, kindChanged: a.kindChanged,
				changes: map[string]k8sListHistory{}, names: map[string]bool{}}
		}
		// The last pinned patch after the given one that sets the field.
		byPatch := func(after int) (string, int, string, bool) {
			for p := r.patches; p != nil && p.order > after; p = p.before {
				line, val, ok := p.locate(items, path)
				if !ok {
					continue
				}
				file, location := p.file, ports.MisconfigLocationField
				switch {
				case line == 0 || !sameScalar(val, leaf): // an ancestor omitted the child, or a transformer changed the value
					file, line, location = resource()
				case p.lineless:
					line, location = max(p.entryLine, 1), ports.MisconfigLocationPatch
				default:
					line += p.lineOffset
				}
				return file, line, location, true
			}
			return "", 0, "", false
		}
		baseLine, baseVal, inBase := items.inBase(path)
		if len(path) == 1 && !path[0].item && path[0].key == "metadata" {
			// Only the rule about a missing namespace reports metadata as a whole. A plain merge patch repeats
			// metadata to name what it changes and cannot set or remove the namespace, while a JSON 6902 patch can.
			return a.locateDefaultNamespace(steps, r, baseLine, inBase, resource)
		}
		// A finding on a container or its resources block is about a key that is missing there. A merge patch repeats
		// them to merge into what it changes, so it does not cause the finding when the base lacks the key as well,
		// which is looked at below. After a change of a kind the document may be another resource, and after a patch
		// that takes a block away the block may be the one of a later patch.
		c := containerEntry(path)
		containerBlock := len(c) > 0 && (len(c) == len(path) || len(path) == len(c)+1 && !path[len(c)].item && path[len(c)].key == "resources")
		lacksKey := inBase && !a.kindChanged && containerBlock && slices.Contains(k8sPodSchemas[r.apiVersion], r.kind) && !a.ownSchema &&
			!mayReset(r, path)
		for p := r.unpinned; p != nil; p = p.before {
			if lacksKey && p.smp != nil {
				continue
			}
			if _, _, touches := p.locate(items, path); touches {
				if leaf.Kind == yaml.ScalarNode && patchAuthors(path) {
					if file, line, location, ok := byPatch(p.order); ok {
						return file, line, location
					}
				}
				return resource()
			}
		}
		// A mapping or list the base declared can also receive keys or items from a patch. The base keeps the
		// finding when the rule still fires with the block as the base wrote it: a rule about a key the block
		// lacks, or a value the base set. Otherwise the one patch that wrote into the block caused it.
		block, sources := path, [][]pathSeg{path}
		if c := containerEntry(path); c != nil && rule == "kubernetes-secret-env-var" {
			// The rule reports env, but a Secret reaches the environment through env or envFrom.
			block, sources = c, [][]pathSeg{childPath(c, "env"), childPath(c, "envFrom")}
		}
		blockLine, baseBlock, blockInBase := items.inBase(block)
		if _, rendered, ok := locatePath(steps, rootMap, block, 0); ok && blockInBase && rendered.Kind != yaml.ScalarNode {
			if !inBase {
				baseLine = blockLine
			}
			var writers []*k8sPatchLayer
			var lines []int
			for p := r.patches; p != nil; p = p.before {
				found := false
				for _, src := range sources {
					if line, ok := p.touch(items, src); ok {
						writers, lines, found = append(writers, p.k8sPatchLayer), append(lines, line), true
						break
					}
				}
				if found {
					continue
				}
				for _, src := range sources {
					if line, ok := p.touchRemove(items, src); ok {
						writers, lines = append(writers, p.k8sPatchLayer), append(lines, line)
						break
					}
				}
			}
			unpinned := false
			for p := r.unpinned; p != nil; p = p.before {
				for _, src := range sources {
					if _, ok := p.touch(items, src); ok {
						unpinned = true
					} else if _, ok := p.touchRemove(items, src); ok {
						unpinned = true
					}
				}
			}
			if len(writers) == 0 && !unpinned {
				return r.decl.file, baseLine, ports.MisconfigLocationField
			}
			fired, ok := firedWithBase(rootMap, block, baseBlock)
			if !ok {
				return resource()
			}
			if fired[rule+"\x00"+resourceName] {
				for _, p := range writers {
					if !p.deduced || lacksKey {
						continue
					}
					if _, _, writes := p.locate(items, path); writes { // it may replace a list that alone causes the finding too
						return resource()
					}
				}
				return r.decl.file, baseLine, ports.MisconfigLocationField
			}
			if len(writers) != 1 || unpinned || lines[0] == 0 {
				return resource()
			}
			if p := writers[0]; p.lineless {
				return p.file, max(p.entryLine, 1), ports.MisconfigLocationPatch
			}
			return writers[0].file, lines[0] + writers[0].lineOffset, ports.MisconfigLocationField
		}
		if !patchAuthors(path) {
			if inBase && sameScalar(baseVal, leaf) {
				return r.decl.file, baseLine, ports.MisconfigLocationField
			}
			return resource()
		}
		if file, line, location, ok := byPatch(0); ok {
			return file, line, location
		}
		if !inBase || !sameScalar(baseVal, leaf) {
			return resource()
		}
		return r.decl.file, baseLine, ports.MisconfigLocationField
	}
	return func(doc k8sDoc, docNode *yaml.Node, renderLine int, rule, resourceName string) (string, int, string) {
		r := a.byKey[k8sDocKey(doc)]
		if r == nil {
			return aggRel, 1, ports.MisconfigLocationRender
		}
		if runsDoc != docNode {
			runsDoc, runs, resets = docNode, map[string]map[string]bool{}, map[string]bool{}
			steps.start(docNode, true)
		}
		file, line, location := locate(r, doc, docNode, renderLine, rule, resourceName)
		if steps.spent() {
			return r.decl.file, r.decl.kindLine, ports.MisconfigLocationResource
		}
		return file, line, location
	}
}

// patchAuthors reports whether a patch that contains path can be the author of it. A strategic-merge patch
// repeats the resource's identity (apiVersion, kind, metadata.name, metadata.namespace) and each list item's
// `name` only to select what it merges into, so those keys always belong to the declaration.
func patchAuthors(path []pathSeg) bool {
	if len(path) == 0 {
		return false
	}
	first := path[0]
	if !first.item && (first.key == "apiVersion" || first.key == "kind") {
		return false
	}
	if !first.item && first.key == "metadata" && (len(path) == 1 || (len(path) == 2 && (path[1].key == "name" || path[1].key == "namespace"))) {
		return false
	}
	last := path[len(path)-1]
	if len(path) >= 2 && !last.item && last.key == "name" && path[len(path)-2].item {
		return false
	}
	return true
}

// sameScalar reports whether two value nodes agree. Only scalars are compared: a mapping or sequence at the
// path is a container whose children are judged on their own lines.
func sameScalar(a, b *yaml.Node) bool {
	if a == nil || b == nil || a.Kind != yaml.ScalarNode || b.Kind != yaml.ScalarNode {
		return true
	}
	return a.Value == b.Value
}

// touch reports whether a patch layer writes at path or anywhere beneath it, and the line that does. A JSON
// 6902 operation that adds into a block touches the block even though its pointer is longer.
func (p *k8sPatchLayer) touch(items *k8sListItems, path []pathSeg) (int, bool) {
	if line, _, ok := p.locate(items, path); ok {
		return line, true
	}
	return p.touchOps(items, path, false)
}

// touchRemove reports whether a JSON 6902 remove operation deletes a field beneath path, and the line that does.
func (p *k8sPatchLayer) touchRemove(items *k8sListItems, path []pathSeg) (int, bool) {
	return p.touchOps(items, path, true)
}

func (p *k8sPatchLayer) touchOps(items *k8sListItems, path []pathSeg, remove bool) (int, bool) {
	for i := len(p.ops) - 1; i >= 0; i-- {
		op := p.ops[i]
		if !items.steps.take(1) {
			return 0, false
		}
		if len(op.path) <= len(path) || (op.verb == "remove") != remove {
			continue
		}
		matched := true
		for j := range path {
			if !items.pointsAt(op, p.order, i, j, path) {
				matched = false
				break
			}
		}
		if matched {
			return op.line, true
		}
	}
	return 0, false
}

// firedWithBlock returns the rule and resource pairs ("rule\x00resource") that fire on the rendered document when
// the block at path holds value, the block as the base declared it. It works on a copy of the document and
// reports false when the copy cannot be made or decoded.
func firedWithBlock(steps *nodeSteps, root *yaml.Node, path []pathSeg, value *yaml.Node) (map[string]bool, bool) {
	body, err := yaml.Marshal(root)
	if err != nil {
		return nil, false
	}
	var cp yaml.Node
	if yaml.Unmarshal(body, &cp) != nil || len(cp.Content) != 1 {
		return nil, false
	}
	_, at, ok := locatePath(steps, cp.Content[0], path, 0)
	if !ok || at == nil {
		return nil, false
	}
	*at = *value
	var doc k8sDoc
	if steps.decode(&cp, &doc) != nil {
		return nil, false
	}
	fired := map[string]bool{}
	for _, f := range checkK8sDoc(steps, "", doc, &cp) {
		fired[f.RuleID+"\x00"+f.Resource] = true
	}
	return fired, true
}

// containerEntry returns the path to the container list entry that path lies in, or nil.
func containerEntry(path []pathSeg) []pathSeg {
	for i := len(path) - 1; i > 0; i-- {
		if k := path[i-1].key; path[i].item && (k == "containers" || k == "initContainers" || k == "ephemeralContainers") {
			return path[:i+1]
		}
	}
	return nil
}

// mayReset reports whether a patch of the resource may take away the block at path, or something in it, so that what
// the declaration says there no longer counts. It looks only when a patch is not certain, as only then it matters.
func (r *k8sAttrResource) mayReset(items *k8sListItems, path []pathSeg) bool {
	steps := items.steps
	uncertain := r.unpinned != nil
	for p := r.patches; p != nil && !uncertain; p = p.before {
		uncertain = p.deduced
	}
	if !uncertain {
		return false
	}
	if c := containerEntry(path); c != nil { // of two containers with one name, kustomize may merge into either
		last := len(c) - 1
		same := 0
		if _, list, _ := locatePath(steps, r.decl.node, c[:last], 0); resolveAlias(list) != nil {
			for _, item := range resolveAlias(list).Content {
				name := listItemName(steps, item, false)
				if steps.spent() {
					return true
				}
				if name != "" && name == c[last].name {
					same++
				}
			}
		}
		if same != 1 {
			return true
		}
	}
	for _, list := range []*k8sPatchList{r.patches, r.unpinned} {
		for p := list; p != nil; p = p.before {
			if p.directive || p.resets(items, path) {
				return true
			}
		}
	}
	return false
}

func (p *k8sPatchLayer) resets(items *k8sListItems, path []pathSeg) bool {
	steps := items.steps
	if p.smp != nil {
		for i := 1; i <= len(path); i++ {
			_, value, ok := locatePath(steps, p.smp, path[:i], 0)
			if !ok {
				return steps.spent()
			}
			if i == len(path) || isNullNode(value) {
				return holdsNull(steps, value, 0)
			}
		}
	}
	for _, cut := range p.cuts {
		if !steps.take(1) {
			return true
		}
		named := len(cut.path) == len(path)+1 && cut.path[len(path)] == "name"
		if len(cut.path) > len(path) && !cut.inside && !named {
			continue
		}
		matched := true
		for i := 0; i < min(len(cut.path), len(path)) && matched; i++ {
			matched = path[i].item || path[i].key == cut.path[i] // an earlier op may have moved the items of a list
		}
		if matched {
			return true
		}
	}
	_, _, writes := p.locate(items, path)
	return p.smp == nil && writes
}

// holdsNull reports whether n is or holds a null, with which a merge patch deletes a key.
func holdsNull(steps *nodeSteps, n *yaml.Node, depth int) bool {
	n = resolveAlias(n)
	if n == nil || isNullNode(n) || depth > maxLocatorDepth || !steps.take(1) {
		return true
	}
	return slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return holdsNull(steps, c, depth+1) })
}

func childPath(p []pathSeg, key string) []pathSeg {
	return append(append([]pathSeg(nil), p...), pathSeg{key: key})
}

// locate finds the path inside one patch layer and returns the line of the key or item that sets it.
func (p *k8sPatchLayer) locate(items *k8sListItems, path []pathSeg) (int, *yaml.Node, bool) {
	steps := items.steps
	if p.smp != nil {
		if !items.held(path, 0, p.order, 0) {
			return 0, nil, false
		}
		return locatePath(steps, p.smp, path, 0)
	}
	for i := len(p.ops) - 1; i >= 0; i-- {
		op := p.ops[i]
		if !steps.take(1) {
			return 0, nil, false
		}
		if len(op.path) > len(path) || op.verb == "remove" {
			continue
		}
		matched := true
		for j := range op.path {
			if !items.pointsAt(op, p.order, i, j, path) {
				matched = false
				break
			}
		}
		if !matched || !items.held(path, len(op.path), p.order, i) {
			continue
		}
		if op.value == nil {
			return op.line, nil, true
		}
		rest := path[len(op.path):]
		val := resolveAlias(op.value)
		if len(rest) == 0 {
			return op.value.Line, val, true
		}
		if line, child, ok := locatePath(steps, val, rest, 0); ok {
			return line, child, true
		}
		return 0, nil, true // the operation wrote an ancestor without setting this child
	}
	return 0, nil, false
}

// locateDefaultNamespace attributes kubernetes-default-namespace (reported on metadata) to the last JSON 6902 patch
// that set or removed metadata.namespace after any kustomization namespace change, or to the declaration when it
// originally lacked a non-default namespace and no later level overwrote it.
func (a *kustomizeAttribution) locateDefaultNamespace(steps *nodeSteps, r *k8sAttrResource, baseLine int, inBase bool, resource func() (string, int, string)) (string, int, string) {
	var best *k8sPatchLayer
	var bestPinned bool
	var bestLine int
	consider := func(list *k8sPatchList, pinned bool) {
		for p := list; p != nil && p.order > r.nsSetOrder; p = p.before {
			if best != nil && p.order <= best.order {
				continue
			}
			line, touches := p.namespaceEffect(steps, !pinned && a.kindChanged)
			if !touches {
				continue
			}
			best, bestPinned, bestLine = p.k8sPatchLayer, pinned, line
		}
	}
	consider(r.patches, true)
	consider(r.unpinned, false)
	if best != nil {
		if !bestPinned || bestLine == 0 {
			return resource()
		}
		if best.lineless {
			return best.file, max(best.entryLine, 1), ports.MisconfigLocationPatch
		}
		return best.file, bestLine + best.lineOffset, ports.MisconfigLocationField
	}
	if inBase && r.declaredNamespace == "default" && !r.nsOverwritten {
		return r.decl.file, baseLine, ports.MisconfigLocationField
	}
	return resource()
}

// namespaceEffect reports whether p may set or remove metadata.namespace, and the line that causes a default
// namespace (0 when the effect is ambiguous or sets a non-default namespace).
func (p *k8sPatchLayer) namespaceEffect(steps *nodeSteps, anyMeta bool) (int, bool) {
	if p.smp != nil {
		if p.directive {
			return 0, true
		}
		if meta := mappingValue(steps, p.smp, "metadata"); meta != nil {
			if anyMeta {
				return 0, true
			}
			resolved := resolveAlias(meta)
			if resolved == nil || isNullNode(resolved) || resolved.Kind != yaml.MappingNode {
				return 0, true
			}
			if ns := mappingValue(steps, resolved, "namespace"); ns != nil && isNullNode(resolveAlias(ns)) {
				return 0, true
			}
		}
		return 0, false
	}
	if p.directive {
		return 0, true
	}
	isDefaultVal := func(n *yaml.Node) bool {
		n = resolveAlias(n)
		return n != nil && (isNullNode(n) || n.Kind == yaml.ScalarNode && (n.Value == "" || n.Value == "default"))
	}
	for i := len(p.ops) - 1; i >= 0; i-- {
		op := p.ops[i]
		if !steps.take(1) {
			return 0, true
		}
		if op.verb == "move" {
			for _, from := range op.from {
				if len(from) == 0 || len(from) == 1 && from[0] == "metadata" || len(from) == 2 && from[0] == "metadata" && from[1] == "namespace" {
					return op.line, true
				}
			}
		}
		if len(op.path) > 2 || len(op.path) >= 1 && op.path[0] != "metadata" || len(op.path) == 2 && op.path[1] != "namespace" {
			continue
		}
		switch op.verb {
		case "remove", "copy", "move":
			return op.line, true
		case "add", "replace":
			if len(op.path) == 2 {
				if isDefaultVal(op.value) && op.value != nil {
					return op.value.Line, true
				}
				return 0, true
			}
			val := resolveAlias(op.value)
			if val == nil || val.Kind != yaml.MappingNode {
				return 0, true
			}
			rest := []pathSeg{{key: "namespace"}}
			if len(op.path) == 0 {
				rest = []pathSeg{{key: "metadata"}, {key: "namespace"}}
			}
			if line, child, ok := locatePath(steps, val, rest, 0); ok {
				if isDefaultVal(child) {
					return line, true
				}
				return 0, true
			}
			return op.value.Line, true // replaced metadata without a namespace key
		default:
			return 0, true
		}
	}
	return 0, false
}

func scalarChild(m *yaml.Node, key string) string {
	if m == nil || m.Kind != yaml.MappingNode {
		return ""
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key && m.Content[i+1].Kind == yaml.ScalarNode {
			return m.Content[i+1].Value
		}
	}
	return ""
}

// locatePath walks a mapping along path and returns the line of the final key (or item) and its value.
func locatePath(steps *nodeSteps, n *yaml.Node, path []pathSeg, depth int) (int, *yaml.Node, bool) {
	n = resolveAlias(n)
	if n == nil || depth > maxLocatorDepth || !steps.take(1) {
		return 0, nil, false
	}
	if len(path) < 1 {
		return n.Line, n, true
	}
	seg := path[0]
	if seg.item {
		if n.Kind != yaml.SequenceNode {
			return 0, nil, false
		}
		var item *yaml.Node
		if seg.name != "" {
			for _, c := range n.Content {
				c = resolveAlias(c)
				if c == nil {
					return 0, nil, false
				}
				if !steps.take(1 + len(c.Content)) {
					return 0, nil, false
				}
				if scalarChild(c, "name") == seg.name {
					item = c
					break
				}
			}
		} else if seg.index >= 0 && seg.index < len(n.Content) {
			item = n.Content[seg.index]
		}
		if item == nil {
			return 0, nil, false
		}
		if len(path) == 1 {
			return item.Line, item, true
		}
		return locatePath(steps, item, path[1:], depth+1)
	}
	if n.Kind != yaml.MappingNode {
		return 0, nil, false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if !steps.take(1) {
			return 0, nil, false
		}
		if n.Content[i].Value != seg.key {
			continue
		}
		if len(path) == 1 {
			return n.Content[i].Line, n.Content[i+1], true
		}
		return locatePath(steps, n.Content[i+1], path[1:], depth+1)
	}
	return 0, nil, false
}

// itemKeyRules names the rules that report a PRESENT key directly under a container entry. `kustomize
// build` sorts keys, so such a key (image, env) often opens the entry and shares its line with the entry
// itself, which is where a rule about the container as a whole, or about a key it lacks, is placed. Only
// these rules read that shared line as the key; every other rule reads it as the entry.
var itemKeyRules = map[string][]string{
	"kubernetes-image-no-digest":          {"image"},
	"kubernetes-image-no-tag":             {"image"},
	"kubernetes-image-pull-policy-cached": {"image"},
	"kubernetes-secret-in-env":            {"env"},
	"kubernetes-secret-env-var":           {"env", "envFrom"}, // a Secret reaches the environment through either
}

// pathAtLine returns the path to the key (or sequence item) that starts on line inside a document, and the
// value at that path. Block-style output puts one key per line, so the line identifies one path, except the
// line that opens a list entry: it holds the entry and its first key. That line is the entry unless
// itemKeys names the first key.
func pathAtLine(steps *nodeSteps, n *yaml.Node, line int, itemKeys []string) ([]pathSeg, *yaml.Node, bool) {
	var walk func(n *yaml.Node, prefix []pathSeg, depth int) ([]pathSeg, *yaml.Node, bool)
	walk = func(n *yaml.Node, prefix []pathSeg, depth int) ([]pathSeg, *yaml.Node, bool) {
		// Each node copies the path that leads to it.
		if n == nil || depth > maxLocatorDepth || !steps.take(1+len(prefix)) {
			return nil, nil, false
		}
		switch n.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				p := append(append([]pathSeg(nil), prefix...), pathSeg{key: k.Value})
				if k.Line == line {
					return p, v, true
				}
				if i+2 < len(n.Content) && n.Content[i+2].Line < line {
					continue // the next key is above the line too, so nothing under this one is on it
				}
				if got, val, ok := walk(v, p, depth+1); ok {
					return got, val, true
				}
			}
		case yaml.SequenceNode:
			for idx, c := range n.Content {
				if !steps.take(1 + len(c.Content)) {
					return nil, nil, false
				}
				p := append(append([]pathSeg(nil), prefix...), pathSeg{item: true, index: idx, name: scalarChild(c, "name")})
				if c.Line == line && (c.Kind != yaml.MappingNode || len(c.Content) == 0 || !slices.Contains(itemKeys, c.Content[0].Value)) {
					return p, c, true
				}
				if idx+1 < len(n.Content) && n.Content[idx+1].Line < line {
					continue
				}
				if got, val, ok := walk(c, p, depth+1); ok {
					return got, val, true
				}
			}
		}
		return nil, nil, false
	}
	return walk(n, nil, 0)
}
