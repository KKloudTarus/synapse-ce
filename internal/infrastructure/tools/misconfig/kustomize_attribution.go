package misconfig

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	lineOffset int  // added to node lines when the patch is inline text inside the kustomization file
	entryLine  int  // the kustomization line that holds an inline patch whose own lines are not recoverable
	lineless   bool // an inline patch in a folded scalar: the file is known, the line inside it is not
	// editsMetadata marks a patch that may change labels or annotations, which later targets can select on.
	editsMetadata bool
}

type k8sJSONOp struct {
	path  []string
	value *yaml.Node
	line  int
}

type k8sAttrResource struct {
	key     string
	kind    string
	decl    k8sDecl
	patches []k8sPatchLayer
	dup     bool // two files declare the same key: neither is a trustworthy origin

	// What a patch target can select on besides kind and the current name and namespace in key.
	apiVersion                      string
	declaredName, declaredNamespace string
	labels, annotations             map[string]string
	metadataChanged                 bool // something may have changed labels or annotations since the declaration
}

// kustomizeAttribution resolves rendered documents and their fields back to authored files.
type kustomizeAttribution struct {
	byKey     map[string]*k8sAttrResource
	ambiguous []k8sAmbiguousPatch
	reRuns    int // documents re-evaluated with a base block, over the whole render; read by tests
}

type k8sAmbiguousPatch struct {
	kind   string      // the kind a patch without a target names, "" when it names none
	target *attrTarget // the target, when there is one
	layer  k8sPatchLayer
}

func (p k8sAmbiguousPatch) reaches(kind string) bool {
	if p.target != nil {
		return p.target.reachesKind(kind)
	}
	return p.kind == "" || p.kind == kind
}

// attrKustomization is the subset of a kustomization file attribution reads. It is separate from
// kustomizeDoc on purpose: the raw-scan coverage logic must keep reading exactly what it reads today.
type attrKustomization struct {
	Kind                  string            `yaml:"kind"`
	Resources             []string          `yaml:"resources"`
	Bases                 []string          `yaml:"bases"`
	Components            []string          `yaml:"components"`
	PatchesStrategicMerge []string          `yaml:"patchesStrategicMerge"`
	PatchesJSON6902       []attrPatchTarget `yaml:"patchesJson6902"`
	Patches               []attrPatchTarget `yaml:"patches"`
	Namespace             string            `yaml:"namespace"`
	NamePrefix            string            `yaml:"namePrefix"`
	NameSuffix            string            `yaml:"nameSuffix"`

	// Only the presence of these is read. They add resources no file declares, or change labels and annotations.
	ConfigMapGenerator          []yaml.Node `yaml:"configMapGenerator"`
	SecretGenerator             []yaml.Node `yaml:"secretGenerator"`
	HelmCharts                  []yaml.Node `yaml:"helmCharts"`
	HelmChartInflationGenerator []yaml.Node `yaml:"helmChartInflationGenerator"`
	Generators                  []yaml.Node `yaml:"generators"`
	Labels                      []yaml.Node `yaml:"labels"`
	CommonLabels                yaml.Node   `yaml:"commonLabels"`
	CommonAnnotations           yaml.Node   `yaml:"commonAnnotations"`
	Transformers                []yaml.Node `yaml:"transformers"`
	Replacements                []yaml.Node `yaml:"replacements"`
}

// changesMetadata reports whether this level may change the labels or annotations of its resources.
func (kd attrKustomization) changesMetadata() bool {
	return len(kd.Labels) != 0 || !kd.CommonLabels.IsZero() || !kd.CommonAnnotations.IsZero() ||
		len(kd.Transformers) != 0 || len(kd.Replacements) != 0
}

type attrPatchTarget struct {
	Path   string        `yaml:"path"`
	Patch  string        `yaml:"patch"`
	Target *attrSelector `yaml:"target"`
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
func buildKustomizeAttribution(root, dir string) *kustomizeAttribution {
	a := &kustomizeAttribution{byKey: map[string]*k8sAttrResource{}}
	resources, _, ok := a.collect(root, dir, 0, map[string]bool{})
	if !ok {
		return nil
	}
	for _, r := range resources {
		if r.key == "" {
			continue
		}
		if prev, taken := a.byKey[r.key]; taken {
			prev.dup = true // first declaration is kept for the resource-level line, but no field resolves to it
			continue
		}
		a.byKey[r.key] = r
	}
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

// collect returns the resources of one level after its patches and name changes, and the kinds of the resources
// it holds that no file read here declares ("" when the kind is unknown too).
func (a *kustomizeAttribution) collect(root, dir string, depth int, visiting map[string]bool) (out []*k8sAttrResource, hidden []string, ok bool) {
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
	if yaml.Unmarshal(data, &knode) != nil || knode.Decode(&kd) != nil {
		return nil, nil, false
	}
	krel, err := filepath.Rel(root, kpath)
	if err != nil {
		return nil, nil, false
	}
	krelSlash := filepath.ToSlash(krel)

	refs := make([]string, 0, len(kd.Resources)+len(kd.Bases)+len(kd.Components))
	refs = append(append(append(refs, kd.Resources...), kd.Bases...), kd.Components...)
	for _, ref := range refs {
		abs, inside := resolveRef(root, dir, ref)
		if !inside {
			hidden = append(hidden, "")
			continue
		}
		info, statErr := os.Stat(abs)
		if statErr != nil {
			hidden = append(hidden, "")
			continue
		}
		if info.IsDir() {
			sub, subHidden, subOK := a.collect(root, abs, depth+1, visiting)
			if !subOK {
				subHidden = []string{""}
			}
			out, hidden = append(out, sub...), append(hidden, subHidden...)
			continue
		}
		declared, complete := declarationsIn(root, abs)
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
	// A component's patches also reach the resources of the kustomization that includes it.
	unseen := hidden
	if kd.Kind == "Component" {
		unseen = append(slices.Clone(hidden), "")
	}

	index := map[string][]*k8sAttrResource{}
	for _, r := range out {
		index[r.key] = append(index[r.key], r)
		// A component changes the resources of this level too, and what it changed is not tracked.
		r.metadataChanged = r.metadataChanged || len(kd.Components) != 0
	}
	apply := func(sel *attrSelector, layer k8sPatchLayer, smpTarget *k8sDoc) {
		if sel != nil {
			target, ok := newAttrTarget(*sel)
			if !ok {
				a.ambiguous = append(a.ambiguous, k8sAmbiguousPatch{layer: layer})
				return
			}
			selected := a.selectTargets(target, out, unseen)
			for _, r := range selected {
				r.patches = append(r.patches, layer)
				r.metadataChanged = r.metadataChanged || layer.editsMetadata
			}
			if len(selected) == 0 {
				a.ambiguous = append(a.ambiguous, k8sAmbiguousPatch{target: target, layer: layer})
			}
			return
		}
		kind, name, ns := "", "", ""
		if smpTarget != nil {
			kind, name, ns = smpTarget.Kind, smpTarget.Metadata.Name, smpTarget.Metadata.Namespace
		}
		if kind == "" || name == "" {
			a.ambiguous = append(a.ambiguous, k8sAmbiguousPatch{kind: kind, layer: layer})
			return
		}
		// The key a resource carries at this level already includes inner prefixes, which is the name a
		// patch at this level refers to.
		matched := false
		for _, r := range index[kind+"\x00"+k8sNamespace(ns)+"\x00"+name] {
			r.patches = append(r.patches, layer)
			r.metadataChanged = r.metadataChanged || layer.editsMetadata
			matched = true
		}
		if !matched && ns == "" {
			// A patch without a namespace matches the named resource in whatever namespace it has.
			for _, r := range out {
				if r.kind == kind && strings.HasSuffix(r.key, "\x00"+name) {
					r.patches = append(r.patches, layer)
					r.metadataChanged = r.metadataChanged || layer.editsMetadata
					matched = true
				}
			}
		}
		if !matched {
			// It targets a resource this level does not declare: a component's patch applies to its parent's
			// resources, and a remote base is not read. Whatever it reaches, its fields are not pinned.
			a.ambiguous = append(a.ambiguous, k8sAmbiguousPatch{kind: kind, layer: layer})
		}
	}

	for _, p := range kd.PatchesStrategicMerge {
		abs, inside := resolveRef(root, dir, p)
		if !inside {
			continue
		}
		for _, layer := range patchLayersInFile(root, abs) {
			apply(nil, layer.layer, layer.smpTarget)
		}
	}
	for i, p := range kd.Patches {
		a.addPatch(root, dir, krelSlash, inlinePatchValueNode(&knode, "patches", i), p, apply)
	}

	for _, r := range out {
		r.key = transformedKey(r, kd.Namespace, kd.NamePrefix, kd.NameSuffix)
		r.metadataChanged = r.metadataChanged || kd.changesMetadata()
	}
	// kustomize applies patchesJson6902 last, to the names the level has just given its resources.
	for i, p := range kd.PatchesJSON6902 {
		a.addPatch(root, dir, krelSlash, inlinePatchValueNode(&knode, "patchesJson6902", i), p, apply)
	}
	return out, hidden, true
}

func (a *kustomizeAttribution) addPatch(root, dir, krel string, entry *yaml.Node, p attrPatchTarget, apply func(*attrSelector, k8sPatchLayer, *k8sDoc)) {
	switch {
	case p.Path != "":
		abs, inside := resolveRef(root, dir, p.Path)
		if !inside {
			return
		}
		for _, layer := range patchLayersInFile(root, abs) {
			apply(p.Target, layer.layer, layer.smpTarget)
		}
	case p.Patch != "":
		layer, target, ok := parsePatchBody([]byte(p.Patch), krel)
		if !ok {
			return
		}
		if entry != nil && entry.Style == yaml.LiteralStyle {
			layer.lineOffset = entry.Line // a literal block starts on the line after its indicator
		} else {
			layer.lineless = true
			if entry != nil {
				layer.entryLine = entry.Line
			}
		}
		apply(p.Target, layer, target)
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

func patchLayersInFile(root, abs string) []parsedPatch {
	body, err := os.ReadFile(abs)
	if err != nil || len(body) == 0 || int64(len(body)) > maxFileBytes || isBinary(body) || tooDeepYAML(body) {
		return nil
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return nil
	}
	relSlash := filepath.ToSlash(rel)
	var out []parsedPatch
	dec := yaml.NewDecoder(bytes.NewReader(body))
	for {
		var node yaml.Node
		if dec.Decode(&node) != nil {
			break
		}
		layer, target, ok := patchFromNode(&node, relSlash)
		if ok {
			out = append(out, parsedPatch{layer: layer, smpTarget: target})
		}
	}
	return out
}

func parsePatchBody(body []byte, file string) (k8sPatchLayer, *k8sDoc, bool) {
	if len(body) == 0 || int64(len(body)) > maxFileBytes || tooDeepYAML(body) {
		return k8sPatchLayer{}, nil, false
	}
	var node yaml.Node
	if yaml.Unmarshal(body, &node) != nil {
		return k8sPatchLayer{}, nil, false
	}
	return patchFromNode(&node, file)
}

// patchFromNode reads one patch document: a JSON 6902 operation list or a strategic-merge mapping.
func patchFromNode(node *yaml.Node, file string) (k8sPatchLayer, *k8sDoc, bool) {
	root := node
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	switch root.Kind {
	case yaml.SequenceNode:
		var ops []k8sJSONOp
		editsMetadata := false
		for _, item := range root.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			op := k8sJSONOp{line: item.Line}
			verb := ""
			for i := 0; i+1 < len(item.Content); i += 2 {
				switch item.Content[i].Value {
				case "op":
					verb = item.Content[i+1].Value
				case "path":
					op.path = splitPointer(item.Content[i+1].Value)
					editsMetadata = editsMetadata || len(op.path) == 0 || op.path[0] == "metadata"
				case "from":
					from := splitPointer(item.Content[i+1].Value)
					editsMetadata = editsMetadata || len(from) == 0 || from[0] == "metadata"
				case "value":
					op.value = item.Content[i+1]
				}
			}
			if verb == "add" || verb == "replace" || verb == "copy" || verb == "move" {
				ops = append(ops, op)
			}
		}
		return k8sPatchLayer{file: file, ops: ops, editsMetadata: editsMetadata}, nil, true
	case yaml.MappingNode:
		var doc k8sDoc
		if root.Decode(&doc) != nil {
			return k8sPatchLayer{}, nil, false
		}
		return k8sPatchLayer{file: file, smp: root, editsMetadata: mergeEditsMetadata(root)}, &doc, true
	}
	return k8sPatchLayer{}, nil, false
}

// mergeEditsMetadata reports whether a strategic-merge patch carries more metadata than the name and namespace
// it is matched by, or a directive that replaces or deletes instead of merging.
func mergeEditsMetadata(root *yaml.Node) bool {
	if mappingValue(root, "$patch") != nil {
		return true
	}
	metadata := resolveAlias(mappingValue(root, "metadata"))
	if metadata == nil || metadata.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(metadata.Content); i += 2 {
		if key := metadata.Content[i].Value; key != "name" && key != "namespace" {
			return true
		}
	}
	return false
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
func declarationsIn(root, abs string) (out []*k8sAttrResource, complete bool) {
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
	dec := yaml.NewDecoder(bytes.NewReader(body))
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			return out, complete && errors.Is(err, io.EOF)
		}
		// kustomize replaces a List with its items, so each item is a resource of its own.
		objects, _, readAll := k8sObjectNodes(&node)
		complete = complete && readAll
		for _, object := range objects {
			rootMap := object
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
			if object.Decode(&id) != nil || id.Kind == "" || id.Metadata.Name == "" {
				complete = false
				continue
			}
			namespace := k8sNamespace(id.Metadata.Namespace)
			out = append(out, &k8sAttrResource{
				key: id.Kind + "\x00" + namespace + "\x00" + id.Metadata.Name, kind: id.Kind,
				decl:       k8sDecl{file: relSlash, node: rootMap, kindLine: max(firstKeyLine(object, "kind"), 1)},
				apiVersion: id.APIVersion, declaredName: id.Metadata.Name, declaredNamespace: namespace,
				labels: id.Metadata.Labels, annotations: id.Metadata.Annotations,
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

// transformedKey applies one level's namespace and name affixes, which kustomize applies after that level's
// patches, so patches at a level match the names the resources had before it.
func transformedKey(r *k8sAttrResource, namespace, prefix, suffix string) string {
	kind, ns, name := splitDocKey(r.key)
	if namespace != "" && !clusterScopedKinds[kind] {
		ns = k8sNamespace(namespace)
	}
	if kind != "Namespace" {
		name = prefix + name + suffix
	}
	return kind + "\x00" + ns + "\x00" + name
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
func (a *kustomizeAttribution) resolveField(aggRel string) k8sFieldOrigin {
	// Findings of one document arrive together, so the re-run results are kept for the current document only.
	var runsDoc *yaml.Node
	var runs map[string]map[string]bool
	firedWithBase := func(docNode, rootMap *yaml.Node, block []pathSeg, baseBlock *yaml.Node) (map[string]bool, bool) {
		if runsDoc != docNode {
			runsDoc, runs = docNode, map[string]map[string]bool{}
		}
		key := fmt.Sprint(block)
		if fired, ok := runs[key]; ok {
			return fired, fired != nil
		}
		if len(runs) >= maxBlockReRuns {
			return nil, false
		}
		a.reRuns++
		fired, _ := firedWithBlock(rootMap, block, baseBlock)
		runs[key] = fired // nil when the copy failed, so it is not retried
		return fired, fired != nil
	}
	return func(doc k8sDoc, docNode *yaml.Node, renderLine int, rule, resourceName string) (string, int, string) {
		r := a.byKey[k8sDocKey(doc)]
		if r == nil {
			return aggRel, 1, ports.MisconfigLocationRender
		}
		resource := func() (string, int, string) { return r.decl.file, r.decl.kindLine, ports.MisconfigLocationResource }
		rootMap := docNode
		if rootMap != nil && rootMap.Kind == yaml.DocumentNode && len(rootMap.Content) == 1 {
			rootMap = rootMap.Content[0]
		}
		path, leaf, found := pathAtLine(rootMap, renderLine, itemKeyRules[rule])
		if !found || len(path) == 0 || (len(path) == 1 && !path[0].item && (path[0].key == "kind" || path[0].key == "apiVersion")) {
			return resource()
		}
		if r.dup {
			return resource()
		}
		for _, amb := range a.ambiguous {
			if !amb.reaches(r.kind) {
				continue
			}
			if _, _, touches := amb.layer.locate(path); touches {
				return resource()
			}
		}
		baseLine, baseVal, inBase := locatePath(r.decl.node, path, 0)
		// A mapping or list the base declared can also receive keys or items from a patch. The base keeps the
		// finding when the rule still fires with the block as the base wrote it: a rule about a key the block
		// lacks, or a value the base set. Otherwise the one patch that wrote into the block caused it.
		block, sources := path, [][]pathSeg{path}
		if c := containerEntry(path); c != nil && rule == "kubernetes-secret-env-var" {
			// The rule reports env, but a Secret reaches the environment through env or envFrom.
			block, sources = c, [][]pathSeg{childPath(c, "env"), childPath(c, "envFrom")}
		}
		blockLine, baseBlock, blockInBase := locatePath(r.decl.node, block, 0)
		if _, rendered, ok := locatePath(rootMap, block, 0); ok && blockInBase && rendered.Kind != yaml.ScalarNode {
			if !inBase {
				baseLine = blockLine
			}
			var writers []k8sPatchLayer
			var lines []int
			for _, p := range r.patches {
				for _, src := range sources {
					if line, ok := p.touch(src); ok {
						writers, lines = append(writers, p), append(lines, line)
						break
					}
				}
			}
			unpinned := false
			for _, amb := range a.ambiguous {
				for _, src := range sources {
					if _, ok := amb.layer.touch(src); ok && amb.reaches(r.kind) {
						unpinned = true
					}
				}
			}
			if len(writers) == 0 && !unpinned {
				return r.decl.file, baseLine, ports.MisconfigLocationField
			}
			fired, ok := firedWithBase(docNode, rootMap, block, baseBlock)
			if !ok {
				return resource()
			}
			if fired[rule+"\x00"+resourceName] {
				return r.decl.file, baseLine, ports.MisconfigLocationField
			}
			if len(writers) != 1 || unpinned {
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
		for i := len(r.patches) - 1; i >= 0; i-- {
			p := r.patches[i]
			line, val, ok := p.locate(path)
			if !ok {
				continue
			}
			if !sameScalar(val, leaf) {
				return resource() // a transformer or generator changed the value after this patch
			}
			if p.lineless {
				return p.file, max(p.entryLine, 1), ports.MisconfigLocationPatch
			}
			return p.file, line + p.lineOffset, ports.MisconfigLocationField
		}
		if !inBase || !sameScalar(baseVal, leaf) {
			return resource()
		}
		return r.decl.file, baseLine, ports.MisconfigLocationField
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
func (p k8sPatchLayer) touch(path []pathSeg) (int, bool) {
	if line, _, ok := p.locate(path); ok {
		return line, true
	}
	for i := len(p.ops) - 1; i >= 0; i-- {
		op := p.ops[i]
		if len(op.path) <= len(path) {
			continue
		}
		matched := true
		for j := range path {
			if !pointerMatches(op.path[j], path[j], nil) {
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
func firedWithBlock(root *yaml.Node, path []pathSeg, value *yaml.Node) (map[string]bool, bool) {
	body, err := yaml.Marshal(root)
	if err != nil {
		return nil, false
	}
	var cp yaml.Node
	if yaml.Unmarshal(body, &cp) != nil || len(cp.Content) != 1 {
		return nil, false
	}
	_, at, ok := locatePath(cp.Content[0], path, 0)
	if !ok || at == nil {
		return nil, false
	}
	*at = *value
	var doc k8sDoc
	if cp.Decode(&doc) != nil {
		return nil, false
	}
	fired := map[string]bool{}
	for _, f := range checkK8sDoc("", doc, &cp) {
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

func childPath(p []pathSeg, key string) []pathSeg {
	return append(append([]pathSeg(nil), p...), pathSeg{key: key})
}

// locate finds the path inside one patch layer and returns the line of the key or item that sets it.
func (p k8sPatchLayer) locate(path []pathSeg) (int, *yaml.Node, bool) {
	if p.smp != nil {
		return locatePath(p.smp, path, 0)
	}
	for i := len(p.ops) - 1; i >= 0; i-- {
		op := p.ops[i]
		if len(op.path) > len(path) {
			continue
		}
		matched := true
		for j, seg := range op.path {
			if !pointerMatches(seg, path[j], op.value) {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		if op.value == nil {
			return op.line, nil, true
		}
		rest := path[len(op.path):]
		if len(rest) == 0 {
			return op.value.Line, op.value, true
		}
		if line, val, ok := locatePath(op.value, rest, 0); ok {
			return line, val, true
		}
		return op.value.Line, nil, true // the operation wrote this subtree; the exact child is not in its value
	}
	return 0, nil, false
}

func pointerMatches(seg string, ps pathSeg, value *yaml.Node) bool {
	if !ps.item {
		return seg == ps.key
	}
	if seg == "-" {
		// An append: the rendered index is unknown, so match only when the appended item names itself the
		// same way.
		if value == nil || value.Kind != yaml.MappingNode || ps.name == "" {
			return false
		}
		return scalarChild(value, "name") == ps.name
	}
	n, err := strconv.Atoi(seg)
	return err == nil && n == ps.index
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
func locatePath(n *yaml.Node, path []pathSeg, depth int) (int, *yaml.Node, bool) {
	if n == nil || depth > maxLocatorDepth {
		return 0, nil, false
	}
	if len(path) == 0 {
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
		return locatePath(item, path[1:], depth+1)
	}
	if n.Kind != yaml.MappingNode {
		return 0, nil, false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value != seg.key {
			continue
		}
		if len(path) == 1 {
			return n.Content[i].Line, n.Content[i+1], true
		}
		return locatePath(n.Content[i+1], path[1:], depth+1)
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
func pathAtLine(n *yaml.Node, line int, itemKeys []string) ([]pathSeg, *yaml.Node, bool) {
	var walk func(n *yaml.Node, prefix []pathSeg, depth int) ([]pathSeg, *yaml.Node, bool)
	walk = func(n *yaml.Node, prefix []pathSeg, depth int) ([]pathSeg, *yaml.Node, bool) {
		if n == nil || depth > maxLocatorDepth {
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
				if got, val, ok := walk(v, p, depth+1); ok {
					return got, val, true
				}
			}
		case yaml.SequenceNode:
			for idx, c := range n.Content {
				p := append(append([]pathSeg(nil), prefix...), pathSeg{item: true, index: idx, name: scalarChild(c, "name")})
				if c.Line == line && (c.Kind != yaml.MappingNode || len(c.Content) == 0 || !slices.Contains(itemKeys, c.Content[0].Value)) {
					return p, c, true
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
