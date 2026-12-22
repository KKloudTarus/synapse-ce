package misconfig

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// targetPod is a Pod with a line that a patch turns on: hostPID.
func targetPod(name, namespace, labels string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\n  namespace: " + namespace + "\n  labels: {" + labels + "}\n  annotations: {" + labels + "}\nspec:\n  hostPID: false\n  containers:\n    - name: c\n      image: c:1.0\n"
}

const targetPatch = "- op: replace\n  path: /spec/hostPID\n  value: true\n"

// patchedBy is a kustomization that applies pid.yaml to one target. A field of the target per argument.
func patchedBy(resources string, target ...string) string {
	return "resources: [" + resources + "]\npatches:\n  - path: pid.yaml\n    target:\n      " + strings.Join(target, "\n      ") + "\n"
}

// targetCases state, for each kustomization, the resources its patch really changes and where the finding on
// each must point. The renders are what the kustomize binary produces from the same files.
func targetCases() []targetCase {
	one := map[string]string{"pid.yaml": targetPatch, "a.yaml": targetPod("api", "prod", "app: api")}
	two := with(one, "b.yaml", targetPod("web", "prod", "app: web"))
	deployment := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\nspec:\n  template:\n    spec:\n      containers:\n        - name: c\n          image: c:1.0\n"
	otherGroup := strings.Replace(targetPod("web", "prod", ""), "apiVersion: v1", "apiVersion: example.com/v2", 1)
	plain := strings.Replace(targetPod("api", "", ""), "  namespace: \n", "", 1)
	const change = "pid.yaml:3 field"
	// A Pod that a patch changes, one that keeps its declaration, and a Service.
	beside := with(two, "b.yaml", strings.Replace(two["b.yaml"], "hostPID: false", "hostPID: true", 1), "s.yaml", service)
	named := patchedBy("a.yaml, b.yaml, s.yaml", "kind: Pod", "name: api")
	untouched := map[string]string{"api": change, "web": "b.yaml:9 field"}
	return []targetCase{
		{name: "kind alone", files: with(one, "kustomization.yaml", patchedBy("a.yaml", "kind: Pod")), want: map[string]string{"api": change}},
		{name: "kind and name", files: with(one, "kustomization.yaml", patchedBy("a.yaml", "kind: Pod", "name: api")), want: map[string]string{"api": change}},
		{name: "kind alone beside another kind", files: with(one, "d.yaml", deployment, "kustomization.yaml", patchedBy("a.yaml, d.yaml", "kind: Pod")), want: map[string]string{"api": change}},
		{name: "kind alone reaching two resources", files: with(two, "kustomization.yaml", patchedBy("a.yaml, b.yaml", "kind: Pod")), want: map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:2 resource"}},
		{name: "a list holding both resources", files: with(one, "list.yaml", listOf(targetPod("api", "prod", ""), targetPod("web", "prod", "")), "kustomization.yaml", patchedBy("list.yaml", "kind: Pod")), want: map[string]string{"api": "list.yaml:5 resource", "web": "list.yaml:17 resource"}},
		{
			name: "a patch of one item of a list in a base",
			files: map[string]string{"pid.yaml": targetPatch, "base/kustomization.yaml": "resources: [list.yaml]\n", "base/list.yaml": listOf(one["a.yaml"], beside["b.yaml"]),
				"kustomization.yaml": patchedBy("base", "kind: Pod", "name: api")},
			want: map[string]string{"api": change, "web": "base/list.yaml:24 field"},
		},
		{name: "a name pattern reaching one of two", files: with(two, "kustomization.yaml", patchedBy("a.yaml, b.yaml", "name: a.*")), want: map[string]string{"api": change}},
		{name: "patterns are anchored", files: with(one, "b.yaml", targetPod("api-web", "prod", ""), "kustomization.yaml", patchedBy("a.yaml, b.yaml", "kind: P.d", "name: api|x")), want: map[string]string{"api": change}},
		{name: "a kind pattern reaching two", files: with(two, "kustomization.yaml", patchedBy("a.yaml, b.yaml", "kind: Po.*")), want: map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:2 resource"}},
		{name: "version", files: with(one, "b.yaml", otherGroup, "kustomization.yaml", patchedBy("a.yaml, b.yaml", "version: v1")), want: map[string]string{"api": change}},
		{name: "group", files: with(one, "b.yaml", otherGroup, "kustomization.yaml", patchedBy("a.yaml, b.yaml", "kind: Pod", "group: example.com")), want: map[string]string{"web": change}},
		{name: "namespace", files: with(one, "b.yaml", targetPod("web", "dev", ""), "kustomization.yaml", patchedBy("a.yaml, b.yaml", "kind: Pod", "namespace: prod")), want: map[string]string{"api": change}},
		{name: "label selector", files: with(two, "kustomization.yaml", patchedBy("a.yaml, b.yaml", "labelSelector: app in (api)")), want: map[string]string{"api": change}},
		{name: "annotation selector", files: with(two, "kustomization.yaml", patchedBy("a.yaml, b.yaml", "annotationSelector: app=web")), want: map[string]string{"web": change}},
		{name: "one name in two namespaces", files: with(one, "b.yaml", targetPod("api", "dev", ""), "kustomization.yaml", patchedBy("a.yaml, b.yaml", "kind: Pod", "name: api")), want: map[string]string{"api": change + ", " + change}},
		{
			name:  "a label an inner level changed",
			files: with(two, "base/kustomization.yaml", "resources: [a.yaml]\nlabels:\n  - pairs: {app: web}\n", "base/a.yaml", one["a.yaml"], "kustomization.yaml", patchedBy("base, b.yaml", "labelSelector: app=web")),
			want:  map[string]string{"api": "base/a.yaml:2 resource", "web": "b.yaml:2 resource"},
		},
		{
			name: "a target that selects the label an inner level replaced",
			files: map[string]string{"pid.yaml": targetPatch, "base/kustomization.yaml": "resources: [a.yaml]\nlabels:\n  - pairs: {app: web}\n",
				"base/a.yaml": strings.Replace(one["a.yaml"], "hostPID: false", "hostPID: true", 1), "kustomization.yaml": patchedBy("base", "labelSelector: app=api")},
			want: map[string]string{"api": "base/a.yaml:9 field"},
		},
		{
			name: "a label an earlier patch changed",
			files: with(two, "label.yaml", "- op: replace\n  path: /metadata/labels/app\n  value: web\n", "kustomization.yaml",
				"resources: [a.yaml, b.yaml]\npatches:\n  - path: label.yaml\n    target: {kind: Pod, name: api}\n  - path: pid.yaml\n    target: {labelSelector: app=web}\n"),
			want: map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:2 resource"},
		},
		{
			name: "a label a component changed",
			files: with(two, "comp/kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nlabels:\n  - pairs: {app: web}\n",
				"kustomization.yaml", patchedBy("a.yaml, b.yaml", "labelSelector: app=web")+"components: [comp]\n"),
			want: map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:2 resource"},
		},
		{
			name: "a component that declares one of the resources it reaches",
			files: with(one, "comp/kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n"+patchedBy("b.yaml", "kind: Pod"), "comp/pid.yaml", targetPatch,
				"comp/b.yaml", targetPod("web", "prod", ""), "kustomization.yaml", "resources: [a.yaml]\ncomponents: [comp]\n"),
			want: map[string]string{"api": "a.yaml:2 resource", "web": "comp/b.yaml:2 resource"},
		},
		{
			name: "the name before an inner prefix",
			files: map[string]string{"pid.yaml": targetPatch, "base/a.yaml": one["a.yaml"], "base/kustomization.yaml": "namePrefix: dev-\nresources: [a.yaml]\n",
				"kustomization.yaml": patchedBy("base", "kind: Pod", "name: api")},
			want: map[string]string{"dev-api": change},
		},
		{
			name:  "patchesJson6902 sees the names of its own level",
			files: with(two, "kustomization.yaml", "namePrefix: dev-\nresources: [a.yaml, b.yaml]\npatchesJson6902:\n  - path: pid.yaml\n    target: {version: v1, kind: Pod, name: dev-a.*}\n"),
			want:  map[string]string{"dev-api": change},
		},
		{
			name: "a patch that reaches two others",
			files: with(two, "c.yaml", targetPod("cache", "prod", ""), "last.yaml", targetPatch, "kustomization.yaml", "resources: [a.yaml, b.yaml, c.yaml]\npatches:\n"+
				"  - path: pid.yaml\n    target: {name: api|web}\n  - path: last.yaml\n    target: {name: c.*}\n"),
			want: map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:2 resource", "cache": "last.yaml:3 field"},
		},
		{
			name: "a patch that reaches nothing",
			files: with(one, "none.yaml", targetPatch, "kustomization.yaml", "resources: [a.yaml]\npatches:\n"+
				"  - path: pid.yaml\n    target: {kind: Pod}\n  - path: none.yaml\n    target: {kind: Pod, name: none}\n  - path: none.yaml\n    target: {labelSelector: app=none}\n"),
			want: map[string]string{"api": change},
		},
		{
			name: "a merge patch that uses an earlier name",
			files: with(map[string]string{"base/a.yaml": one["a.yaml"], "base/kustomization.yaml": "namePrefix: dev-\nresources: [a.yaml]\n"},
				"b.yaml", targetPod("api", "dev", ""), "merge.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: prod\nspec:\n  hostPID: true\n",
				"kustomization.yaml", "resources: [base, b.yaml]\npatches:\n  - path: merge.yaml\n"),
			want: map[string]string{"dev-api": "merge.yaml:7 field"},
		},
		{
			name: "a name that a component changes to the name of another resource",
			files: with(two, "b.yaml", targetPod("dev-api", "prod", ""), "comp/kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nnamePrefix: dev-\n",
				"kustomization.yaml", "components: [comp]\n"+patchedBy("a.yaml, b.yaml", "name: dev-.*", "namespace: prod")),
			want: map[string]string{"dev-api": "a.yaml:2 resource", "dev-dev-api": "b.yaml:2 resource"},
		},
		{
			name: "a target without a kind beside a generated resource",
			files: with(one, "kustomization.yaml", "configMapGenerator:\n  - name: settings\n    literals: [LOG=debug]\n"+
				"resources: [a.yaml]\npatches:\n  - path: pid.yaml\n    target: {version: v1, name: api}\n"),
			want: map[string]string{"api": "a.yaml:2 resource"},
		},
		{
			name: "a kind that no generator makes",
			files: with(one, "kustomization.yaml", "configMapGenerator:\n  - name: settings\n    literals: [LOG=debug]\n"+
				"resources: [a.yaml]\npatches:\n  - path: pid.yaml\n    target: {kind: Pod}\n"),
			want: map[string]string{"api": change},
		},
		{
			name: "a namespace that a patch changed",
			files: with(one, "last.yaml", targetPatch, "move.yaml", "- op: replace\n  path: /metadata/namespace\n  value: stage\n", "kustomization.yaml", "namespace: prod\nresources: [a.yaml]\npatches:\n"+
				"  - path: pid.yaml\n    target: {kind: Pod}\n  - path: move.yaml\n    target: {kind: Pod}\n  - path: last.yaml\n    target: {namespace: stage}\n"),
			want: map[string]string{"api": "a.yaml:2 resource"},
		},
		{
			name: "a name that merge patches changed and changed back",
			files: with(one, "last.yaml", targetPatch, "web.yaml", renamePatch("web"), "api.yaml", renamePatch("api"), "kustomization.yaml", "resources: [a.yaml]\npatches:\n"+
				"  - path: pid.yaml\n    target: {kind: Pod}\n  - path: web.yaml\n    target: {kind: Pod}\n    options: {allowNameChange: true}\n"+
				"  - path: last.yaml\n    target: {name: web}\n  - path: api.yaml\n    target: {name: web}\n    options: {allowNameChange: true}\n"),
			want: map[string]string{"api": "a.yaml:2 resource"},
		},
		{
			name: "a namespace that an inner replacement changed",
			files: with(inner("replacements:\n  - source: {kind: Pod, fieldPath: metadata.labels.app}\n    targets:\n      - select: {kind: Pod}\n        fieldPaths: [metadata.namespace]\n"),
				"last.yaml", targetPatch, "kustomization.yaml", "namespace: prod\nresources: [base]\npatches:\n  - path: last.yaml\n    target: {namespace: api}\n"),
			want: map[string]string{"api": "base/a.yaml:2 resource"},
		},
		{
			name: "a namespace that an inner transformer changed",
			files: with(inner("transformers: [move.yaml]\n"), "base/move.yaml", "apiVersion: builtin\nkind: NamespaceTransformer\nmetadata: {name: move, namespace: stage}\nfieldSpecs:\n  - {path: metadata/namespace, create: true}\n",
				"last.yaml", targetPatch, "kustomization.yaml", "namespace: prod\nresources: [base]\npatches:\n  - path: last.yaml\n    target: {namespace: stage}\n"),
			want: map[string]string{"api": "base/a.yaml:2 resource"},
		},
		{
			name:  "a replacement that leaves the name alone",
			files: inner("replacements:\n  - source: {kind: Pod, fieldPath: metadata.name}\n    targets:\n      - select: {kind: Pod}\n        fieldPaths: [metadata.labels.app]\n"),
			want:  map[string]string{"api": "base/pid.yaml:3 field"},
		},
		{
			name: "transformers that change no name",
			files: with(beside, "t.yaml", builtin("LabelTransformer", "labels: {team: core}\nfieldSpecs:\n  - {path: metadata/labels, create: true}\n")+"---\n"+
				builtin("ImageTagTransformer", "imageTag: {name: c, newTag: '2.0'}\nfieldSpecs:\n  - {path: 'spec/containers[]/image'}\n"), "kustomization.yaml", "transformers: [t.yaml]\n"+named),
			want: untouched,
		},
		{
			name:  "a transformer written in the kustomization",
			files: with(beside, "kustomization.yaml", "transformers:\n  - |-\n    "+strings.ReplaceAll(builtin("AnnotationsTransformer", "annotations: {team: core}\nfieldSpecs:\n  - {path: metadata/annotations, create: true}"), "\n", "\n    ")+"\n"+named),
			want:  untouched,
		},
		{
			name:  "a transformer that sets the namespace the resources have",
			files: with(beside, "t.yaml", strings.Replace(builtin("NamespaceTransformer", "fieldSpecs:\n  - {path: metadata/namespace, create: true}\n"), "name: t", "name: t, namespace: prod", 1), "kustomization.yaml", "transformers: [t.yaml]\n"+named),
			want:  untouched,
		},
		{
			name:  "a transformer that prefixes another kind",
			files: with(beside, "t.yaml", builtin("PrefixTransformer", "prefix: dev-\nfieldSpecs:\n  - {path: metadata/name, kind: Service}\n"), "kustomization.yaml", "transformers: [t.yaml]\n"+named),
			want:  untouched,
		},
		{
			name:  "a prefix transformer that gives a resource the name of another",
			files: with(two, "b.yaml", strings.Replace(targetPod("dev-api", "prod", ""), "false", "true", 1), "t.yaml", builtin("PrefixTransformer", "prefix: dev-\nfieldSpecs:\n  - {path: metadata/name}\n"), "kustomization.yaml", "transformers: [t.yaml]\n"+patchedBy("a.yaml, b.yaml", "name: api")),
			want:  map[string]string{"dev-api": "b.yaml:2 resource", "dev-dev-api": "kustomization.yaml:1 render"},
		},
		{
			name:  "a patch transformer",
			files: with(beside, "off.yaml", strings.Replace(targetPatch, "true", "false", 1), "t.yaml", builtin("PatchTransformer", "path: off.yaml\ntarget: {name: api}\n")+"---\n"+strings.Replace(builtin("PatchTransformer", "path: pid.yaml\ntarget: {name: api}\n"), "name: t", "name: u", 1), "kustomization.yaml", "transformers: [t.yaml]\n"+named),
			want:  map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:9 field"},
		},
		{
			name:  "a transformer that may change anything",
			files: with(beside, "t.yaml", builtin("PatchJson6902Transformer", "path: pid.yaml\ntarget: {version: v1, kind: Pod, name: api}\n"), "kustomization.yaml", "transformers: [t.yaml]\n"+named),
			want:  map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:2 resource"},
		},
		{
			name:  "a replacement of the name of another kind",
			files: with(beside, "kustomization.yaml", replaceName("{kind: Service}", "")+named),
			want:  untouched,
		},
		{
			name:  "a replacement of a name in a file",
			files: with(beside, "r.yaml", strings.TrimPrefix(replaceName("{kind: Service}", ""), "replacements:\n"), "kustomization.yaml", "replacements: [{path: r.yaml}]\n"+named),
			want:  untouched,
		},
		{
			name:  "a replacement transformer for the name of another kind",
			files: with(beside, "t.yaml", builtin("ReplacementTransformer", replaceName("{kind: Service}", "")), "kustomization.yaml", "transformers: [t.yaml]\n"+named),
			want:  untouched,
		},
		{
			name:  "a replacement that rejects the other resources",
			files: with(beside, "kustomization.yaml", replaceName("{version: v1}", "        reject: [{name: api}, {kind: Pod, name: web}]\n")+named),
			want:  untouched,
		},
		{
			name: "a namespace that an inner replacement took from one of two",
			files: with(map[string]string{"pid.yaml": targetPatch}, "base/a.yaml", targetPod("api", "prod", "app: web"), "base/b.yaml", targetPod("web", "prod", "app: api"), "base/kustomization.yaml", "resources: [a.yaml, b.yaml]\nreplacements:\n"+
				"  - source: {kind: Pod, name: api, fieldPath: metadata.labels.app}\n    targets:\n      - {select: {kind: Pod, name: api}, fieldPaths: [metadata.namespace]}\n",
				"kustomization.yaml", "namespace: prod\nresources: [base]\npatches:\n  - path: pid.yaml\n    target: {namespace: prod}\n"),
			want: map[string]string{"web": "base/b.yaml:2 resource"},
		},
		{
			name: "a missing namespace behind a prefix", rule: noNamespace,
			files: map[string]string{"a.yaml": plain, "labels.yaml": relabel("other"), "kustomization.yaml": "namePrefix: dev-\nresources: [a.yaml]\npatches:\n  - path: labels.yaml\n    target: {kind: Pod}\n"},
			want:  map[string]string{"dev-api": "a.yaml:3 field"},
		},
		{
			name: "a missing namespace behind a suffix and a named target", rule: noNamespace,
			files: map[string]string{"a.yaml": plain, "labels.yaml": relabel("api"), "kustomization.yaml": "nameSuffix: -dev\nresources: [a.yaml]\npatches:\n  - path: labels.yaml\n    target: {kind: Pod, name: api}\n"},
			want:  map[string]string{"api-dev": "a.yaml:3 field"},
		},
		{
			name: "a default namespace set by the kustomization", rule: noNamespace,
			files: map[string]string{"a.yaml": targetPod("api", "prod", ""), "labels.yaml": relabel("api"), "kustomization.yaml": "namespace: default\nresources: [a.yaml]\npatches:\n  - path: labels.yaml\n    target: {kind: Pod}\n"},
			want:  map[string]string{"api": "a.yaml:2 resource"},
		},
	}
}

// service is a resource without findings of the rule these cases look at.
const service = "apiVersion: v1\nkind: Service\nmetadata:\n  name: front\n  namespace: prod\n  labels: {app: back}\nspec: {ports: [{port: 80}]}\n"

// replaceName is a replacement that names a Service after its label, with more lines for its target.
func replaceName(sel, more string) string {
	return "replacements:\n  - source: {kind: Service, fieldPath: metadata.labels.app}\n    targets:\n      - select: " + sel + "\n" + more + "        fieldPaths: [metadata.name]\n"
}

func builtin(kind, more string) string {
	return "apiVersion: builtin\nkind: " + kind + "\nmetadata: {name: t}\n" + more
}

const noNamespace = "kubernetes-default-namespace"

func renamePatch(name string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\n"
}

func relabel(name string) string { return renamePatch(name) + "  labels: {tier: front}\n" }

// inner is a base that turns hostPID on by a patch, with more of its kustomization, and a root that only includes it.
func inner(more string) map[string]string {
	return map[string]string{"base/a.yaml": targetPod("api", "prod", "app: api"), "base/pid.yaml": targetPatch,
		"base/kustomization.yaml": more + patchedBy("a.yaml", "kind: Pod"), "kustomization.yaml": "resources: [base]\n"}
}

type targetCase struct {
	name  string
	rule  string // the rule looked at, hostPID when empty
	files map[string]string
	want  map[string]string // "file:line location" by pod name
}

func with(files map[string]string, pairs ...string) map[string]string {
	out := map[string]string{}
	for k, v := range files {
		out[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i]] = pairs[i+1]
	}
	return out
}

const targetRenders = "testdata/kustomize-targets.yaml" // the render of each case, by case name

func TestKustomizeTargetSelection(t *testing.T) {
	var renders map[string]string
	body, err := os.ReadFile(targetRenders)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(body, &renders); err != nil {
		t.Fatal(err)
	}
	for _, tc := range targetCases() {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, tc.files)
			got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(renders[tc.name])}).ScanConfigs(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			where := map[string]string{}
			for _, f := range countRule(got, cmp.Or(tc.rule, "kubernetes-host-pid")) {
				name := strings.TrimPrefix(f.Resource, "Pod/")
				if where[name] != "" {
					where[name] += ", "
				}
				where[name] += fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Location)
			}
			if !maps.Equal(where, tc.want) {
				t.Errorf("got %v, want %v", where, tc.want)
			}
		})
	}
}

// The committed renders are what the installed kustomize produces from the same files.
func TestKustomizeTargetRendersMatchTheBinary(t *testing.T) {
	if _, err := exec.LookPath("kustomize"); err != nil {
		t.Skip("kustomize binary not on PATH")
	}
	want := map[string]string{}
	for _, tc := range targetCases() {
		root := t.TempDir()
		writeTree(t, root, tc.files)
		out, err := exec.Command("kustomize", "build", root).Output()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		want[tc.name] = string(out)
	}
	body, err := yaml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if committed, err := os.ReadFile(targetRenders); err != nil || string(committed) != string(body) {
		t.Errorf("%s is stale (%v); the renders are now:\n%s", targetRenders, err, body)
	}
}

// Resources that the same patches reach share one list of them, so many patches over many resources stay cheap.
func TestKustomizePatchListsAreShared(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"all.yaml": targetPod("a", "prod", "") + "---\n" + targetPod("b", "prod", "") + "---\n" + targetPod("c", "prod", ""), "l.yaml": relabel("x"), "pid.yaml": targetPatch,
		"kustomization.yaml": "resources: [all.yaml]\npatches:\n" + strings.Repeat("  - {path: l.yaml, target: {kind: Pod}}\n", 5) + "  - {path: pid.yaml, target: {kind: Pod, name: c}}\n"})
	a := buildKustomizeAttribution(t.Context(), root, root)
	lists := map[*k8sPatchList]bool{}
	for _, r := range a.byKey {
		for p := r.unpinned; p != nil; p = p.before {
			lists[p] = true
		}
		if pinned := r.patches != nil; pinned != (r.declaredName == "c") {
			t.Errorf("%s has a patch of its own: %v", r.declaredName, pinned)
		}
	}
	if len(lists) != 5 {
		t.Errorf("%d entries for five patches over three resources", len(lists))
	}
}

// A target kustomize refuses to compile leaves every resource it could reach on its declaration.
func TestKustomizeUnreadableTargetPinsNothing(t *testing.T) {
	for _, sel := range []attrSelector{{Name: "("}, {LabelSelector: "a in"}, {AnnotationSelector: "a in"}} {
		if target, ok := newAttrTarget(sel); ok {
			t.Errorf("%+v compiled to %+v", sel, target)
		}
	}
}
