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
	on := strings.Replace(one["a.yaml"], "hostPID: false", "hostPID: true", 1)
	// An operation on another field, and a merge patch that kustomize does not apply beside it.
	otherField := strings.Replace(targetPatch, "hostPID", "hostIPC", 1)
	merge := renamePatch("api") + "  namespace: prod\nspec:\n  hostPID: true\n"
	inline := func(body, more string) string {
		return "resources: [a.yaml]\npatches:\n  - patch: |\n      " + strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\n      ") + "\n" + more
	}
	const toAPI = "    target: {kind: Pod, name: api}\n"
	cases := []targetCase{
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
			want: map[string]string{"api": "last.yaml:3 field"},
		},
		{
			name: "a name that merge patches changed and changed back",
			files: with(one, "last.yaml", targetPatch, "web.yaml", renamePatch("web"), "api.yaml", renamePatch("api"), "kustomization.yaml", "resources: [a.yaml]\npatches:\n"+
				"  - path: pid.yaml\n    target: {kind: Pod}\n  - path: web.yaml\n    target: {kind: Pod}\n    options: {allowNameChange: true}\n"+
				"  - path: last.yaml\n    target: {name: web}\n  - path: api.yaml\n    target: {name: web}\n    options: {allowNameChange: true}\n"),
			want: map[string]string{"api": "last.yaml:3 field"},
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
			want: map[string]string{"api": "last.yaml:3 field"},
		},
		{
			name: "a namespace that an inner transformer takes a resource out of",
			files: map[string]string{"pid.yaml": targetPatch, "base/a.yaml": on, "base/kustomization.yaml": "resources: [a.yaml]\ntransformers: [move.yaml]\n",
				"base/move.yaml": strings.Replace(builtin("NamespaceTransformer", ""), "name: t", "name: t, namespace: stage", 1), "kustomization.yaml": patchedBy("base", "namespace: dev")},
			want: map[string]string{"api": "base/a.yaml:9 field"},
		},
		{
			name: "a transformer that sets only a missing namespace",
			files: map[string]string{"pid.yaml": targetPatch, "base/a.yaml": one["a.yaml"], "base/kustomization.yaml": "resources: [a.yaml]\ntransformers: [move.yaml]\n",
				"base/move.yaml": strings.Replace(builtin("NamespaceTransformer", "unsetOnly: true\n"), "name: t", "name: t, namespace: stage", 1), "kustomization.yaml": patchedBy("base", "namespace: prod")},
			want: map[string]string{"api": change},
		},
		{
			name: "a name that a patch sets again",
			files: with(one, "same.yaml", renamePatch("api"), "kustomization.yaml",
				"resources: [a.yaml]\npatches:\n  - path: same.yaml\n    target: {kind: Pod}\n    options: {allowNameChange: true}\n  - path: pid.yaml\n    target: {name: api}\n"),
			want: map[string]string{"api": change},
		},
		{
			name: "a name that a patch copies from an annotation",
			files: with(one, "copy.yaml", "- op: copy\n  from: /metadata/annotations/app\n  path: /metadata/name\n", "kustomization.yaml",
				"resources: [a.yaml]\npatches:\n  - path: copy.yaml\n    target: {kind: Pod}\n  - path: pid.yaml\n    target: {name: api}\n"),
			want: map[string]string{"api": change},
		},
		{
			name: "a name that replacements changed and changed back",
			files: map[string]string{"pid.yaml": targetPatch, "base/a.yaml": strings.Replace(on, "labels: {app: api}", "labels: {app: web}", 1),
				"base/kustomization.yaml": "resources: [a.yaml]\n" + replacePodName("metadata.labels.app", "api"),
				"kustomization.yaml":      patchedBy("base", "name: api") + replacePodName("metadata.annotations.app", "web")},
			want: map[string]string{"api": "base/a.yaml:2 resource"},
		},
		{
			name: "a name that another resource had before a replacement",
			files: map[string]string{"first/a.yaml": targetPod("api", "prod", "app: old"), "first/kustomization.yaml": "resources: [a.yaml]\n" + replacePodName("metadata.labels.app", "api"),
				"b.yaml": on, "kustomization.yaml": "resources: [first, b.yaml]\n"},
			want: map[string]string{"api": "b.yaml:9 field"},
		},
		{
			name: "patches after a patch that gives two resources one namespace, label and annotation",
			files: with(two, "a.yaml", on, "b.yaml", targetPod("web", "dev", "app: web"), "set.yaml", "- {op: add, path: /metadata/namespace, value: stage}\n- {op: add, path: /metadata/labels/tier, value: front}\n- {op: replace, path: /metadata/annotations/app, value: x}\n",
				"none.yaml", targetPatch, "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: set.yaml\n    target: {kind: Pod}\n  - path: none.yaml\n    target: {annotationSelector: app in (api)}\n"+
					"  - path: pid.yaml\n    target: {name: web, namespace: stage, labelSelector: tier=front, annotationSelector: app=x}\n"),
			want: map[string]string{"api": "a.yaml:9 field", "web": change},
		},
		{
			name: "a transformer in a file after one written in the kustomization",
			files: map[string]string{"pid.yaml": targetPatch, "base/a.yaml": on, "base/move.yaml": strings.Replace(builtin("NamespaceTransformer", ""), "name: t", "name: t, namespace: stage", 1),
				"base/kustomization.yaml": "resources: [a.yaml]\ntransformers:\n  - move.yaml\n  - |-\n    apiVersion: builtin\n    kind: NamespaceTransformer\n    metadata: {name: u, namespace: dev}\n",
				"kustomization.yaml":      "resources: [base]\n"},
			want: map[string]string{"api": "base/a.yaml:9 field"},
		},
		{
			name: "a label that a patch sets to a boolean of YAML 1.1",
			files: map[string]string{"pid.yaml": targetPatch, "a.yaml": on, "y.yaml": "- op: replace\n  path: /metadata/labels/app\n  value: y\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: y.yaml\n    target: {kind: Pod}\n  - path: pid.yaml\n    target: {labelSelector: app=y}\n"},
			want: map[string]string{"api": "a.yaml:2 resource"},
		},
		{
			name: "a label that a patch sets to a quoted text",
			files: map[string]string{"pid.yaml": targetPatch, "a.yaml": on, "y.yaml": "- op: replace\n  path: /metadata/labels/app\n  value: 'y'\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: y.yaml\n    target: {kind: Pod}\n  - path: pid.yaml\n    target: {labelSelector: app=y}\n"},
			want: map[string]string{"api": change},
		},
		{
			name: "a label and an annotation that an inner transformer sets",
			files: with(map[string]string{"pid.yaml": targetPatch, "none.yaml": targetPatch, "base/a.yaml": on},
				"base/t.yaml", builtin("LabelTransformer", "labels: {app: web}\nfieldSpecs:\n  - {path: metadata/labels, create: true}\n")+"---\n"+builtin("AnnotationsTransformer", "annotations: {app: web}\nfieldSpecs:\n  - {path: metadata/annotations}\n"),
				"base/kustomization.yaml", "resources: [a.yaml]\ntransformers: [t.yaml]\n",
				"kustomization.yaml", "resources: [base]\npatches:\n  - path: pid.yaml\n    target: {labelSelector: app=web, annotationSelector: app=web}\n  - path: none.yaml\n    target: {labelSelector: app=api}\n  - path: none.yaml\n    target: {annotationSelector: app=api}\n"),
			want: map[string]string{"api": change},
		},
		{
			name: "labels and annotations that an inner transformer sets for some versions",
			files: with(map[string]string{"pid.yaml": targetPatch, "base/a.yaml": on},
				"base/t.yaml", builtin("LabelTransformer", "labels: {app: web}\nfieldSpecs:\n  - {path: metadata/labels, version: v2}\n")+"---\n"+builtin("AnnotationsTransformer", "annotations: {app: web}\nfieldSpecs:\n  - {path: metadata/annotations, group: apps}\n"),
				"base/kustomization.yaml", "resources: [a.yaml]\ntransformers: [t.yaml]\n",
				"kustomization.yaml", patchedBy("base", "labelSelector: app=web")+"  - path: pid.yaml\n    target: {annotationSelector: app=web}\n"),
			want: map[string]string{"api": "base/a.yaml:2 resource"},
		},
		{
			name: "labels that an inner transformer sets where there are some",
			files: with(map[string]string{"pid.yaml": targetPatch, "base/a.yaml": strings.Replace(on, "  labels: {app: api}\n", "", 1)},
				"base/t.yaml", builtin("LabelTransformer", "labels: {app: web}\nfieldSpecs:\n  - {path: metadata/labels}\n"),
				"base/kustomization.yaml", "resources: [a.yaml]\ntransformers: [t.yaml]\n", "kustomization.yaml", patchedBy("base", "labelSelector: app=web")),
			want: map[string]string{"api": "base/a.yaml:2 resource"},
		},
		{
			name:  "a patch of one resource after a patch of both",
			files: with(two, "both.yaml", targetPatch, "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: both.yaml\n    target: {kind: Pod}\n  - path: pid.yaml\n    target: {kind: Pod, name: api}\n"),
			want:  map[string]string{"api": change, "web": "b.yaml:2 resource"},
		},
		{
			name:  "a patch of one resource before a patch of both",
			files: with(two, "both.yaml", targetPatch, "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: pid.yaml\n    target: {kind: Pod, name: api}\n  - path: both.yaml\n    target: {kind: Pod}\n"),
			want:  map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:2 resource"},
		},
		{
			name: "names that a patch and a prefix change",
			files: with(two, "a.yaml", on, "name.yaml", "- {op: replace, path: /metadata/name, value: core}\n", "kustomization.yaml", "namePrefix: dev-\nresources: [a.yaml, b.yaml]\n"+
				"patches:\n  - path: name.yaml\n    target: {name: web}\n  - path: pid.yaml\n    target: {kind: Pod, name: core}\n"),
			want: map[string]string{"dev-api": "a.yaml:9 field", "dev-core": change},
		},
		{
			name: "a merge patch by a name that a replacement gave",
			files: map[string]string{"base/a.yaml": strings.Replace(one["a.yaml"], "labels: {app: api}", "labels: {app: core}", 1), "base/b.yaml": beside["b.yaml"],
				"base/kustomization.yaml": "resources: [a.yaml, b.yaml]\n" + replacePodName("metadata.labels.app", "api"),
				"merge.yaml":              renamePatch("core") + "  namespace: prod\nspec:\n  hostPID: true\n", "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"core": "kustomization.yaml:1 render", "web": "base/b.yaml:9 field"},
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
		{
			name: "names that patches test",
			files: with(beside, "api.yaml", "- {op: test, path: /metadata/name, value: api}\n", "web.yaml", "- {op: test, path: /metadata/name, value: web}\n", "kustomization.yaml", named+
				"  - path: api.yaml\n    target: {kind: Pod, name: api}\n  - path: web.yaml\n    target: {kind: Pod, name: web}\n"),
			want: untouched,
		},
		{
			name:  "names that a patch copies to a label",
			files: with(beside, "copy.yaml", "- {op: copy, from: /metadata/name, path: /metadata/labels/app}\n", "kustomization.yaml", named+"  - path: copy.yaml\n    target: {kind: Pod}\n"),
			want:  untouched,
		},
		{
			name: "a merge patch by the prefixed name that an inner patch tests",
			files: map[string]string{"base/a.yaml": one["a.yaml"], "base/test.yaml": "- {op: test, path: /metadata/name, value: api}\n",
				"base/kustomization.yaml": "namePrefix: dev-\nresources: [a.yaml]\npatches:\n  - path: test.yaml\n    target: {kind: Pod, name: api}\n",
				"merge.yaml":              renamePatch("dev-api") + "  namespace: prod\nspec:\n  hostPID: true\n", "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"dev-api": "merge.yaml:7 field"},
		},
		{
			name:  "an empty patch file",
			files: with(one, "none.yaml", "", "kustomization.yaml", patchedBy("a.yaml", "kind: Pod", "name: api")+"  - path: none.yaml\n"),
			want:  map[string]string{"api": change},
		},
		{
			name:  "an inline patch that holds only a comment",
			files: with(one, "kustomization.yaml", patchedBy("a.yaml", "kind: Pod", "name: api")+"  - patch: |\n      # nothing yet\n"),
			want:  map[string]string{"api": change},
		},
		{
			name: "an inline patch with two merge patches",
			files: with(beside, "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - patch: |\n"+
				"      kind: Pod\n      apiVersion: v1\n      metadata: {name: api, namespace: prod}\n      spec: {hostPID: true}\n      ---\n"+
				"      kind: Pod\n      apiVersion: v1\n      metadata: {name: web, namespace: prod}\n      spec: {hostPID: true}\n"),
			want: map[string]string{"api": "kustomization.yaml:7 field", "web": "kustomization.yaml:12 field"},
		},
		{
			name:  "operations that are not in the first document",
			files: map[string]string{"a.yaml": on, "pid.yaml": "---\n# nothing yet\n---\n" + targetPatch, "kustomization.yaml": patchedBy("a.yaml", "kind: Pod", "name: api")},
			want:  map[string]string{"api": "a.yaml:9 field"},
		},
		{
			name: "a merge patch without the namespace that a cluster role states", rule: "kubernetes-rbac-wildcard-permissions",
			files: map[string]string{"role.yaml": clusterRole("  namespace: prod\n", "get"), "merge.yaml": clusterRole("", "'*'"), "kustomization.yaml": "resources: [role.yaml]\npatches:\n  - path: merge.yaml\n"},
			want:  map[string]string{"ClusterRole/reader": "merge.yaml:5 field"},
		},
		{
			name:  "an inline patch with operations before a merge patch",
			files: map[string]string{"a.yaml": on, "kustomization.yaml": inline(otherField+"---\n"+merge, toAPI)},
			want:  map[string]string{"api": "a.yaml:9 field"},
		},
		{
			name:  "an inline patch with a merge patch before operations",
			files: map[string]string{"a.yaml": on, "kustomization.yaml": inline("# later\n---\n---\n"+merge+"---\n"+targetPatch, "")},
			want:  map[string]string{"api": "a.yaml:9 field"},
		},
		{
			name:  "a patch file with operations before a merge patch",
			files: map[string]string{"a.yaml": on, "pid.yaml": otherField + "---\n" + merge, "kustomization.yaml": patchedBy("a.yaml", "kind: Pod", "name: api")},
			want:  map[string]string{"api": "a.yaml:9 field"},
		},
		{
			name:  "an inline patch whose later document is broken",
			files: map[string]string{"a.yaml": one["a.yaml"], "kustomization.yaml": inline(targetPatch+"---\na: [\n", toAPI)},
			want:  map[string]string{"api": "kustomization.yaml:6 field"},
		},
		{
			name:  "an inline patch with an empty list before a merge patch",
			files: map[string]string{"a.yaml": one["a.yaml"], "kustomization.yaml": inline("[]\n---\n"+merge, "")},
			want:  map[string]string{"api": "kustomization.yaml:12 field"},
		},
	}
	// An alias or a merge key gives the verb or a path of the operation that takes a label away.
	for name, ops := range map[string]string{
		"a label moved by an aliased verb":    "- {op: &m move, from: /metadata/annotations/app, path: /metadata/annotations/q}\n- {op: *m, from: /metadata/labels/app, path: /metadata/annotations/b}\n",
		"a label removed by an aliased path":  "- {op: test, path: &l /metadata/labels/app, value: api}\n- {op: remove, path: *l}\n",
		"a label moved from an aliased path":  "- {op: test, path: &l /metadata/labels/app, value: api}\n- {op: move, from: *l, path: /metadata/annotations/b}\n",
		"a label moved by a merged operation": "- &m {op: move, from: /metadata/annotations/z, path: /metadata/annotations/q}\n- {<<: *m, from: /metadata/labels/app, path: /metadata/annotations/b}\n",
	} {
		cases = append(cases, targetCase{
			name: "a selector that no longer matches after " + name,
			files: map[string]string{"a.yaml": strings.Replace(on, "annotations: {", "annotations: {z: y, ", 1), "change.yaml": ops, "pid.yaml": targetPatch,
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: change.yaml\n" + toAPI + "  - path: pid.yaml\n    target: {labelSelector: app=api}\n"},
			want: map[string]string{"api": "a.yaml:2 resource"},
		})
	}
	// Findings about what a resource or a container lacks, beside a patch that reaches several resources.
	const noProbe = "kubernetes-no-liveness-probe"
	probe := "      livenessProbe: {tcpSocket: {port: 80}}\n"
	container := func(more string) string { return renamePatch("x") + "spec:\n  containers:\n    - name: c\n" + more }
	declared := map[string]string{"api container=c": "a.yaml:11 field", "web container=c": "b.yaml:11 field"}
	cases = append(cases,
		targetCase{
			name: "a missing namespace beside a merge patch of two resources", rule: noNamespace,
			files: map[string]string{"a.yaml": plain, "b.yaml": strings.Replace(plain, "name: api", "name: web", 1), "labels.yaml": relabel("x"), "kustomization.yaml": "resources: [a.yaml, b.yaml]\npatches:\n  - path: labels.yaml\n    target: {kind: Po.*}\n"},
			want:  map[string]string{"api": "a.yaml:3 field", "web": "b.yaml:3 field"},
		},
		targetCase{
			name: "a missing namespace of a resource whose key a change of a kind gives to another one", rule: noNamespace,
			files: map[string]string{"a.yaml": plain, "job.yaml": "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: web\nspec: {}\n", "same.yaml": relabel("api"),
				"kustomization.yaml": "resources: [a.yaml, job.yaml]\npatches:\n  - path: same.yaml\n    target: {kind: Pod|Job}\n    options: {allowNameChange: true, allowKindChange: true}\n"},
			want: map[string]string{"api": "a.yaml:2 resource, a.yaml:2 resource"},
		},
		targetCase{
			name: "a missing namespace behind an op that writes all metadata of two resources", rule: noNamespace,
			files: map[string]string{"a.yaml": plain, "s.yaml": strings.Replace(service, "name: front", "name: api", 1), "metadata.yaml": "- op: replace\n  path: /metadata\n  value: {name: api}\n", "kustomization.yaml": "resources: [a.yaml, s.yaml]\npatches:\n  - path: metadata.yaml\n    target: {name: api}\n"},
			want:  map[string]string{"api": "a.yaml:2 resource", "Service/api": "kustomization.yaml:1 render"},
		},
		targetCase{
			name: "a missing key of a container beside a merge patch of two resources", rule: noProbe,
			files: with(two, "c.yaml", container("      image: c:2.0\n"), "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: c.yaml\n    target: {kind: Po.*}\n"),
			want:  declared,
		},
		targetCase{
			name: "a key of a container that a merge patch of two resources removes", rule: noProbe,
			files: with(two, "a.yaml", one["a.yaml"]+probe, "b.yaml", two["b.yaml"]+probe, "c.yaml", container("      livenessProbe: null\n"), "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: c.yaml\n    target: {kind: Pod}\n"),
			want:  map[string]string{"api container=c": "a.yaml:2 resource", "web container=c": "b.yaml:2 resource"},
		},
		targetCase{
			name: "a container that only a merge patch of two resources has", rule: noProbe,
			files: with(two, "a.yaml", one["a.yaml"]+probe, "b.yaml", two["b.yaml"]+probe, "c.yaml", strings.Replace(container("      image: c:2.0\n"), "name: c", "name: s", 1), "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: c.yaml\n    target: {kind: Pod}\n"),
			want:  map[string]string{"api container=s": "a.yaml:2 resource", "web container=s": "b.yaml:2 resource"},
		},
		targetCase{
			name: "a container that a followed merge patch and one of two resources have", rule: noProbe,
			files: with(two, "a.yaml", one["a.yaml"]+probe, "b.yaml", two["b.yaml"]+probe, "s.yaml", renamePatch("api")+"  namespace: prod\nspec:\n  containers:\n    - name: s\n      image: s:1.0\n", "c.yaml", strings.Replace(container("      image: c:2.0\n"), "name: c", "name: s", 1), "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: s.yaml\n  - path: c.yaml\n    target: {kind: Pod}\n"),
			want:  map[string]string{"api container=s": "a.yaml:2 resource", "web container=s": "b.yaml:2 resource"},
		},
		targetCase{
			name: "a host path that a merge patch of two resources changes", rule: "kubernetes-host-path",
			files: with(two, "a.yaml", one["a.yaml"]+"  volumes:\n    - {name: v, hostPath: {path: /a}}\n", "v.yaml", renamePatch("x")+"spec:\n  volumes:\n    - {name: v, hostPath: {path: /b}}\n", "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: v.yaml\n    target: {kind: Pod}\n"),
			want:  map[string]string{"api": "a.yaml:2 resource", "web": "b.yaml:2 resource"},
		},
		targetCase{
			name: "a merge patch of a resource whose namespace a replacement set again",
			files: map[string]string{"base/a.yaml": targetPod("api", "prod", "app: prod"), "base/kustomization.yaml": "resources: [a.yaml]\nreplacements:\n  - source: {kind: Pod, fieldPath: metadata.labels.app}\n    targets:\n      - {select: {kind: Pod}, fieldPaths: [metadata.namespace]}\n",
				"merge.yaml": renamePatch("api") + "  namespace: prod\nspec:\n  hostPID: true\n", "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"api": "merge.yaml:7 field"},
		},
		targetCase{
			name: "a merge patch of a cluster role that a replacement renamed", rule: "kubernetes-rbac-wildcard-permissions",
			files: map[string]string{"base/role.yaml": clusterRole("  namespace: prod\n", "get"), "base/kustomization.yaml": "resources: [role.yaml]\nreplacements:\n  - source: {kind: ClusterRole, fieldPath: metadata.name}\n    targets:\n      - {select: {kind: ClusterRole}, fieldPaths: [metadata.name]}\n",
				"merge.yaml": clusterRole("", "'*'"), "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"ClusterRole/reader": "merge.yaml:5 field"},
		},
		targetCase{
			name: "a merge patch that replaces the wildcard of a cluster role that a replacement renamed", rule: "kubernetes-rbac-wildcard-permissions",
			files: map[string]string{"base/role.yaml": clusterRole("", "'*'"), "base/kustomization.yaml": "resources: [role.yaml]\nreplacements:\n  - source: {kind: ClusterRole, fieldPath: metadata.name}\n    targets:\n      - {select: {kind: ClusterRole}, fieldPaths: [metadata.name]}\n",
				"merge.yaml": clusterRole("", "'*'"), "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"ClusterRole/reader": "base/role.yaml:2 resource"},
		},
		targetCase{
			name: "a merge patch with a directive of a renamed resource",
			files: map[string]string{"base/a.yaml": one["a.yaml"], "base/kustomization.yaml": "resources: [a.yaml]\nreplacements:\n  - source: {kind: Pod, fieldPath: metadata.name}\n    targets:\n      - {select: {kind: Pod}, fieldPaths: [metadata.name]}\n",
				"merge.yaml": renamePatch("api") + "  namespace: prod\nspec:\n  $patch: replace\n  hostPID: true\n", "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"api": "base/a.yaml:2 resource"},
		},
		targetCase{
			name: "a container that a merge patch replaces in a renamed resource", rule: noProbe,
			files: map[string]string{"base/a.yaml": one["a.yaml"], "base/kustomization.yaml": "resources: [a.yaml]\nreplacements:\n  - source: {kind: Pod, fieldPath: metadata.name}\n    targets:\n      - {select: {kind: Pod}, fieldPaths: [metadata.name]}\n",
				"merge.yaml": renamePatch("api") + "  namespace: prod\nspec:\n  containers:\n    - {$patch: replace}\n    - {name: c, image: c:2.0}\n", "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"api container=c": "base/a.yaml:2 resource"},
		},
		targetCase{
			name: "a missing key of a container that a merge patch of two resources replaces", rule: noProbe,
			files: with(two, "c.yaml", renamePatch("x")+"spec:\n  containers:\n    - {$patch: replace}\n    - {name: c, image: c:2.0}\n", "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: c.yaml\n    target: {kind: Po.*}\n"),
			want:  map[string]string{"api container=c": "a.yaml:2 resource", "web container=c": "b.yaml:2 resource"},
		},
		targetCase{
			name: "a missing key of a container that an escaped directive of two resources replaces", rule: noProbe,
			files: with(two, "c.yaml", renamePatch("x")+"spec:\n  containers:\n    - {\"\\u0024patch\": replace}\n    - {name: c, image: c:2.0}\n", "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: c.yaml\n    target: {kind: Po.*}\n"),
			want:  map[string]string{"api container=c": "a.yaml:2 resource", "web container=c": "b.yaml:2 resource"},
		},
		targetCase{
			name: "a missing key of a container beside a schema that does not merge containers by name", rule: noProbe,
			files: with(two, "c.yaml", container("      image: c:2.0\n"), "schema.json", podSchema, "kustomization.yaml", "openapi: {path: schema.json}\nresources: [a.yaml, b.yaml]\npatches:\n  - path: c.yaml\n    target: {kind: Po.*}\n"),
			want:  map[string]string{"api container=c": "a.yaml:2 resource", "web container=c": "b.yaml:2 resource"},
		},
		targetCase{
			name: "a merge patch of a resource whose kind a replacement set",
			files: map[string]string{"base/a.yaml": on, "base/task.yaml": strings.Replace(targetPod("api", "dev", ""), "kind: Pod", "kind: Task", 1), "base/kustomization.yaml": "resources: [a.yaml, task.yaml]\nreplacements:\n  - source: {kind: Pod, fieldPath: metadata.namespace}\n    targets:\n      - {select: {kind: Pod}, fieldPaths: [metadata.namespace]}\n" +
				"  - source: {kind: Pod, fieldPath: kind}\n    targets:\n      - {select: {kind: Task}, fieldPaths: [kind]}\n",
				"merge.yaml": renamePatch("api") + "  namespace: dev\nspec:\n  hostPID: true\n", "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"api": "kustomization.yaml:1 render, base/a.yaml:2 resource"},
		},
		targetCase{
			name: "a missing key of a container of a kind without a schema beside a merge patch of two resources", rule: noProbe,
			files: with(two, "a.yaml", strings.Replace(one["a.yaml"], "apiVersion: v1", "apiVersion: example.com/v1", 1), "b.yaml", strings.Replace(two["b.yaml"], "apiVersion: v1", "apiVersion: example.com/v1", 1), "c.yaml", container("      image: c:2.0\n"), "kustomization.yaml", "resources: [a.yaml, b.yaml]\npatches:\n  - path: c.yaml\n    target: {kind: Po.*}\n"),
			want:  map[string]string{"api container=c": "a.yaml:2 resource", "web container=c": "b.yaml:2 resource"},
		},
		targetCase{
			name: "a merge patch of one of two cluster roles that a replacement renamed", rule: "kubernetes-rbac-wildcard-permissions",
			files: map[string]string{"base/role.yaml": clusterRole("", "get") + "---\n" + strings.Replace(clusterRole("", "get"), "name: reader", "name: writer", 1), "base/kustomization.yaml": "resources: [role.yaml]\nreplacements:\n  - source: {kind: ClusterRole, name: reader, fieldPath: metadata.name}\n    targets:\n      - {select: {kind: ClusterRole, name: reader}, fieldPaths: [metadata.name]}\n" +
				"  - source: {kind: ClusterRole, name: writer, fieldPath: metadata.name}\n    targets:\n      - {select: {kind: ClusterRole, name: writer}, fieldPaths: [metadata.name]}\n",
				"merge.yaml": clusterRole("  namespace: dev\n", "'*'"), "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"ClusterRole/reader": "base/role.yaml:2 resource"},
		},
	)
	// A patch may take the container of the base away before or while the merge patch of two resources writes it.
	merged := container("      image: c:2.0\n")
	reach := func(patches string) string {
		return "resources: [a.yaml, b.yaml]\npatches:\n" + patches + "  - path: c.yaml\n    target: {kind: Po.*}\n"
	}
	op := func(ops string) string {
		return reach("  - target: {kind: Pod}\n    patch: |\n      " + strings.ReplaceAll(ops, "\n", "\n      ") + "\n")
	}
	const other = "- {op: add, path: /spec/containers/-, value: {name: s, image: s:1.0, livenessProbe: {tcpSocket: {port: 80}}}}\n"
	dropped := map[string]string{"api container=c": "a.yaml:2 resource", "web container=c": "b.yaml:2 resource"}
	for name, tc := range map[string]struct {
		patch, kustomization string
		want                 map[string]string
	}{
		"an op removes":                      {merged, op(other + "- {op: remove, path: /spec/containers/0}"), nil},
		"an op moves":                        {merged, op(other + "- {op: add, path: /spec/initContainers, value: []}\n- {op: move, from: /spec/containers/0, path: /spec/initContainers/-}"), nil},
		"an op replaces":                     {merged, op("- {op: replace, path: /spec/containers/0, value: {name: s, image: s:1.0, livenessProbe: {tcpSocket: {port: 80}}}}"), nil},
		"an op replaces the list of":         {merged, op("- {op: replace, path: /spec/containers, value: [{name: s, image: s:1.0, livenessProbe: {tcpSocket: {port: 80}}}]}"), nil},
		"an op renames":                      {merged, op("- {op: replace, path: /spec/containers/0/name, value: s}\n- {op: add, path: /spec/containers/0/livenessProbe, value: {tcpSocket: {port: 80}}}"), nil},
		"a null removes":                     {merged, reach("  - target: {kind: Pod}\n    patch: |\n      " + strings.ReplaceAll(renamePatch("x")+"spec: {containers: null}", "\n", "\n      ") + "\n"), nil},
		"a followed patch deletes":           {merged, reach("  - patch: |\n      " + strings.ReplaceAll(renamePatch("api")+"  namespace: prod\nspec:\n  containers: [{name: c, $patch: delete}, {name: s, image: s:1.0, livenessProbe: {tcpSocket: {port: 80}}}]", "\n", "\n      ") + "\n"), map[string]string{"api container=c": "a.yaml:2 resource", "web container=c": "b.yaml:11 field"}},
		"the patch removes a missing key of": {container("      livenessProbe: null\n"), reach(""), nil},
		"an op writes a block of":            {merged, op("- {op: add, path: /spec/containers/0/securityContext, value: {privileged: false}}"), nil},
		"an op writes a null in":             {merged, op("- {op: add, path: /spec/containers/0/livenessProbe, value: null}"), nil},
		"an op changes the image of":         {merged, op("- {op: replace, path: /spec/containers/0/image, value: c:3.0}"), declared},
		"an op adds one beside":              {merged, op("- {op: add, path: /spec/containers/-, value: {name: s, image: s:1.0, livenessProbe: {tcpSocket: {port: 80}}}}"), declared},
	} {
		if tc.want == nil {
			tc.want = dropped
		}
		cases = append(cases, targetCase{name: "a container that " + name, rule: noProbe, files: with(two, "c.yaml", tc.patch, "kustomization.yaml", tc.kustomization), want: tc.want})
	}
	for name, workload := range map[string][3]string{
		"Deployment": {"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n", "    ", "9"},
		"CronJob":    {"apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: api\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n", "        ", "11"},
	} {
		body := workload[0] + workload[1] + "  containers:\n" + workload[1] + "    - name: c\n" + workload[1] + "      image: c:1.0\n"
		cases = append(cases, targetCase{
			name: "a missing key of a container beside a merge patch of two resources of kind " + name, rule: noProbe,
			files: map[string]string{"a.yaml": body, "b.yaml": strings.Replace(body, "name: api", "name: web", 1), "c.yaml": strings.Replace(body, "c:1.0", "c:2.0", 1), "kustomization.yaml": "resources: [a.yaml, b.yaml]\npatches:\n  - path: c.yaml\n    target: {kind: " + name + "}\n"},
			want:  map[string]string{name + "/api container=c": "a.yaml:" + workload[2] + " field", name + "/web container=c": "b.yaml:" + workload[2] + " field"},
		})
	}
	cases = append(cases, targetCase{
		name: "a container whose name the base has twice", rule: noProbe,
		files: with(two, "a.yaml", one["a.yaml"]+"    - {name: c, image: c:1.5}\n", "c.yaml", merged, "kustomization.yaml", reach("")),
		want:  map[string]string{"api container=c": "a.yaml:2 resource", "web container=c": "b.yaml:11 field"},
	})
	// What decides whether kustomize merges the containers of a merge patch by name, or takes its list.
	const (
		replaced  = "spec:\n  containers:\n    - {name: c, image: c:2.0}\n"
		patchPods = "patches:\n  - {path: c.yaml, target: {kind: Po.*}}\n"
	)
	bases := map[string]string{"api container=c": "base/a.yaml:2 resource", "web container=c": "base/a.yaml:15 resource"}
	both := "resources: [a.yaml, b.yaml]\n" + patchPods
	inBase := func(more string, pairs ...string) map[string]string {
		return with(map[string]string{"base/a.yaml": one["a.yaml"] + "---\n" + two["b.yaml"], "base/kustomization.yaml": "resources: [a.yaml]\n" + more, "c.yaml": renamePatch("x") + replaced,
			"kustomization.yaml": "resources: [base]\n" + patchPods}, pairs...)
	}
	version := func(from string) map[string]string {
		return with(two, "a.yaml", strings.Replace(one["a.yaml"], "apiVersion: v1", "apiVersion: "+from, 1), "b.yaml", strings.Replace(two["b.yaml"], "apiVersion: v1", "apiVersion: "+from, 1), "c.yaml", renamePatch("x")+replaced, "kustomization.yaml", both)
	}
	for name, tc := range map[string]struct {
		files map[string]string
		want  map[string]string
	}{
		"a directive with an aliased key": {with(two, "c.yaml", renamePatch("x")+"  labels: {x: &k \"\\x24patch\"}\nspec:\n  containers:\n    - {? *k : replace}\n    - {name: c, image: c:2.0}\n", "kustomization.yaml", both), dropped},
		"a directive with a binary key":   {with(two, "c.yaml", renamePatch("x")+"spec:\n  containers:\n    - {? !!binary JHBhdGNo : replace}\n    - {name: c, image: c:2.0}\n", "kustomization.yaml", both), dropped},
		"a directive in another document": {inBase("replacements:\n  - source: {kind: Pod, name: api, fieldPath: metadata.name}\n    targets: [{select: {kind: Pod, name: api}, fieldPaths: [metadata.name]}]\n", "c.yaml",
			renamePatch("api")+"  namespace: prod\n"+replaced+"---\n"+renamePatch("web")+"  namespace: prod\n  labels: {$patch: replace, tier: front}\n", "kustomization.yaml", "resources: [base]\npatches: [{path: c.yaml}]\n"),
			map[string]string{"api container=c": "base/a.yaml:11 field", "web container=c": "base/a.yaml:24 field"}},
		"a schema in a comment of the patch":    {with(two, "c.yaml", renamePatch("x")+strings.Replace(replaced, "containers:", "containers: # {\"type\": \"array\"}", 1), "kustomization.yaml", both), dropped},
		"a schema in a comment above a list":    {with(two, "c.yaml", renamePatch("x")+strings.Replace(replaced, "  containers:", "  #{\"note\": \"x\"}\n  containers:", 1), "kustomization.yaml", both), dropped},
		"a schema in a comment behind a list":   {with(two, "c.yaml", renamePatch("x")+"spec:\n  containers: [{name: c, image: c:2.0}] # {\"type\": \"array\"}\n", "kustomization.yaml", both), dropped},
		"a schema in a comment of the base":     {with(two, "a.yaml", strings.Replace(one["a.yaml"], "spec:", "spec: # {\"type\": \"object\"}", 1), "b.yaml", strings.Replace(two["b.yaml"], "spec:", "spec: # {\"type\": \"object\"}", 1), "c.yaml", renamePatch("x")+replaced, "kustomization.yaml", both), dropped},
		"a marker in a comment behind a value":  {with(two, "c.yaml", renamePatch("x")+"spec:\n  containers:\n    - name: c\n      image: c:2.0 # {\"$imagepolicy\": \"ns:c\"}\n", "kustomization.yaml", both), declared},
		"another version by a replacement":      {inBase("replacements:\n  - source: {kind: ConfigMap, fieldPath: data.v}\n    targets: [{select: {kind: Pod}, fieldPaths: [.apiVersion]}]\n", "base/a.yaml", one["a.yaml"]+"---\n"+two["b.yaml"]+"---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: v, namespace: prod}\ndata: {v: example.com/v1}\n"), bases},
		"another version by a transformer":      {inBase("transformers:\n  - |-\n    apiVersion: builtin\n    kind: PrefixTransformer\n    metadata: {name: t}\n    prefix: example.com/\n    fieldSpecs: [{path: /apiVersion}]\n"), bases},
		"another version by a configuration":    {inBase("configurations: [k.yaml]\nnamespace: example.com\n", "base/k.yaml", "namespace: [{path: apiVersion}]\n"), bases},
		"a version that does not have the kind": {version("apps/v1"), dropped},
	} {
		cases = append(cases, targetCase{name: "a missing key of a container beside a merge patch and " + name, rule: noProbe, files: tc.files, want: tc.want})
	}
	// The patch reaches the resource whose kind changed, not the one that has the kind in its file.
	workload := func(kind, namespace, pid string) string {
		return "apiVersion: apps/v1\nkind: " + kind + "\nmetadata:\n  name: api\n  namespace: " + namespace + "\nspec:\n  template:\n    spec:\n      hostPID: " + pid + "\n"
	}
	const moved = "replacements:\n  - source: {kind: Deployment, fieldPath: metadata.namespace}\n    targets: [{select: {kind: Deployment}, fieldPaths: [metadata.namespace]}]\n"
	for name, change := range map[string]string{
		"a replacement of a dotted path": "  - source: {kind: Deployment, fieldPath: kind}\n    targets: [{select: {kind: StatefulSet}, fieldPaths: [.kind]}]\n",
		"a transformer":                  "transformers:\n  - |-\n    apiVersion: builtin\n    kind: ImageTagTransformer\n    metadata: {name: t}\n    imageTag: {name: StatefulSet, newName: Deployment}\n    fieldSpecs: [{path: /kind, kind: StatefulSet}]\n",
	} {
		cases = append(cases, targetCase{
			name: "a merge patch of a resource whose kind changed by " + name,
			files: map[string]string{"base/a.yaml": workload("Deployment", "prod", "true"), "base/b.yaml": workload("StatefulSet", "dev", "false"), "base/kustomization.yaml": "resources: [a.yaml, b.yaml]\n" + moved + change,
				"merge.yaml": workload("Deployment", "dev", "true"), "kustomization.yaml": "resources: [base]\npatches:\n  - path: merge.yaml\n"},
			want: map[string]string{"Deployment/api": "kustomization.yaml:1 render, base/a.yaml:2 resource"},
		})
	}
	// The first patch takes the label or annotation away that the second one selects.
	for name, tc := range map[string][2]string{
		"a copied label":              {"- op: copy\n  from: /metadata/namespace\n  path: /metadata/labels/app\n", "labelSelector: app=api"},
		"a label":                     {"- op: replace\n  path: /metadata/labels/app\n  value: web\n", "labelSelector: app=api"},
		"an annotation":               {"- op: replace\n  path: /metadata/annotations/app\n  value: web\n", "annotationSelector: app=api"},
		"a removal that has a value":  {"- op: remove\n  path: /metadata/labels/app\n  value: api\n", "labelSelector: app=api"},
		"a moved label":               {"- op: move\n  from: /metadata/labels/app\n  path: /metadata/annotations/old\n", "labelSelector: app=api"},
		"a removed label":             {renamePatch("api") + "  labels: {app: null}\n", "labelSelector: app=api"},
		"a removed annotation":        {renamePatch("api") + "  annotations: {app: null}\n", "annotationSelector: app=api"},
		"replaced labels":             {renamePatch("api") + "  labels: {$patch: replace, tier: front}\n", "labelSelector: app=api"},
		"no labels":                   {renamePatch("api") + "  labels: null\n", "labelSelector: app=api"},
		"a merged label":              {renamePatch("api") + "  labels: {app: web}\n", "labelSelector: app=api"},
		"a merged annotation":         {renamePatch("api") + "  annotations: {app: web}\n", "annotationSelector: app=api"},
		"the metadata of a directive": {renamePatch("api") + "  namespace: prod\n  $patch: replace\n", "labelSelector: app=api"},
		"a directive":                 {"$patch: replace\n" + on[:strings.Index(on, "  labels")] + on[strings.Index(on, "spec:"):], "annotationSelector: app=api"},
	} {
		cases = append(cases, targetCase{
			name: "a selector that no longer matches after " + name,
			files: map[string]string{"pid.yaml": targetPatch, "a.yaml": on, "change.yaml": tc[0],
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: change.yaml\n    target: {kind: Pod}\n  - path: pid.yaml\n    target: {" + tc[1] + "}\n"},
			want: map[string]string{"api": map[bool]string{true: "a.yaml:9 field", false: "a.yaml:2 resource"}[strings.Contains(tc[0], "web")]}, // known when the patch states the value
		})
	}
	return cases
}

// replacePodName is a replacement that names a Pod after one of its own fields.
func replacePodName(field, name string) string {
	return "replacements:\n  - source: {kind: Pod, name: " + name + ", fieldPath: " + field + "}\n    targets:\n      - select: {kind: Pod, name: " + name + "}\n        fieldPaths: [metadata.name]\n"
}

// podSchema has no merge key for the containers of a Pod, so kustomize replaces the list.
const podSchema = `{"definitions": {"Pod": {"type": "object", "x-kubernetes-group-version-kind": [{"group": "", "kind": "Pod", "version": "v1"}],
  "properties": {"spec": {"type": "object", "properties": {"containers": {"type": "array", "items": {"type": "object"}}}}}}}}`

func clusterRole(namespace, verb string) string {
	return "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: reader\n" + namespace + "rules:\n  - {apiGroups: [\"\"], resources: [pods], verbs: [" + verb + "]}\n"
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

// A search for the authored line that was cut short names no line, since a patch it did not see may have set the value.
func TestKustomizeLineSearchThatIsCutShort(t *testing.T) {
	root := t.TempDir()
	on := strings.Replace(targetPod("api", "prod", ""), "hostPID: false", "hostPID: true", 1)
	writeTree(t, root, map[string]string{"a.yaml": on,
		"merge.yaml":         renamePatch("api") + strings.ReplaceAll(wideMapping(2*stepsPerContextCheck), ", ", "\n") + "\nspec:\n  hostPID: true\n",
		"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: merge.yaml\n    target: {kind: Pod}\n"})
	a := buildKustomizeAttribution(t.Context(), root, root)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	doc := k8sDoc{Kind: "Pod"}
	doc.Metadata.Name, doc.Metadata.Namespace = "api", "prod"
	if file, line, location := a.resolveField(ctx, "k")(doc, yamlNode(t, on), 9, "kubernetes-host-pid", "Pod/api"); file != "a.yaml" || line != 2 || location != "resource" {
		t.Errorf("the finding points at %s:%d %s", file, line, location)
	}
}

// A declaration that takes too much work leaves its file incomplete.
func TestKustomizeDeclarationThatTakesTooMuchWork(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"a.yaml": renamePatch("api") + "  annotations: {\"<<\": x, " + wideMapping(12_000) + "}\n---\n" + targetPod("web", "prod", "")})
	if out, complete := declarationsIn(t.Context(), root, root+"/a.yaml"); complete || len(out) != 1 || out[0].declaredName != "web" {
		t.Errorf("%d declarations, complete: %v", len(out), complete)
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
