package misconfig

import (
	"maps"
	"strconv"
	"strings"
	"testing"
)

// Only the resources whose name or namespace can change are marked, and only what was not read marks more.
func TestKustomizeIdentityChanges(t *testing.T) {
	const (
		label = "labels: {team: core}\nfieldSpecs:\n  - {path: metadata/labels, create: true}\n"
		names = "prefix: dev-\nfieldSpecs:\n  - {path: metadata/name, kind: Service}\n"
	)
	inline := func(transformer string) string {
		return "transformers:\n  - |-\n    " + strings.ReplaceAll(strings.TrimSpace(transformer), "\n", "\n    ") + "\n"
	}
	replace := func(target string) string {
		return "replacements:\n  - source: {kind: Service, fieldPath: metadata.labels.app}\n    targets: [" + target + "]\n"
	}
	for name, tc := range map[string]struct {
		more string
		want map[string]string // what changed, by declared name
	}{
		"nothing":                      {},
		"labels":                       {more: inline(builtin("LabelTransformer", label))},
		"a file that sets labels":      {more: "transformers: [label.yaml]\n"},
		"replicas":                     {more: inline(builtin("ReplicaCountTransformer", "replica: {name: api, count: 2}\nfieldSpecs:\n  - {path: spec/replicas}\n"))},
		"an external transformer":      {more: inline(strings.Replace(builtin("LabelTransformer", label), "builtin", "example.com/v1", 1)), want: map[string]string{"api": "unread", "web": "unread", "front": "unread"}},
		"a transformer without a file": {more: "transformers: [none.yaml]\n", want: map[string]string{"api": "unread", "web": "unread", "front": "unread"}},
		"a namespace":                  {more: inline(strings.Replace(builtin("NamespaceTransformer", "fieldSpecs:\n  - {path: metadata/namespace, create: true}\n"), "name: t", "name: t, namespace: dev", 1))},
		"a namespace for some":         {more: inline(strings.Replace(builtin("NamespaceTransformer", "unsetOnly: true\n"), "name: t", "name: t, namespace: dev", 1)), want: map[string]string{"api": "moved", "web": "moved", "front": "moved"}},
		"a prefix for one kind":        {more: inline(builtin("PrefixTransformer", names)), want: map[string]string{"front": "renamed"}},
		"a prefix of a slashed path":   {more: inline(builtin("PrefixTransformer", strings.Replace(names, "metadata/name", "/metadata/name", 1))), want: map[string]string{"front": "renamed"}},
		"a prefix for no name":         {more: inline(builtin("PrefixTransformer", "prefix: dev-\n"))},
		"a suffix for every kind":      {more: inline(builtin("SuffixTransformer", strings.Replace(names, ", kind: Service", "", 1))), want: map[string]string{"api": "renamed", "web": "renamed", "front": "renamed"}},
		"a replaced name":              {more: replace("{select: {kind: Pod, name: api}, fieldPaths: [metadata.name]}"), want: map[string]string{"api": "renamed"}},
		"a name replaced by default":   {more: replace("{select: {name: web}}"), want: map[string]string{"web": "renamed"}},
		"a replaced namespace":         {more: replace("{select: {kind: Service}, fieldPaths: [spec.x, metadata.namespace]}"), want: map[string]string{"front": "moved"}},
		"replaced metadata":            {more: replace("{select: {kind: Service}, fieldPaths: [metadata]}"), want: map[string]string{"front": "renamed moved"}},
		"another replaced field":       {more: replace("{select: {kind: Pod}, fieldPaths: [metadata.labels.app]}")},
		"a rejected kind":              {more: replace("{select: {namespace: prod}, reject: [{kind: Pod}], fieldPaths: [metadata.name]}"), want: map[string]string{"front": "renamed"}},
		"a rejected name":              {more: replace("{select: {kind: Pod}, reject: [{name: api, namespace: prod}], fieldPaths: [metadata.name]}"), want: map[string]string{"web": "renamed"}},
		"a rejected label":             {more: replace("{select: {kind: Pod, name: api}, reject: [{labelSelector: app=other}], fieldPaths: [metadata.name]}"), want: map[string]string{"api": "renamed"}},
		"replacements in a file":       {more: "replacements: [{path: list.yaml}, {path: one.yaml}]\n", want: map[string]string{"front": "renamed", "web": "renamed"}},
		"replacements without a file":  {more: "replacements: [{path: none.yaml}]\n", want: map[string]string{"api": "renamed moved", "web": "renamed moved", "front": "renamed moved"}},
		"a file that names itself":     {more: "replacements: [{path: self.yaml}]\n", want: map[string]string{"api": "renamed moved", "web": "renamed moved", "front": "renamed moved"}},
		"replacements by transformer":  {more: inline(builtin("ReplacementTransformer", replace("{select: {kind: Service}}"))), want: map[string]string{"front": "renamed"}},
		"a patched name":               {more: "patches: [{path: name.yaml, target: {kind: Pod, name: api}}]\n"},
		"a name that may be patched":   {more: "patches: [{path: label.json, target: {kind: Pod}}, {path: name.yaml, target: {labelSelector: app=api}}]\n", want: map[string]string{"api": "renamed", "web": "renamed"}},
		"a removed name":               {more: "patches: [{path: remove.json, target: {kind: Pod, name: api}}]\n", want: map[string]string{"api": "renamed"}},
		"an unread patch":              {more: "patches: [{path: none.yaml, target: {kind: Pod, name: api}}]\n", want: map[string]string{"api": "unread"}},
		"an unread patch transformer":  {more: inline(builtin("PatchTransformer", "path: none.yaml\ntarget: {name: web}\n")), want: map[string]string{"web": "unread"}},
		"an unread patch of no target": {more: "patches: [{path: none.yaml}]\n", want: map[string]string{"api": "unread", "web": "unread", "front": "unread"}},
	} {
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"all.yaml": targetPod("api", "prod", "app: api") + "---\n" + targetPod("web", "prod", "app: web") + "---\n" + service, "label.yaml": "# labels\n---\n" + builtin("LabelTransformer", label),
			"self.yaml": "- path: self.yaml\n", "label.json": `[{"op": "copy", "from": "/metadata/name", "path": "/metadata/labels/app"}]`, "remove.json": `[{"op": "remove", "path": "/metadata/name"}]`,
			"name.yaml": "- {op: replace, path: /metadata/name, value: other}\n",
			"list.yaml": strings.TrimPrefix(replace("{select: {kind: Service}}"), "replacements:\n"), "one.yaml": "source: {kind: Service}\ntargets: [{select: {name: web}}]\n",
			"kustomization.yaml": "resources: [all.yaml]\n" + tc.more,
		})
		got := map[string]string{}
		for _, r := range buildKustomizeAttribution(t.Context(), root, root).byKey {
			var what []string
			if r.changed.name {
				what = append(what, "renamed")
			}
			if r.changed.namespace {
				what = append(what, "moved")
			}
			if r.unsure {
				what = append(what, "unread")
			}
			if what != nil {
				got[r.declaredName] = strings.Join(what, " ")
			}
		}
		if !maps.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

// A patch without a target names its resource by a key that kustomize recorded.
func TestKustomizeKeysThatAreCertain(t *testing.T) {
	name := k8sEdits{name: true}
	for what, tc := range map[string]struct {
		change func(*k8sAttrResource)
		want   [3]bool
	}{
		"a prefix":                     {func(r *k8sAttrResource) { r.rename("", "dev-", "") }, [3]bool{true, true}},
		"a prefix, then a patch":       {func(r *k8sAttrResource) { r.rename("", "dev-", ""); r.mark(name, true) }, [3]bool{true, true, true}},
		"a prefix, then a replacement": {func(r *k8sAttrResource) { r.rename("", "dev-", ""); r.mark(name, false) }, [3]bool{true, false, true}},
		"a patch, then a prefix":       {func(r *k8sAttrResource) { r.mark(name, true); r.rename("", "dev-", "") }, [3]bool{true, false, true}},
		"a replacement, then a prefix": {func(r *k8sAttrResource) { r.mark(name, false); r.rename("", "dev-", "") }, [3]bool{false, false, true}},
		"a label":                      {func(r *k8sAttrResource) { r.mark(k8sEdits{labels: true}, true) }, [3]bool{true, false}},
		"a namespace":                  {func(r *k8sAttrResource) { r.mark(k8sEdits{namespace: true}, true) }, [3]bool{true, false}},
	} {
		r := k8sAttrResource{kind: "Pod", key: "Pod\x00prod\x00api"}
		tc.change(&r)
		if got := [3]bool{r.hasKey("Pod\x00prod\x00api"), r.hasKey("Pod\x00prod\x00dev-api"), r.mayHaveKey("Pod\x00prod\x00other")}; got != tc.want {
			t.Errorf("%s: declared, prefixed and any key %v, want %v", what, got, tc.want)
		}
	}
}

// A merge patch without a target reaches one resource, so the only one that can have the key it names is that resource.
func TestKustomizeMergePatchOfAnUnknownName(t *testing.T) {
	const renamed = "resources: [a.yaml]\nreplacements:\n  - source: {kind: Pod, fieldPath: metadata.labels.app}\n    targets:\n      - {select: {kind: Pod}, fieldPaths: [metadata.name]}\n"
	one := targetPod("api", "prod", "app: core")
	for name, tc := range map[string]struct {
		base, resources, patches, inner string
		pinned                          bool
	}{
		"the only resource":                             {base: one, pinned: true},
		"beside a certain one":                          {base: one, resources: "b.yaml", pinned: true},
		"beside a generated one":                        {base: one, resources: "b.yaml]\nconfigMapGenerator: [{name: c}", pinned: true},
		"two that were renamed":                         {base: one + "---\n" + targetPod("web", "prod", "app: web")},
		"beside one that is not read":                   {base: one, resources: "none.yaml"},
		"after an unread patch":                         {base: one, resources: "b.yaml", patches: "  - {path: none.yaml, target: {name: web}}\n"},
		"after an op on a kind before another document": {base: one, resources: "b.yaml", patches: "  - target: {kind: Job}\n    patch: |\n      - {op: replace, path: /kind, value: Pod}\n      ---\n      - {op: test, path: /kind, value: Pod}\n"},
		"after an op on a kind by a merge key":          {base: one, resources: "b.yaml", patches: "  - target: {kind: Job}\n    patch: |\n      - &r {op: replace, path: /spec, value: {}}\n      - {<<: *r, path: /kind, value: Pod}\n"},
		"after a change of a kind in a second document": {base: one, resources: "b.yaml, c.yaml", patches: "  - options: {allowKindChange: true}\n    patch: |\n      " + strings.ReplaceAll(relabel("web")+"---\n"+relabel("cache"), "\n", "\n      ") + "\n"},
		"after a file of replacements that is not read": {base: one, resources: "unread"},
		"after a test of a kind":                        {base: one, resources: "b.yaml", patches: "  - {path: test.yaml, target: {kind: Pod}}\n", pinned: true},
		"after an op on a kind":                         {base: one, resources: "b.yaml", patches: "  - {path: kind.yaml, target: {kind: Job}}\n"},
		"after a transformer of a kind":                 {base: one, resources: "inner", inner: "transformers:\n  - |-\n    apiVersion: builtin\n    kind: PrefixTransformer\n    metadata: {name: t}\n    prefix: x\n    fieldSpecs: [{path: kind}]\n"},
		"after a transformer of another field":          {base: one, resources: "inner", inner: "transformers:\n  - |-\n    apiVersion: builtin\n    kind: PrefixTransformer\n    metadata: {name: t}\n    prefix: x\n    fieldSpecs: [{path: spec/x}]\n", pinned: true},
		"after an unread patch of another kind":         {base: one, resources: "inner", patches: "  - {path: none.yaml, target: {kind: Job}}\n"},
		"after a configuration that is not read":        {base: one, resources: "inner", inner: "configurations: [none.yaml]\n"},
		"after a configuration of a kind":               {base: one, resources: "inner", inner: "configurations: [refs.yaml, kind.yaml]\n"},
		"after a configuration with an aliased path":    {base: one, resources: "inner", inner: "configurations: [alias.yaml]\n"},
		"after a configuration with a binary path":      {base: one, resources: "inner", inner: "configurations: [binary.yaml]\n"},
		"after a configuration with a binary key":       {base: one, resources: "inner", inner: "configurations: [key.yaml]\n"},
		"after a configuration of name references":      {base: one, resources: "inner", inner: "configurations: [refs.yaml]\n", pinned: true},
		"after a change of a kind":                      {base: one, resources: "b.yaml", patches: "  - {path: job.yaml, target: {kind: Pod}, options: {allowKindChange: true}}\n"},
	} {
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"base/a.yaml": tc.base, "base/kustomization.yaml": renamed, "b.yaml": targetPod("web", "prod", ""),
			"inner/job.yaml": "apiVersion: batch/v1\nkind: Job\nmetadata: {name: job, namespace: prod}\n", "inner/kustomization.yaml": "resources: [job.yaml]\n" + tc.inner,
			"inner/refs.yaml":   "nameReference:\n  - kind: ConfigMap\n    version: v1\n    fieldSpecs: [{path: spec/config/name, kind: Job}]\n",
			"inner/kind.yaml":   "commonLabels: [{Path: /kind, create: true}]\n",
			"inner/alias.yaml":  "x: &p kind\nnamePrefix: [{path: *p}]\n",
			"inner/binary.yaml": "namePrefix: [{path: !!binary a2luZA==}]\n",
			"inner/key.yaml":    "namePrefix: [{!!binary cGF0aA==: kind}]\n",
			"c.yaml":            targetPod("cache", "prod", ""), "test.yaml": "- {op: test, path: /kind, value: Pod}\n",
			"kind.yaml": "- {op: replace, path: /kind, value: Pod}\n", "job.yaml": strings.Replace(relabel("x"), "Pod", "Job", 1),
			"merge.yaml":                renamePatch("core") + "  namespace: prod\nspec: {hostPID: true}\n",
			"unread/kustomization.yaml": "resources: [../job.yaml]\nreplacements: [{path: none.yaml}]\n",
			"kustomization.yaml":        "resources: [base, " + tc.resources + "]\npatches:\n" + tc.patches + "  - {path: merge.yaml}\n",
		})
		r := buildKustomizeAttribution(t.Context(), root, root).byKey["Pod\x00prod\x00api"]
		if pinned := r.patches != nil && r.patches.file == "merge.yaml"; pinned != tc.pinned {
			t.Errorf("%s: followed %v, want %v", name, pinned, tc.pinned)
		}
	}
}

// A level that was not read may bring a schema, and a component or patch that was not read may change a kind.
func TestKustomizeInputThatIsNotRead(t *testing.T) {
	for more, want := range map[string][2]bool{
		"resources: [a.yaml]\n": {}, "resources: [a.yaml, none]\n": {true}, "resources: [a.yaml, ../../outside]\n": {true}, "resources: [a.yaml, broken]\n": {true},
		"resources: [a.yaml]\ncomponents: [none]\n": {true, true}, "resources: [a.yaml]\npatches: [{path: none.yaml}]\n": {false, true},
	} {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"a.yaml": targetPod("api", "prod", ""), "broken/kustomization.yaml": "resources: {}\n", "kustomization.yaml": more})
		if a := buildKustomizeAttribution(t.Context(), root, root); a.ownSchema != want[0] || a.kindChanged != want[1] {
			t.Errorf("%q: another schema %v, another kind %v, want %v", more, a.ownSchema, a.kindChanged, want)
		}
	}
}

// The labels and annotations of a resource are followed up to a number of them, and are unknown behind it.
func TestKustomizeKnownPairsAreLimited(t *testing.T) {
	for _, field := range []string{"labels", "annotations"} {
		var r k8sAttrResource
		for i := range maxKnownPairs {
			r.setPair(field, strconv.Itoa(i), "x")
		}
		r.setPair(field, "0", "y")
		if pairs := map[string]map[string]string{"labels": r.labels, "annotations": r.annotations}[field]; r.changed != (k8sEdits{}) || len(pairs) != maxKnownPairs || pairs["0"] != "y" {
			t.Errorf("%s: %d pairs, changed %+v", field, len(pairs), r.changed)
		}
		r.setPair(field, "more", "x")
		if want := (k8sEdits{labels: field == "labels", annotations: field == "annotations"}); r.changed != want || len(r.labels)+len(r.annotations) != maxKnownPairs {
			t.Errorf("%s behind the limit: changed %+v, want %+v", field, r.changed, want)
		}
	}
}
