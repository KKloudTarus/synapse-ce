package misconfig

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func testSteps() *nodeSteps { return newNodeSteps(context.Background(), 0) }

// costlyList is a small List whose every item merges one long sequence, which takes more steps than its size allows.
func costlyList() string {
	return "apiVersion: v1\nkind: List\nm: &m {a: 1}\nx: &s [*m" + strings.Repeat(", *m", 20_000) + "]\nitems:\n" + strings.Repeat("  - {<<: *s}\n", 10_000)
}

func TestNodeStepsStopAWalk(t *testing.T) {
	steps := testSteps()
	if !steps.take(minNodeSteps-1) || steps.take(1) || !steps.spent() || !steps.over || steps.take(1) {
		t.Error("the floor is not the limit of an empty file")
	}
	if grown := newNodeSteps(t.Context(), 10); grown.left != minNodeSteps+10*nodeStepsPerByte {
		t.Errorf("%d steps for ten bytes", grown.left)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	steps = newNodeSteps(ctx, 0)
	for range stepsPerContextCheck - 1 {
		steps.take(1)
	}
	if steps.spent() || steps.take(1) || !steps.spent() {
		t.Error("a cancelled walk went on past the next check")
	}
}

// An object without aliases spends nothing. Any other one may spend half of what is left, so there is always more.
func TestNodeStepsForEachObject(t *testing.T) {
	plain, repeats := yamlNode(t, "{a: [1, 2], b: {<<: {c: 1}}}"), yamlNode(t, "[&a 1, *a]")
	steps := testSteps()
	for range 2 {
		before := steps.left
		steps.start(repeats, false)
		if steps.take(before); !steps.spent() || !steps.over || steps.left != before/2 {
			t.Errorf("%d of %d steps left behind an object that repeats itself", steps.left, before)
		}
		before = steps.left
		if steps.start(plain, false); !steps.take(before) || steps.spent() || steps.left != before {
			t.Errorf("%d of %d steps left behind a plain object", steps.left, before)
		}
		if steps.start(plain, true); steps.take(before) {
			t.Error("a plain object that an alias led to was free")
		}
	}
	for steps.left > 1 {
		steps.take(steps.left)
		steps.start(repeats, false)
	}
	if steps.over = false; steps.left != 1 {
		t.Fatalf("%d steps left", steps.left)
	}
	if steps.start(repeats, false); !steps.over {
		t.Error("an object that could not be read is not reported")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	steps = newNodeSteps(ctx, 0)
	if steps.start(plain, false); steps.take(stepsPerContextCheck) || !steps.spent() {
		t.Error("a cancelled walk over a plain object went on")
	}
}

func yamlNode(t *testing.T, body string) *yaml.Node {
	t.Helper()
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(body), &node); err != nil {
		t.Fatal(err)
	}
	return &node
}

// A wide mapping decodes to what the decoder alone makes of it, and its node is unchanged after that.
func TestDecodeOfWideMappings(t *testing.T) {
	var keys []string
	for i := range 3*maxPairs + 5 {
		keys = append(keys, fmt.Sprintf("k%d: v%d", i, i))
	}
	wide := strings.Join(keys, ", ")
	for name, body := range map[string]string{
		"scalars":              "data: {" + wide + ", n: 1, 2: b, t: true, z: null}",
		"own key over a merge": "x: &x {k1: merged, m: merged}\ndata: {<<: *x, " + wide + "}",
		"merges in order":      "x: &x {k1: x, m: x}\ny: &y {m: y, n: y}\ndata: {" + wide + ", <<: [*x, *y, {o: z}]}",
		"merged itself":        "x: &x {" + wide + "}\ndata: {<<: *x, k1: own}",
		"in a wide mapping":    "{" + wide + ", data: {" + wide + "}, kind: ConfigMap}",
		"a key twice":          "data: {" + wide + ", k7: again}",
		"a quoted merge key":   "x: &x {m: 1}\ndata: {" + wide + ", \"<<\": a}",
		"a merge of a scalar":  "data: {" + wide + ", <<: 1}",
		"a merge of nothing":   "data: {" + wide + ", <<: }",
		"a sequence as key":    "data: {" + wide + ", [a, b]: 1}",
		"two aliases":          "x: &x {" + wide + "}\ndata: *x\nstringData: *x",
	} {
		node, untouched := yamlNode(t, body), yamlNode(t, body)
		var got, want struct {
			Kind       string
			Data       map[string]any
			StringData any `yaml:"stringData"`
		}
		err, wantErr := testSteps().decode(node, &got), untouched.Decode(&want)
		if (err == nil) != (wantErr == nil) || err == nil && !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %d keys and %v, want %d and %v", name, len(got.Data), err, len(want.Data), wantErr)
		}
		if !reflect.DeepEqual(node, untouched) {
			t.Errorf("%s: the node changed", name)
		}
	}
}

// A wide mapping takes steps in proportion to its size.
func TestStepsOfAWideMapping(t *testing.T) {
	steps := testSteps()
	var out map[string]int
	if err := steps.decode(yamlNode(t, "{"+wideMapping(15_000)+"}"), &out); err != nil || len(out) != 15_000 {
		t.Fatalf("%d keys, %v", len(out), err)
	}
	if used := minNodeSteps - steps.left; used > 100*15_000 {
		t.Errorf("%d steps for 15,000 keys", used)
	}
}

func wideMapping(n int) string {
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf("k%d: 1", i)
	}
	return strings.Join(keys, ", ")
}

// Large objects without aliases have no limit: a privileged Pod beside them is found wherever they are.
func TestLargePlainObjectsAreReadInFull(t *testing.T) {
	config := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: big, namespace: prod}\ndata: {" + wideMapping(15_000) + "}\n"
	pod := workloadObject("v1", "Pod", "a")
	safe := strings.Replace(pod, "privileged: true", "privileged: false", 1)
	overlay := map[string]string{"kustomization.yaml": "resources: [all.yaml]\npatches:\n  - path: patch.yaml\n    target: {kind: Pod}\n",
		"all.yaml": config + "---\n" + safe, "patch.yaml": "- op: replace\n  path: /spec/containers/1/securityContext/privileged\n  value: true\n"}
	for name, tc := range map[string]struct {
		files  map[string]string
		render string
		want   string
	}{
		"documents":  {files: map[string]string{"all.yaml": config + "---\n" + pod}, want: "all.yaml"},
		"a List":     {files: map[string]string{"all.yaml": listOf(config, pod)}, want: "all.yaml"},
		"an overlay": {files: overlay, render: config + "---\n" + pod, want: "patch.yaml"},
	} {
		root := t.TempDir()
		writeTree(t, root, tc.files)
		report, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(tc.render)}).ScanConfigsReport(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		if hit := countRule(report.Findings, "kubernetes-privileged"); len(hit) != 1 || hit[0].File != tc.want || report.UnassessedInputs != 0 {
			t.Errorf("%s: %+v and %v, want one finding in %s", name, hit, report.UnassessedReasons, tc.want)
		}
	}
}

// A merged sequence costs a step for each mapping it names, also when the mapping is empty.
func TestNodeStepsForMergedMappings(t *testing.T) {
	var node yaml.Node
	if err := yaml.Unmarshal([]byte("m: &m {}\nx: {<<: [*m"+strings.Repeat(", *m", 999)+"]}\n"), &node); err != nil {
		t.Fatal(err)
	}
	steps := testSteps()
	if value := mappingValue(steps, node.Content[0].Content[3], "kind"); value != nil || minNodeSteps-steps.left < 1_000 {
		t.Errorf("found %v in %d steps", value, minNodeSteps-steps.left)
	}
}

// A walk spends what decoding costs: each repeated node, the length of a scalar and the comparison of keys.
func TestNodeStepsForDecoding(t *testing.T) {
	cost := func(body string) int {
		var node yaml.Node
		if err := yaml.Unmarshal([]byte(body), &node); err != nil {
			t.Fatal(err)
		}
		steps := testSteps()
		_ = steps.decode(&node, new(any))
		return minNodeSteps - steps.left
	}
	long, narrow := "["+strings.Repeat("1", 8_000)+"]", "{"+wideMapping(maxPairs)+"}"
	for name, tc := range map[string]struct {
		body     string
		at, most int
	}{
		"an alias costs what it names": {"[&a [1, 2, 3], *a, *a]", 14, 14},
		"a long scalar":                {long, 1_000, 1_010},
		"the keys of a mapping":        {narrow, maxPairs * maxPairs / 16, maxPairs*maxPairs/16 + 3*maxPairs},
		"a mapping that names itself":  {"&a {k: *a}", minNodeSteps, minNodeSteps},
	} {
		if got := cost(tc.body); got < tc.at || got > tc.most {
			t.Errorf("%s: %d steps, want %d to %d", name, got, tc.at, tc.most)
		}
	}
}

// Large ordinary input stays far below the limit, also when it is one dense List.
func TestOrdinaryListStaysFarBelowTheStepLimit(t *testing.T) {
	var objects []string
	for range 100 {
		objects = append(objects, listObjects()...)
	}
	body := []byte(listOf(objects...))
	var node yaml.Node
	if err := yaml.Unmarshal(body, &node); err != nil {
		t.Fatal(err)
	}
	steps := newNodeSteps(t.Context(), len(body))
	limit := steps.left
	out, found := k8sScanResult{policyNamespaces: map[string]struct{}{}, secretReaders: map[string]k8sRoleFact{}}, 0
	complete := eachK8sObject(steps, &node, func(object k8sObject) {
		found++
		out.addObject(steps, "list.yaml", object, nil, nil)
	})
	if used := limit - steps.left; !complete || found != len(objects) || used > limit/3 {
		t.Errorf("%d of %d objects took %d of %d steps", found, len(objects), used, limit)
	}
}

// One object that takes too much work costs no other object its findings, before or behind it.
func TestObjectThatTakesTooMuchWork(t *testing.T) {
	pod := func(name string) string { return workloadObject("v1", "Pod", name) }
	costly := "apiVersion: v1\nkind: Pod\nm: &m {a: 1}\nx: &s [*m" + strings.Repeat(", *m", 4_000) + "]\ny: [" + strings.Repeat("{<<: *s}, ", 4_000) + "]\n"
	aliased := strings.Replace(pod("c"), "name: c\n", "name: &n c\n  labels: {app: *n}\n", 1)
	for name, body := range map[string]string{
		"documents": pod("a") + "---\n" + costly + "---\n" + costly + "---\n" + pod("b") + "---\n" + aliased,
		"a List":    listOf(pod("a"), costly, pod("b"), aliased),
	} {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"all.yaml": body})
		report, err := New().ScanConfigsReport(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		if hit := countRule(report.Findings, "kubernetes-privileged"); len(hit) != 3 {
			t.Errorf("%s: %+v, want the three small Pods", name, hit)
		}
		if reasons := report.UnassessedReasons; len(reasons) != 1 || !strings.Contains(reasons[0], "takes too much work") || !strings.HasSuffix(reasons[0], ": all.yaml") {
			t.Errorf("%s: reasons %q", name, reasons)
		}
	}
}

// One resource that takes too much work does not cost the others of its overlay their findings or their patches.
func TestKustomizeOutputThatTakesTooMuchWork(t *testing.T) {
	pod := workloadObject("v1", "Pod", "a")
	root := t.TempDir()
	writeTree(t, root, map[string]string{"kustomization.yaml": "resources: [bad.yaml, pod.yaml]\n", "bad.yaml": costlyList(), "pod.yaml": pod})
	report, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(costlyList() + "---\n" + pod)}).ScanConfigsReport(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if hit := countRule(report.Findings, "kubernetes-privileged"); len(hit) != 1 || hit[0].File != "pod.yaml" || hit[0].Location != ports.MisconfigLocationField {
		t.Errorf("findings %+v, want one on its field in pod.yaml", hit)
	}
	if reasons := strings.Join(report.UnassessedReasons, "\n"); !strings.HasSuffix(reasons, ": kustomization.yaml") {
		t.Errorf("reasons %q", reasons)
	}
}

// A chart keeps the findings of the documents around the one that takes too much work, which it reports.
func TestHelmOutputThatTakesTooMuchWork(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
	mustWrite(t, filepath.Join(root, "templates", "all.yaml"), "kind: Pod\n")
	const source = "---\n# Source: app/templates/all.yaml\n"
	rendered := source + workloadObject("v1", "Pod", "a") + source + costlyList() + source + workloadObject("v1", "Pod", "b")
	report, err := New().WithHelmRunner(renderingRunner{rendered: []byte(rendered)}).ScanConfigsReport(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if hit := countRule(report.Findings, "kubernetes-privileged"); len(hit) != 2 || hit[0].File != "templates/all.yaml" {
		t.Errorf("findings %+v, want two on templates/all.yaml", hit)
	}
	if reasons := strings.Join(report.UnassessedReasons, "\n"); !strings.HasSuffix(reasons, ": Chart.yaml") {
		t.Errorf("reasons %q", reasons)
	}
}

// A patch that was not read may have set anything, so findings keep the declaration of the resource.
func TestKustomizePatchThatWasNotRead(t *testing.T) {
	pod := targetPod("api", "prod", "")
	bomb := "apiVersion: v1\nkind: Pod\nmetadata: {name: api, namespace: prod}\nm: &m {a: 1}\nx: &s [*m" + strings.Repeat(", *m", 4_000) + "]\ny: [" + strings.Repeat("{<<: *s}, ", 4_000) + "]\nspec: {hostPID: true}\n"
	for name, patch := range map[string]string{"too much work": bomb, "broken": "kind: Pod\n\t- x\n", "no patch": "text\n"} {
		for _, list := range []string{"patches: [{path: pid.yaml}, {path: bad.yaml}]\n", "patches: [{path: pid.yaml}]\npatchesStrategicMerge: [bad.yaml]\n", "patches: [{path: pid.yaml}]\npatchesJson6902: [{path: bad.yaml}]\n"} {
			root := t.TempDir()
			writeTree(t, root, map[string]string{"a.yaml": pod, "bad.yaml": patch, "pid.yaml": renamePatch("api") + "  namespace: prod\nspec:\n  hostPID: true\n", "kustomization.yaml": "resources: [a.yaml]\n" + list})
			render := strings.Replace(pod, "hostPID: false", "hostPID: true", 1)
			got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(render)}).ScanConfigs(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if hit := countRule(got, "kubernetes-host-pid"); len(hit) != 1 || hit[0].File != "a.yaml" || hit[0].Location != ports.MisconfigLocationResource {
				t.Errorf("%s, %s: %+v, want the declaration in a.yaml", name, strings.TrimSpace(list), hit)
			}
		}
	}
}
