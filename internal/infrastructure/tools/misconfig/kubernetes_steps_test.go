package misconfig

import (
	"context"
	"path/filepath"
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
	if !steps.take(minNodeSteps-1) || steps.take(1) || !steps.spent() || steps.take(1) {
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
		steps.takeDecode(&node)
		return minNodeSteps - steps.left
	}
	long, wide := "["+strings.Repeat("1", 8_000)+"]", "{"+strings.Repeat("a, ", 800)+"a}"
	for name, tc := range map[string]struct {
		body     string
		at, most int
	}{
		"an alias costs what it names": {"[&a [1, 2, 3], *a, *a]", 14, 14},
		"a long scalar":                {long, 1_000, 1_010},
		"a wide mapping":               {wide, 10_000, 14_000},
		"a mapping that names itself":  {"&a {k: *a}", 1_000, 3 * maxLocatorDepth},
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
	found, complete := k8sObjects(steps, &node)
	var out k8sScanResult
	out.policyNamespaces, out.secretReaders = map[string]struct{}{}, map[string]k8sRoleFact{}
	for _, object := range found {
		out.addObject(steps, "list.yaml", object, nil, nil)
	}
	if used := limit - steps.left; !complete || len(found) != len(objects) || used > limit/3 {
		t.Errorf("%d of %d objects took %d of %d steps", len(found), len(objects), used, limit)
	}
}

// One resource that takes too much work does not cost the other files of its overlay their findings.
func TestKustomizeOutputThatTakesTooMuchWork(t *testing.T) {
	pod := workloadObject("v1", "Pod", "a")
	root := t.TempDir()
	writeTree(t, root, map[string]string{"kustomization.yaml": "resources: [bad.yaml, pod.yaml]\n", "bad.yaml": costlyList(), "pod.yaml": pod})
	report, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(costlyList() + "---\n" + pod)}).ScanConfigsReport(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if hit := countRule(report.Findings, "kubernetes-privileged"); len(hit) != 1 || hit[0].File != "pod.yaml" {
		t.Errorf("findings %+v, want one on pod.yaml", hit)
	}
	reasons := strings.Join(report.UnassessedReasons, "\n")
	if !strings.Contains(reasons, ": bad.yaml") || !strings.Contains(reasons, "the kustomize output takes too much work") {
		t.Errorf("reasons %q", reasons)
	}
}

// A chart keeps the findings read before the document that takes too much work, and says the rest was not read.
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
	if hit := countRule(report.Findings, "kubernetes-privileged"); len(hit) != 1 || hit[0].File != "templates/all.yaml" {
		t.Errorf("findings %+v, want one on templates/all.yaml", hit)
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
