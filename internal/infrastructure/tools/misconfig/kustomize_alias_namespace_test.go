package misconfig

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"gopkg.in/yaml.v3"
)

func TestKustomizeNestedAliasFieldLocation(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"pod.yaml":           "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n  - name: app\n    image: app:1\n",
		"patch.yaml":         "- op: add\n  path: /metadata/annotations\n  value:\n    ctx: &ctx\n      privileged: true\n- op: add\n  path: /spec/containers/0\n  value:\n    name: app\n    image: app:1\n    securityContext: *ctx\n",
		"kustomization.yaml": "resources: [pod.yaml]\npatches:\n- path: patch.yaml\n  target: {kind: Pod, name: api}\n",
	})
	rendered := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n  - name: app\n    image: app:1\n    securityContext:\n      privileged: true\n")
	got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: rendered}).ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	found := countRule(got, "kubernetes-privileged")
	if len(found) != 1 {
		t.Fatalf("expected one %s finding, got %d", "kubernetes-privileged", len(found))
	}
	f := found[0]
	if f.File != "patch.yaml" || f.Line != 5 || f.Location != ports.MisconfigLocationField {
		t.Fatalf("location %s:%d %s", f.File, f.Line, f.Location)
	}

}

func TestKustomizeAliasCycleDoesNotResolve(t *testing.T) {
	a := &yaml.Node{Kind: yaml.AliasNode}
	a.Alias = a
	steps := newLocateSteps(context.Background())
	if _, _, ok := locatePath(steps, a, []pathSeg{{key: "privileged"}}, 0); ok {
		t.Fatal("cyclic alias resolved")
	}
}

func TestKustomizeNamespaceCopyLeavesSource(t *testing.T) {
	steps := newLocateSteps(context.Background())
	p := k8sPatchLayer{ops: []k8sJSONOp{{verb: "copy", from: [][]string{{"metadata", "namespace"}}, path: []string{"metadata", "annotations", "saved"}}}}
	if _, touches := p.namespaceEffect(steps, false); touches {
		t.Fatal("copy from namespace changed the source")
	}
}

func TestKustomizeNamespaceMoveLocation(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"pod.yaml":           "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: dev\n  annotations: {}\nspec:\n  containers:\n  - name: app\n    image: app:1\n",
		"default.yaml":       "- op: replace\n  path: /metadata/namespace\n  value: default\n",
		"move.yaml":          "- op: move\n  from: /metadata/namespace\n  path: /metadata/annotations/saved\n",
		"kustomization.yaml": "resources: [pod.yaml]\npatches:\n- path: default.yaml\n  target: {kind: Pod, name: api}\n- path: move.yaml\n  target: {kind: Pod, name: api}\n",
	})
	rendered := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  annotations:\n    saved: default\nspec:\n  containers:\n  - name: app\n    image: app:1\n")
	got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: rendered}).ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	found := countRule(got, "kubernetes-default-namespace")
	if len(found) != 1 {
		t.Fatalf("expected one %s finding, got %d", "kubernetes-default-namespace", len(found))
	}
	f := found[0]
	if f.File != "move.yaml" || f.Line != 1 || f.Location != ports.MisconfigLocationField {
		t.Fatalf("location %s:%d %s", f.File, f.Line, f.Location)
	}

}
