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
	"time"

	"gopkg.in/yaml.v3"
)

// listPod is a Pod whose container first is privileged on line 9 and whose container second is not, on line 12.
const listPod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
	"    - name: first\n      securityContext:\n        privileged: true\n" +
	"    - name: second\n      securityContext:\n        privileged: false\n"

// listPodThree adds the container third, privileged on line 15.
const listPodThree = listPod + "    - name: third\n      securityContext:\n        privileged: true\n"

// raiseSecond makes the container at index 1 privileged, on line 3.
const raiseSecond = "- op: replace\n  path: /spec/containers/1/securityContext/privileged\n  value: true\n"

// insertDebug inserts a privileged container at index 0. Its privileged is on line 6.
const insertDebug = "- op: add\n  path: /spec/containers/0\n  value:\n    name: debug\n    securityContext:\n      privileged: true\n"

// mergeItem is a merge patch of the Pod api that gives the list one item.
func mergeItem(list, item string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  " + list + ":\n    - " + item + "\n"
}

// deployment turns a Pod named api into a Deployment of the same spec, two lines further down.
func deployment(pod string) string {
	head, spec, _ := strings.Cut(pod, "spec:\n")
	head = strings.Replace(head, "apiVersion: v1\nkind: Pod\n", "apiVersion: apps/v1\nkind: Deployment\n", 1)
	return head + "spec:\n  template:\n    spec:\n" + indent(spec, 4)
}

// opsToAPI is a kustomization that applies each file in order: an operation list to the Pod api, a merge patch to
// the resource it names. A file is an operation list when its name starts with "ops".
func opsToAPI(files ...string) string {
	out := "resources: [a.yaml]\npatches:\n"
	for _, f := range files {
		out += "  - path: " + f + "\n"
		if strings.HasPrefix(f, "ops") {
			out += "    target: {kind: Pod, name: api}\n"
		}
	}
	return out
}

// listRole is a Role whose two rules grant the verbs given, on lines 9 and 12.
func listRole(first, second string) string {
	return "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: reader\n  namespace: prod\nrules:\n" +
		"  - apiGroups: [\"\"]\n    resources: [pods]\n    verbs: [" + first + "]\n" +
		"  - apiGroups: [\"\"]\n    resources: [pods]\n    verbs: [" + second + "]\n"
}

// roleOps applies ops.yaml to the Role.
const roleOps = "resources: [a.yaml]\npatches:\n  - path: ops.yaml\n    target: {kind: Role, name: reader}\n"

// insertRule inserts a rule at index; its verbs are on line 6.
func insertRule(index string) string {
	return "- op: add\n  path: /rules/" + index + "\n  value:\n    apiGroups: [\"\"]\n    resources: [configmaps]\n    verbs: [list]\n"
}

type listItemCase struct {
	name  string
	rule  string // kubernetes-privileged when empty
	files map[string]string
	want  map[string]string // "file:line location" by resource, in the order of the findings
}

// listItemCases are overlays where a patch adds, removes or moves items of a list that another patch names by
// index. The renders are what the pinned kustomize produces from the same files. Every expected location was read
// off the files by hand: the patch that set the rendered value, or the resource when that cannot be told.
func listItemCases() []listItemCase {
	// Every file a case writes is one its kustomization reads: any other manifest would be scanned on its own.
	plain := map[string]string{"a.yaml": listPod, "ops.yaml": raiseSecond}
	issue := with(plain, "add.yaml", mergeItem("containers", "name: added\n      image: added:1.0"))
	both := map[string]string{"Pod/api container=first": "a.yaml:9 field", "Pod/api container=second": "ops.yaml:3 field"}
	three := map[string]string{"a.yaml": listPodThree, "ops.yaml": raiseSecond}
	removed := map[string]string{"Pod/api container=second": "ops.yaml:3 field", "Pod/api container=third": "a.yaml:15 field"}
	initPod := strings.Replace(listPod, "  containers:\n", "  initContainers:\n", 1) + "  containers:\n    - name: app\n      image: app:1.0\n"
	volumes := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: app\n      image: app:1.0\n  volumes:\n" +
		"    - name: w\n      emptyDir: {}\n    - name: x\n      emptyDir: {}\n    - name: y\n      emptyDir: {}\n"
	labelled := strings.Replace(listPod, "  name: api\n", "  name: api\n  labels: {app: x}\n", 1) +
		"---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  labels: {app: x}\nspec:\n  containers:\n    - name: app\n      image: app:1.0\n"
	ports := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: app\n      image: app:1.0\n      ports:\n" +
		"        - containerPort: 80\n        - containerPort: 443\n"
	return []listItemCase{
		{
			// The issue: the merge patch puts the added container first, so index 1 of the render is first.
			name:  "a merge patch adds an item after an operation named its index",
			files: with(issue, "kustomization.yaml", "resources: [a.yaml]\npatches:\n  - path: ops.yaml\n    target: {kind: Pod, name: api}\n  - path: add.yaml\n"),
			want:  both,
		},
		{
			name:  "an operation names an index of a list nothing else changes",
			files: with(plain, "kustomization.yaml", opsToAPI("ops.yaml")),
			want:  both,
		},
		{
			name: "a merge patch adds a Deployment's container after an operation named its index",
			files: map[string]string{"a.yaml": deployment(listPod), "ops.yaml": strings.Replace(raiseSecond, "/spec/", "/spec/template/spec/", 1),
				"add.yaml":           deployment(mergeItem("containers", "name: added\n      image: added:1.0")),
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: ops.yaml\n    target: {kind: Deployment, name: api}\n  - path: add.yaml\n"},
			want: map[string]string{"Deployment/api container=first": "a.yaml:11 field", "Deployment/api container=second": "ops.yaml:3 field"},
		},
		{
			// The base's operation applies before the overlay's merge patch.
			name: "an overlay adds an item after its base named an index",
			files: map[string]string{"base/a.yaml": listPod, "base/ops.yaml": raiseSecond, "base/kustomization.yaml": opsToAPI("ops.yaml"),
				"add.yaml": mergeItem("containers", "name: added\n      image: added:1.0"), "kustomization.yaml": "resources: [base]\npatches:\n  - path: add.yaml\n"},
			want: map[string]string{"Pod/api container=first": "base/a.yaml:9 field", "Pod/api container=second": "base/ops.yaml:3 field"},
		},
		{
			name: "a merge patch adds an item after an inline operation named its index",
			files: with(issue, "kustomization.yaml", "resources: [a.yaml]\npatches:\n  - target: {kind: Pod, name: api}\n    patch: |-\n"+
				"      - op: replace\n        path: /spec/containers/1/securityContext/privileged\n        value: true\n  - path: add.yaml\n"),
			want: map[string]string{"Pod/api container=first": "a.yaml:9 field", "Pod/api container=second": "kustomization.yaml:7 field"},
		},
		{
			name:  "an operation removes an item after another named its index",
			files: with(three, "ops-remove.yaml", "- op: remove\n  path: /spec/containers/0\n", "kustomization.yaml", opsToAPI("ops.yaml", "ops-remove.yaml")),
			want:  removed,
		},
		{
			name:  "a merge patch deletes an item after an operation named its index",
			files: with(three, "delete.yaml", mergeItem("containers", "name: first\n      $patch: delete"), "kustomization.yaml", opsToAPI("ops.yaml", "delete.yaml")),
			want:  removed,
		},
		{
			// A move is read as writing what it moves, as before: first is at the index it moved it to.
			name:  "an operation moves an item after another named its index",
			files: with(three, "ops-move.yaml", "- op: move\n  from: /spec/containers/0\n  path: /spec/containers/2\n", "kustomization.yaml", opsToAPI("ops.yaml", "ops-move.yaml")),
			want:  map[string]string{"Pod/api container=second": "ops.yaml:3 field", "Pod/api container=third": "a.yaml:15 field", "Pod/api container=first": "ops-move.yaml:1 field"},
		},
		{
			name:  "an operation inserts at an index after another named one",
			files: with(plain, "ops-insert.yaml", insertDebug, "kustomization.yaml", opsToAPI("ops.yaml", "ops-insert.yaml")),
			want:  with(both, "Pod/api container=debug", "ops-insert.yaml:6 field"),
		},
		{
			// The inserted container is found by its name once the merge patch moved it.
			name:  "a merge patch adds an item after an operation inserted one",
			files: with(issue, "ops-insert.yaml", insertDebug, "kustomization.yaml", opsToAPI("ops.yaml", "ops-insert.yaml", "add.yaml")),
			want:  with(both, "Pod/api container=debug", "ops-insert.yaml:6 field"),
		},
		{
			// The index the second operation names already counts the inserted container.
			name: "operations insert an item before they name an index",
			files: with(map[string]string{"a.yaml": listPod}, "ops-both.yaml", "- op: add\n  path: /spec/containers/0\n  value: {name: debug, image: debug:1.0}\n"+
				"- op: replace\n  path: /spec/containers/2/securityContext/privileged\n  value: true\n", "kustomization.yaml", opsToAPI("ops-both.yaml")),
			want: map[string]string{"Pod/api container=first": "a.yaml:9 field", "Pod/api container=second": "ops-both.yaml:6 field"},
		},
		{
			// kustomize moves the containers a merge patch names to the front of the list.
			name:  "a merge patch changes an item after an operation named its index",
			files: with(plain, "image.yaml", mergeItem("containers", "name: second\n      image: second:2.0"), "kustomization.yaml", opsToAPI("ops.yaml", "image.yaml")),
			want:  both,
		},
		{
			name: "an operation names an index after a merge patch moved the items",
			files: with(map[string]string{"a.yaml": listPod}, "ops-first.yaml", strings.Replace(raiseSecond, "/1/", "/0/", 1), "image.yaml", mergeItem("containers", "name: second\n      image: second:2.0"),
				"kustomization.yaml", opsToAPI("image.yaml", "ops-first.yaml")),
			want: map[string]string{"Pod/api container=second": "ops-first.yaml:3 field", "Pod/api container=first": "a.yaml:9 field"},
		},
		{
			// Index 0 was second when the operation ran, not the declaration's first, and the later merge patch moved
			// it again: neither the index nor the declaration tells which container it set.
			name: "merge patches move the items before and after an operation names an index",
			files: with(issue, "ops-first.yaml", strings.Replace(raiseSecond, "/1/", "/0/", 1), "image.yaml", mergeItem("containers", "name: second\n      image: second:2.0"),
				"kustomization.yaml", opsToAPI("image.yaml", "ops-first.yaml", "add.yaml")),
			want: map[string]string{"Pod/api container=second": "a.yaml:2 resource", "Pod/api container=first": "a.yaml:9 field"},
		},
		{
			name:  "an operation appends an item after another named an index",
			files: with(plain, "ops-append.yaml", strings.Replace(insertDebug, "/0", "/-", 1), "kustomization.yaml", opsToAPI("ops.yaml", "ops-append.yaml")),
			want:  with(both, "Pod/api container=debug", "ops-append.yaml:6 field"),
		},
		{
			// Containers that share a name cannot be told apart by it, and the base and the operations disagree on them.
			name:  "an operation inserts an item with the name of another",
			files: with(plain, "ops-twin.yaml", strings.Replace(insertDebug, "name: debug", "name: second", 1), "kustomization.yaml", opsToAPI("ops.yaml", "ops-twin.yaml")),
			want:  map[string]string{"Pod/api container=second": "ops-twin.yaml:6 field, a.yaml:2 resource", "Pod/api container=first": "a.yaml:9 field"},
		},
		{
			// After the rename two containers are called second, so the name no longer tells which one the first
			// operation set, and the declaration's second is not privileged.
			name:  "an operation renames an item to the name of another",
			files: with(plain, "ops-rename.yaml", "- op: replace\n  path: /spec/containers/0/name\n  value: second\n", "kustomization.yaml", opsToAPI("ops.yaml", "ops-rename.yaml")),
			want:  map[string]string{"Pod/api container=second": "a.yaml:2 resource, a.yaml:2 resource"},
		},
		{
			// The ports the first operation wrote moved down by one, so its index 1 is no longer the rendered one.
			name: "an operation inserts a port before the ones another operation wrote", rule: "kubernetes-host-port",
			files: map[string]string{"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: app\n      image: app:1.0\n",
				"ops.yaml": "- op: add\n  path: /spec/containers/0/ports\n  value:\n    - {containerPort: 80, hostPort: 8080}\n    - {containerPort: 443, hostPort: 8080}\n" +
					"- op: add\n  path: /spec/containers/0/ports/0\n  value: {containerPort: 9000}\n",
				"kustomization.yaml": opsToAPI("ops.yaml")},
			want: map[string]string{"Pod/api container=app": "a.yaml:2 resource"},
		},
		{
			// The capabilities block holds what the declaration and the first operation wrote. A removal writes
			// nothing, so the operation that added the capability is the one to name.
			name: "an operation removes a key of the block another added to", rule: "kubernetes-dangerous-capability",
			files: map[string]string{"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: c\n      image: c:1.0\n" +
				"      securityContext:\n        capabilities:\n          drop: [ALL]\n          add: [NET_BIND_SERVICE]\n",
				"ops.yaml": "- op: add\n  path: /spec/containers/0/securityContext/capabilities/add/-\n  value: SYS_ADMIN\n" +
					"- op: remove\n  path: /spec/containers/0/securityContext/capabilities/drop\n",
				"kustomization.yaml": opsToAPI("ops.yaml")},
			want: map[string]string{"Pod/api container=c": "ops.yaml:1 field"},
		},
		{
			// kustomize applies patchesJson6902 after the merge patches of the same level, so index 1 is first by then.
			name: "legacy operations apply after the merge patch of their level",
			files: with(issue, "kustomization.yaml", "resources: [a.yaml]\npatchesStrategicMerge: [add.yaml]\n"+
				"patchesJson6902:\n  - target: {version: v1, kind: Pod, name: api}\n    path: ops.yaml\n"),
			want: map[string]string{"Pod/api container=first": "ops.yaml:3 field"},
		},
		{
			// A patch that may reach the Pod counts as well.
			name: "a patch a selector reaches adds an item after an operation named its index",
			files: map[string]string{"a.yaml": labelled, "ops.yaml": raiseSecond, "add.yaml": mergeItem("containers", "name: added\n      image: added:1.0"),
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: ops.yaml\n    target: {kind: Pod, name: api}\n  - path: add.yaml\n    target: {labelSelector: app=x}\n"},
			want: map[string]string{"Pod/api container=first": "a.yaml:10 field", "Pod/api container=second": "ops.yaml:3 field"},
		},
		{
			name: "a merge patch adds an init container after an operation named its index",
			files: map[string]string{"a.yaml": initPod, "ops.yaml": strings.Replace(raiseSecond, "containers", "initContainers", 1),
				"add.yaml": mergeItem("initContainers", "name: added\n      image: added:1.0"), "kustomization.yaml": opsToAPI("ops.yaml", "add.yaml")},
			want: both,
		},
		{
			// Both findings are on the first hostPath of the render, which is the one of x.
			name: "a merge patch adds a volume after an operation named its index", rule: "kubernetes-host-path",
			files: map[string]string{"a.yaml": volumes, "ops.yaml": "- op: add\n  path: /spec/volumes/1/hostPath\n  value: {path: /var}\n- op: add\n  path: /spec/volumes/2/hostPath\n  value: {path: /tmp}\n",
				"cache.yaml": mergeItem("volumes", "name: cache\n      emptyDir: {}"), "kustomization.yaml": opsToAPI("ops.yaml", "cache.yaml")},
			want: map[string]string{"Pod/api": "ops.yaml:3 field, ops.yaml:3 field"},
		},
		{
			// The finding is on the first verbs of the render. Rules have no name, so after the removal nothing says
			// which declared rule is first.
			name: "an operation removes the rule before the reported one", rule: "kubernetes-rbac-escalation-verbs",
			files: map[string]string{"a.yaml": listRole("get", "escalate"), "ops.yaml": "- op: remove\n  path: /rules/0\n", "kustomization.yaml": roleOps},
			want:  map[string]string{"Role/reader": "a.yaml:2 resource"},
		},
		{
			name: "an operation inserts a rule before the reported one", rule: "kubernetes-rbac-escalation-verbs",
			files: map[string]string{"a.yaml": listRole("get", "escalate"), "ops.yaml": insertRule("0"), "kustomization.yaml": roleOps},
			want:  map[string]string{"Role/reader": "a.yaml:2 resource"},
		},
		{
			name: "an operation inserts a rule after the reported one", rule: "kubernetes-rbac-escalation-verbs",
			files: map[string]string{"a.yaml": listRole("escalate", "get"), "ops.yaml": insertRule("1"), "kustomization.yaml": roleOps},
			want:  map[string]string{"Role/reader": "a.yaml:9 field"},
		},
		{
			name: "an operation appends a rule", rule: "kubernetes-rbac-escalation-verbs",
			files: map[string]string{"a.yaml": listRole("escalate", "get"), "ops.yaml": insertRule("-"), "kustomization.yaml": roleOps},
			want:  map[string]string{"Role/reader": "a.yaml:9 field"},
		},
		{
			// The merge patch's second port has the value of its first, so only its index tells them apart.
			name: "an operation inserts a port before the ones a merge patch set", rule: "kubernetes-host-port",
			files: map[string]string{"a.yaml": ports, "ops.yaml": "- op: add\n  path: /spec/containers/0/ports/0\n  value: {containerPort: 9000}\n",
				"host.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: app\n      ports:\n" +
					"        - containerPort: 80\n          hostPort: 8080\n        - containerPort: 443\n          hostPort: 8080\n",
				"kustomization.yaml": opsToAPI("host.yaml", "ops.yaml")},
			want: map[string]string{"Pod/api container=app": "a.yaml:2 resource"},
		},
	}
}

const listItemRenders = "testdata/kustomize-list-items.yaml" // the render of each case, by case name

// TestKustomizeListItemAttribution: a finding names the patch that set the value even when another patch added,
// removed or moved items of the list it is in, or it keeps the resource. It never names a patch that did not set it.
func TestKustomizeListItemAttribution(t *testing.T) {
	var renders map[string]string
	body, err := os.ReadFile(listItemRenders)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(body, &renders); err != nil {
		t.Fatal(err)
	}
	for _, tc := range listItemCases() {
		t.Run(tc.name, func(t *testing.T) {
			rendered, ok := renders[tc.name]
			if !ok {
				t.Fatalf("%s holds no render of this case", listItemRenders)
			}
			root := t.TempDir()
			writeTree(t, root, tc.files)
			got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(rendered)}).ScanConfigs(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			assertAttributionPreservesFindings(t, got, []byte(rendered))
			where := map[string]string{}
			for _, f := range countRule(got, cmp.Or(tc.rule, "kubernetes-privileged")) {
				if where[f.Resource] != "" {
					where[f.Resource] += ", "
				}
				where[f.Resource] += fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Location)
			}
			if !maps.Equal(where, tc.want) {
				t.Errorf("got %v, want %v", where, tc.want)
			}
		})
	}
}

// The committed renders are what the installed kustomize produces from the same files. Record them with the pinned
// version (deploy/Dockerfile) on PATH.
func TestKustomizeListItemRendersMatchTheBinary(t *testing.T) {
	if _, err := exec.LookPath("kustomize"); err != nil {
		t.Skip("kustomize binary not on PATH")
	}
	want := map[string]string{}
	for _, tc := range listItemCases() {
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
	// A checkout may turn the line ends of the committed file into CRLF.
	if committed, err := os.ReadFile(listItemRenders); err != nil || strings.ReplaceAll(string(committed), "\r\n", "\n") != string(body) {
		t.Errorf("%s is stale (%v); the renders are now:\n%s", listItemRenders, err, body)
	}
	files, render := largeOverlay(40)
	root := t.TempDir()
	writeTree(t, root, files)
	if out, err := exec.Command("kustomize", "build", root).Output(); err != nil || string(out) != render {
		t.Errorf("the large overlay renders differently (%v):\n%s", err, out)
	}
}

// largeOverlay is a Pod with n containers, an operation for each that makes it privileged by its index, and a merge
// patch that then puts another container first. render is what kustomize makes of it.
func largeOverlay(n int) (files map[string]string, render string) {
	var base, ops, out strings.Builder
	head := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n"
	base.WriteString(head)
	out.WriteString(head + "  - image: added:1.0\n    name: added\n")
	for i := range n {
		fmt.Fprintf(&base, "    - name: c%d\n      securityContext:\n        privileged: false\n", i)
		fmt.Fprintf(&ops, "- op: replace\n  path: /spec/containers/%d/securityContext/privileged\n  value: true\n", i)
		fmt.Fprintf(&out, "  - name: c%d\n    securityContext:\n      privileged: true\n", i)
	}
	return map[string]string{"a.yaml": base.String(), "ops.yaml": ops.String(), "add.yaml": mergeItem("containers", "name: added\n      image: added:1.0"),
		"kustomization.yaml": opsToAPI("ops.yaml", "add.yaml")}, out.String()
}

// A long list whose items all moved is still followed item by item, and quickly.
func TestKustomizeListItemsOfALargeOverlay(t *testing.T) {
	const n = 1000
	files, render := largeOverlay(n)
	root := t.TempDir()
	writeTree(t, root, files)
	start := time.Now()
	got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(render)}).ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d containers attributed in %v", n, time.Since(start))
	found := countRule(got, "kubernetes-privileged")
	if len(found) != n {
		t.Fatalf("%d privileged findings, want %d", len(found), n)
	}
	for _, f := range found {
		var i int
		if _, err := fmt.Sscanf(f.Resource, "Pod/api container=c%d", &i); err != nil {
			t.Fatal(err)
		}
		// The operation for container i is the (i+1)th, three lines each, with its value on the third.
		if got, want := fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Location), fmt.Sprintf("ops.yaml:%d field", 3*i+3); got != want {
			t.Fatalf("%s: got %s, want %s", f.Resource, got, want)
		}
	}
}
