package misconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// workloadObject is a workload of one kind whose pod runs as root through the pod's securityContext.
func workloadObject(apiVersion, kind, namespace string) string {
	pod := "securityContext: {runAsUser: 0}\nhostNetwork: true\ncontainers:\n  - name: app\n    image: app:1\n  - name: side\n    image: side\n    securityContext:\n      privileged: true\n"
	head := fmt.Sprintf("apiVersion: %s\nkind: %s\nmetadata:\n  name: web\n  namespace: %s\nspec:\n", apiVersion, kind, namespace)
	switch kind {
	case "Pod":
		return head + indent(pod, 2)
	case "CronJob":
		return head + "  jobTemplate:\n    spec:\n      template:\n        spec:\n" + indent(pod, 10)
	}
	return head + "  template:\n    spec:\n" + indent(pod, 6)
}

func indent(text string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n"+pad) + "\n"
}

// listObjects covers every workload kind, every other kind a rule reads, and the rules that compare objects.
func listObjects() []string {
	return []string{
		workloadObject("v1", "Pod", "a"),
		workloadObject("apps/v1", "Deployment", "b"),
		workloadObject("apps/v1", "StatefulSet", "b"),
		workloadObject("apps/v1", "DaemonSet", "c"),
		workloadObject("apps/v1", "ReplicaSet", "c"),
		workloadObject("batch/v1", "Job", "d"),
		workloadObject("batch/v1", "CronJob", "d"),
		workloadObject("v1", "ReplicationController", "e"),
		"apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: deny, namespace: a}\nspec: {podSelector: {}}\n",
		"apiVersion: v1\nkind: Service\nmetadata: {name: web}\n",
		"apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: web, namespace: a}\n",
		"apiVersion: v1\nkind: Secret\nmetadata: {name: web, namespace: a}\nstringData: {k: example}\n",
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: web, namespace: a}\ndata:\n  db_password: example\n",
		"apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: a\n  annotations:\n    nginx.ingress.kubernetes.io/server-snippet: x\nspec: {}\n",
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: reader}\nrules:\n  - apiGroups: [\"\"]\n    resources: [secrets]\n    verbs: [get]\n  - apiGroups: [\"*\"]\n    resources: [roles]\n    verbs: [escalate]\n",
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: reader}\nroleRef: {kind: ClusterRole, name: reader}\nsubjects:\n  - {kind: ServiceAccount, name: web, namespace: a}\n",
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: admin}\nroleRef: {kind: ClusterRole, name: cluster-admin}\n",
		"apiVersion: v1\nkind: EphemeralContainers\nmetadata: {name: web, namespace: a}\nephemeralContainers:\n  - name: debug\n    image: debug\n",
	}
}

func listOf(objects ...string) string {
	out := "apiVersion: v1\nkind: List\nitems:\n"
	for _, object := range objects {
		out += "  - " + strings.TrimPrefix(indent(object, 4), "    ")
	}
	return out
}

func findingKeys(fs []ports.MisconfigRawFinding, line func(ports.MisconfigRawFinding) int) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%d", f.RuleID, f.Resource, f.Severity, f.Description, line(f)))
	}
	slices.Sort(out)
	return out
}

// Every kind a rule reads gives the same findings as an item of a List as it gives in a document of its own,
// on the line that item occupies, including the rules that compare objects.
func TestKubernetesListItemsMatchTheirOwnDocuments(t *testing.T) {
	objects := listObjects()
	files, firstLine := map[string]string{}, map[string]int{}
	at := 4 // the first item follows apiVersion, kind and items
	for i, object := range objects {
		name := fmt.Sprintf("%02d.yaml", i)
		files[name], firstLine[name] = object, at
		at += strings.Count(object, "\n")
	}
	own := scan(t, files)
	want := findingKeys(own, func(f ports.MisconfigRawFinding) int { return firstLine[f.File] + f.Line - 1 })
	rules := rulesOf(own)
	for _, rule := range []string{"kubernetes-run-as-root", "kubernetes-namespace-no-network-policy", "kubernetes-rbac-read-all-secrets", "kubernetes-rbac-cluster-admin-binding", "kubernetes-secret-in-manifest", "kubernetes-configmap-credential", "kubernetes-ingress-annotation-snippet"} {
		if rules[rule] == 0 {
			t.Fatalf("the fixture does not exercise %s: %v", rule, rules)
		}
	}
	nested := "apiVersion: v1\nkind: List\nitems:\n"
	line := func(f ports.MisconfigRawFinding) int { return f.Line }
	for name, body := range map[string]string{
		"one list":                  listOf(objects...),
		"list after other document": strings.Replace(listOf(objects...), "apiVersion: v1\nkind: List\n", "kind: List\napiVersion: v1\n", 1) + "---\n# nothing\n---\napiVersion: v1\nkind: List\nitems: []\n",
	} {
		if got := findingKeys(scan(t, map[string]string{"list.yaml": body}), line); !slices.Equal(got, want) {
			t.Errorf("%s:\ngot\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	// Nesting moves lines, and JSON has its own, so these compare everything but the line.
	noLine := func(ports.MisconfigRawFinding) int { return 0 }
	want = findingKeys(own, noLine)
	var decoded map[string]any
	if err := yaml.Unmarshal([]byte(listOf(objects...)), &decoded); err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(decoded, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"nested.yaml":  nested + "  - " + strings.TrimPrefix(indent(listOf(objects[:9]...), 4), "    ") + "  - " + strings.TrimPrefix(indent(listOf(objects[9:]...), 4), "    "),
		"two.yaml":     listOf(objects[:9]...) + "---\n" + listOf(objects[9:]...),
		"compact.json": string(compact),
		"pretty.json":  string(pretty),
	} {
		root := t.TempDir()
		writeTree(t, root, map[string]string{name: body})
		report, err := New().ScanConfigsReport(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		if got := findingKeys(report.Findings, noLine); !slices.Equal(got, want) {
			t.Errorf("%s:\ngot\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if report.UnassessedInputs != 0 {
			t.Errorf("%s: a List read in full is reported as a gap: %v", name, report.UnassessedReasons)
		}
	}
}

// An item written as an alias has its findings on the lines of the object it names.
func TestKubernetesAliasedListItemKeepsItsLines(t *testing.T) {
	body := "apiVersion: v1\nkind: List\nx-pod: &pod\n" + indent(workloadObject("v1", "Pod", "a"), 2) + "items:\n  - *pod\n"
	own := scan(t, map[string]string{"list.yaml": workloadObject("v1", "Pod", "a")})
	line := func(moved int) func(ports.MisconfigRawFinding) int {
		return func(f ports.MisconfigRawFinding) int { return f.Line + moved }
	}
	if got, want := findingKeys(scan(t, map[string]string{"list.yaml": body}), line(0)), findingKeys(own, line(3)); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The API server returns a typed list whose items carry neither kind nor apiVersion.
func TestKubernetesTypedListGivesItsItemsTheirKind(t *testing.T) {
	const typed = "apiVersion: apps/v1\nkind: DeploymentList\nitems:\n" +
		"  - metadata: {name: one, namespace: a}\n    spec: {template: {spec: {containers: [{name: c, image: c}]}}}\n" +
		"  - metadata: {name: two, namespace: a}\n    spec: {template: {spec: {containers: [{name: c, image: c}]}}}\n"
	got := scan(t, map[string]string{"list.yaml": typed})
	for resource, line := range map[string]int{"Deployment/one": 4, "Deployment/two": 6} {
		var hit []ports.MisconfigRawFinding
		for _, f := range findingsFor(got, resource) {
			if f.RuleID == "kubernetes-automount-sa-token" { // a missing field: placed on the item itself
				hit = append(hit, f)
			}
		}
		if len(hit) != 1 || hit[0].Line != line {
			t.Errorf("%s: %+v, want one finding on line %d", resource, hit, line)
		}
	}
}

// A List that holds something the rules could not read is a coverage gap that names the file, and the items
// that could be read are still checked.
func TestKubernetesListDisclosesItemsItCouldNotRead(t *testing.T) {
	pod := workloadObject("v1", "Pod", "a") // ends inside its containers list
	deep := pod
	for range maxListDepth + 1 {
		deep = listOf(deep)
	}
	// Each level aliases the one below ten times, so reading every copy would never end.
	laughs := "apiVersion: v1\nkind: List\nitems:\n  - &l0\n" + indent(pod, 4)
	for i := 1; i < 10; i++ {
		laughs += fmt.Sprintf("  - &l%d\n    kind: List\n    items: [%s]\n", i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*l%d, ", i-1), 10), ", "))
	}
	// Each item is small as written and large once its merge key is applied.
	merges := "apiVersion: v1\nkind: List\nitems:\n  - &big\n" + indent(pod+strings.Repeat("    - {name: c, image: c}\n", 1000), 4) +
		strings.Repeat("  - {<<: *big, kind: Pod}\n", 5000)
	for _, tc := range []struct {
		name, body string
		gap        bool
		pods       int // privileged containers reported
	}{
		{"empty items", "apiVersion: v1\nkind: List\nitems: []\n", false, 0},
		{"null items", "apiVersion: v1\nkind: List\nitems:\n", false, 0},
		{"no items", "apiVersion: v1\nkind: List\n", false, 0},
		{"null entry", listOf(pod) + "  -\n", false, 1},
		{"aliased object", "apiVersion: v1\nkind: List\nitems:\n  - &p\n" + indent(pod, 4) + "  - *p\n", false, 1},
		{"items is a mapping", "apiVersion: v1\nkind: List\nitems: {a: b}\n", true, 0},
		{"items is text", "apiVersion: v1\nkind: List\nitems: text\n", true, 0},
		{"scalar entry", listOf(pod) + "  - text\n", true, 1},
		{"entry without a kind", listOf("metadata: {name: x}\n", pod), true, 1},
		{"entry without an apiVersion", listOf(strings.TrimPrefix(pod, "apiVersion: v1\n")), false, 1},
		{"entry that does not decode", listOf(pod, "apiVersion: v1\nkind: Pod\nmetadata: {name: y}\nspec: {containers: text}\n"), true, 1},
		{"nested too deep", deep, true, 0},
		{"alias expansion", laughs, false, 1},
		{"merge expansion", merges, true, 1},
		{"a kind that only ends in List", "apiVersion: example.com/v1\nkind: AllowList\nspec: {entries: [a]}\n", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{"k8s/list.yaml": tc.body, "other.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: s, namespace: a}\n"})
			report, err := New().ScanConfigsReport(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if n := len(countRule(report.Findings, "kubernetes-privileged")); n != tc.pods {
				t.Errorf("kubernetes-privileged reported %d times, want %d", n, tc.pods)
			}
			if !tc.gap {
				if report.UnassessedInputs != 0 {
					t.Errorf("unexpected gap: %v", report.UnassessedReasons)
				}
				return
			}
			if report.UnassessedInputs != 1 || len(report.UnassessedReasons) != 1 || !strings.Contains(report.UnassessedReasons[0], "k8s/list.yaml") {
				t.Errorf("gap = %d %v, want one that names k8s/list.yaml", report.UnassessedInputs, report.UnassessedReasons)
			}
		})
	}
}

// Items that share a line stay apart: by namespace and name, and by position when they have no name.
func TestKubernetesListItemsOnOneLineKeepTheirIdentity(t *testing.T) {
	const pod = `{"apiVersion":"v1","kind":"Pod","metadata":{%s},"spec":{"containers":[{"name":"c","image":"c"}]}}`
	const binding = `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"read","namespace":%q},"roleRef":{"kind":"ClusterRole","name":"r"},"subjects":[{"kind":"ServiceAccount","name":"s"}]}`
	body := `{"apiVersion":"v1","kind":"List","items":[` + strings.Join([]string{
		fmt.Sprintf(pod, `"name":"web","namespace":"a"`), fmt.Sprintf(pod, `"name":"web","namespace":"b"`),
		fmt.Sprintf(pod, `"generateName":"x-"`), fmt.Sprintf(pod, `"generateName":"x-"`),
		`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"r","namespace":"a"},"rules":[]}`,
		`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]}`,
		fmt.Sprintf(binding, "a"), fmt.Sprintf(binding, "b"),
	}, ",") + `]}`
	got := scan(t, map[string]string{"list.json": body})
	items := func(rule string) []string {
		var out []string
		for _, f := range countRule(got, rule) {
			if f.Line != 1 {
				t.Errorf("%s on line %d of a one-line file", rule, f.Line)
			}
			out = append(out, f.ListItem)
		}
		slices.Sort(out)
		return out
	}
	for rule, want := range map[string][]string{
		"kubernetes-no-seccomp":                  {"#3", "#4", "a/web", "b/web"},
		"kubernetes-namespace-no-network-policy": {"#3", "a/web", "b/web"},
		"kubernetes-rbac-read-all-secrets":       {"a/read", "b/read"},
	} {
		if have := items(rule); !slices.Equal(have, want) {
			t.Errorf("%s on items %q, want %q", rule, have, want)
		}
	}
	for _, f := range scan(t, map[string]string{"pod.yaml": workloadObject("v1", "Pod", "a")}) {
		if f.ListItem != "" {
			t.Fatalf("an object in its own document carries a List identity: %+v", f)
		}
	}
}

// kustomize replaces a List resource with its items, so a rendered item resolves to its own place in the file.
func TestKustomizeResolvesAListItemToItsOwnLine(t *testing.T) {
	first, second := workloadObject("v1", "Pod", "a"), workloadObject("apps/v1", "Deployment", "a")
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"kustomization.yaml": "resources:\n  - list.yaml\n",
		"list.yaml":          listOf(first, second),
	})
	got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(first + "---\n" + second)}).ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	for resource, item := range map[string]string{"Pod/web": first, "Deployment/web": second} {
		start := strings.Count(strings.Split(listOf(first, second), "kind: "+strings.Split(resource, "/")[0]+"\n")[0], "\n") // the line of apiVersion
		want := start + strings.Count(strings.Split(item, "hostNetwork")[0], "\n")
		hit := findingsFor(countRule(got, "kubernetes-host-network"), resource)
		if len(hit) != 1 || hit[0].File != "list.yaml" || hit[0].Line != want || hit[0].Location != ports.MisconfigLocationField {
			t.Errorf("%s: %+v, want list.yaml:%d", resource, hit, want)
		}
	}
}

// A chart template that emits a List maps each rendered item back to that template and its kind's line.
func TestHelmResolvesAListItemToItsTemplate(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
	mustWrite(t, filepath.Join(root, "templates", "all.yaml"),
		"apiVersion: v1\nkind: List\nitems:\n{{- range .Values.names }}\n  - apiVersion: v1\n    kind: Pod\n    metadata: {name: {{ . }}}\n{{- end }}\n  - kind: Deployment\n    apiVersion: apps/v1\n")
	deployment := strings.Replace(workloadObject("apps/v1", "Deployment", "a"), "apiVersion: apps/v1\nkind: Deployment\n", "kind: Deployment\napiVersion: apps/v1\n", 1)
	rendered := "---\n# Source: app/templates/all.yaml\n" + listOf(workloadObject("v1", "Pod", "a"), workloadObject("v1", "Pod", "b"), deployment)
	got, err := New().WithHelmRunner(renderingRunner{rendered: []byte(rendered)}).ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var where []string
	for _, f := range countRule(got, "kubernetes-host-network") {
		where = append(where, fmt.Sprintf("%s:%d %s %s", f.File, f.Line, f.Resource, f.ListItem))
	}
	slices.Sort(where)
	want := []string{"templates/all.yaml:6 Pod/web a/web", "templates/all.yaml:6 Pod/web b/web", "templates/all.yaml:9 Deployment/web a/web"}
	if !slices.Equal(where, want) {
		t.Errorf("host network findings at %q, want %q", where, want)
	}
}

// Both ways of writing kind count, so a kind a template declares twice keeps no line. An RBAC subject is not a
// declaration of its ServiceAccount.
func TestHelmTemplateKindLinesReadsListItems(t *testing.T) {
	template := filepath.Join(t.TempDir(), "all.yaml")
	mustWrite(t, template, "kind: List\nitems:\n  - kind: Pod\n  - kind: Deployment\n---\nkind: Deployment\n---\nkind: ServiceAccount\n---\nkind: RoleBinding\nsubjects:\n  - kind: ServiceAccount\n")
	got := helmTemplateKindLines(template)
	for kind, want := range map[string]int{"Pod": 3, "Deployment": 0, "ServiceAccount": 8} {
		if got[kind] != want {
			t.Errorf("%s on line %d, want %d", kind, got[kind], want)
		}
	}
}

// Aliases let a small file name an enormous tree. Each of these would take hours if every copy were visited, so
// the generous limit cannot fail on a slow machine. The other file of the tree keeps its findings.
func TestKubernetesAliasesDoNotMultiplyTheWork(t *testing.T) {
	chain := "x0: &a0 {z: 1}\n"
	for i := 1; i <= 8; i++ {
		chain += fmt.Sprintf("x%d: &a%d {<<: [%s]}\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d, ", i-1), 30), ", "))
	}
	top := "<<: [" + strings.TrimSuffix(strings.Repeat("*a8, ", 30), ", ") + "]"
	const list = "apiVersion: v1\nkind: List\n"
	keys := make([]string, 50_000)
	for i := range keys {
		keys[i] = fmt.Sprintf("k%d: 1", i)
	}
	for name, body := range map[string]string{
		"merge keys in a document":              "apiVersion: v1\n" + chain + top + "\n# kind: Pod\n",
		"merge keys in a List item":             list + chain + "items:\n  - {" + top + "}\n",
		"one sequence for many lists":           list + "x: &a [0" + strings.Repeat(",0", 200_000) + "]\nitems:\n" + strings.Repeat("  - {kind: List, items: *a}\n", 50_000),
		"one merged sequence under many items":  list + "m: &m {a: 1}\nx: &s [*m" + strings.Repeat(", *m", 20_000) + "]\nitems:\n" + strings.Repeat("  - {<<: *s}\n", 10_000),
		"one Pod spec under many items":         list + "x: &s {containers: [{name: c}" + strings.Repeat(", {name: c}", 1_000) + "]}\nitems:\n" + strings.Repeat("  - {kind: Pod, spec: *s}\n", 20_000),
		"read: many short containers":           "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n" + strings.Repeat("    - {}\n", 30_000),
		"read: many volumes far down":           "apiVersion: v1\nkind: Pod\nx: [0" + strings.Repeat(",0", 200_000) + "]\nspec:\n  volumes:\n" + strings.Repeat("    - {hostPath: {path: /}}\n", 20_000),
		"read: one wide mapping in a few items": list + "x: &a {" + strings.Join(keys[:10_000], ", ") + "}\nitems:\n" + strings.Repeat("  - {kind: Pod, metadata: {<<: *a, annotations: {"+strings.Join(keys[:300], ", ")+"}}}\n", 12),
		"one wide mapping in many items":        list + "x: &a {" + strings.Join(keys[:900], ", ") + "}\nitems:\n" + strings.Repeat("  - {kind: Pod, metadata: {name: p, annotations: *a}}\n", 8_000),
		"one mapping under many items":          list + "x: &a {" + strings.Join(keys, ", ") + "}\nitems:\n" + strings.Repeat("  - {<<: *a}\n", 50_000),
	} {
		t.Run(name, func(t *testing.T) {
			if len(body) > maxFileBytes {
				t.Fatalf("the scanner would skip a file of %d bytes", len(body))
			}
			root := t.TempDir()
			writeTree(t, root, map[string]string{"bad.yaml": body, "pod.yaml": workloadObject("v1", "Pod", "a")})
			done := make(chan ports.MisconfigScanReport, 1)
			go func() {
				report, err := New().ScanConfigsReport(context.Background(), root)
				if err != nil {
					t.Error(err)
				}
				done <- report
			}()
			select {
			case report := <-done:
				if len(countRule(report.Findings, "kubernetes-privileged")) != 1 {
					t.Errorf("the other file lost its findings: %v", rulesOf(report.Findings))
				}
				want := 1
				if strings.HasPrefix(name, "read: ") {
					want = 0
				}
				if report.UnassessedInputs != want {
					t.Errorf("%d unassessed inputs %v, want %d", report.UnassessedInputs, report.UnassessedReasons, want)
				}
				for _, reason := range report.UnassessedReasons {
					if !strings.HasSuffix(reason, ": bad.yaml") {
						t.Errorf("the reason %q does not name the file", reason)
					}
				}
			case <-time.After(2 * time.Minute):
				t.Fatal("the scan did not finish")
			}
		})
	}
}

// A second list over one items sequence adds nothing, unless it gives the items another kind.
func TestKubernetesListsThatShareTheirItems(t *testing.T) {
	const shared = "apiVersion: v1\nkind: List\nx: &items\n  - metadata: {name: web}\n    spec: {template: {spec: {containers: [{name: c, image: c}]}}}\nitems:\n  - {kind: DeploymentList, items: *items}\n"
	for second, gap := range map[string]int{"DeploymentList": 0, "StatefulSetList": 1} {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"list.yaml": shared + "  - {kind: " + second + ", items: *items}\n"})
		report, err := New().ScanConfigsReport(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(countRule(report.Findings, "kubernetes-no-seccomp")); n != 1 || report.UnassessedInputs != gap {
			t.Errorf("%s: %d findings and %d unassessed inputs, want 1 and %d", second, n, report.UnassessedInputs, gap)
		}
	}
}

// countdownContext is cancelled after a number of checks, so a test can stop a scan at every point it can stop.
type countdownContext struct {
	context.Context
	left int
}

func (c *countdownContext) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

// A scan cancelled inside a List stops there and says so. It never returns part of the findings as a result.
func TestKubernetesListScanHonoursCancellation(t *testing.T) {
	list := listOf(listObjects()...)
	// One check before the document and one before each item.
	if got := scanKubernetes(&countdownContext{context.Background(), 3}, "list.yaml", []byte(list)); len(got.workloads) != 2 {
		t.Errorf("read %d items after two of them were allowed", len(got.workloads))
	}
	root := t.TempDir()
	writeTree(t, root, map[string]string{"list.yaml": list})
	want := len(scan(t, map[string]string{"list.yaml": list}))
	for checks := 0; ; checks++ {
		report, err := New().ScanConfigsReport(&countdownContext{context.Background(), checks}, root)
		if err == nil {
			if len(report.Findings) != want {
				t.Errorf("cancelled at check %d: %d findings without an error, want %d", checks, len(report.Findings), want)
			}
			break
		}
	}
}

// Each item of a List gives the same findings as the same object in its own document of one file, on the item's own
// lines. Unlike separate files, one file also shares the findings that compare objects of a namespace.
func TestKubernetesListItemsAreChecked(t *testing.T) {
	objects := []string{`apiVersion: apps/v1
kind: Deployment
metadata: {name: x}
spec:
  template:
    spec:
      securityContext: {runAsUser: 0}
      containers:
        - {name: app, image: "r.example/a:1"}`, `apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly}
spec:
  schedule: "0 0 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          hostNetwork: true
          containers:
            - {name: job, image: "r.example/j:1", securityContext: {privileged: true}}`, `apiVersion: v1
kind: Pod
metadata: {name: debug}
spec:
  containers:
    - {name: sh, image: "busybox:latest"}`, `apiVersion: v1
kind: ConfigMap
metadata: {name: cfg}
data: {a: b}`}

	type key struct{ rule, resource string }
	keys := func(src string) (map[key]int, int) {
		out := map[key]int{}
		fs := scan(t, map[string]string{"m.yaml": src})
		for _, f := range fs {
			out[key{f.RuleID, f.Resource}] = f.Line
		}
		return out, len(fs)
	}

	// The List form, with every object indented as an item, and the line each object starts on.
	var list strings.Builder
	list.WriteString("apiVersion: v1\nkind: List\nitems:\n")
	starts := make([]int, len(objects))
	line := 4
	for i, obj := range objects {
		starts[i] = line
		for j, l := range strings.Split(obj, "\n") {
			prefix := "    "
			if j == 0 {
				prefix = "  - "
			}
			list.WriteString(prefix + l + "\n")
			line++
		}
	}
	got, _ := keys(list.String())

	// The same objects as separate documents of one file: cross-document rules (one network-policy finding
	// per namespace) see the same set either way.
	var multi strings.Builder
	mstarts := make([]int, len(objects))
	mline := 1
	for i, obj := range objects {
		multi.WriteString("---\n")
		mline++
		mstarts[i] = mline
		multi.WriteString(obj + "\n")
		mline += strings.Count(obj, "\n") + 1
	}
	single, total := keys(multi.String())
	want := map[key]int{}
	for k, l := range single {
		i := len(mstarts) - 1
		for i > 0 && l < mstarts[i] {
			i--
		}
		want[k] = l - mstarts[i] + starts[i]
	}
	if total == 0 || len(want) == 0 {
		t.Fatal("the standalone objects produced no findings; the fixture no longer exercises the rules")
	}
	if !reflect.DeepEqual(got, want) {
		for k, l := range want {
			if got[k] != l {
				t.Errorf("%s on %s: line %d in the List, want %d", k.rule, k.resource, got[k], l)
			}
		}
		for k := range got {
			if _, ok := want[k]; !ok {
				t.Errorf("%s on %s only in the List", k.rule, k.resource)
			}
		}
	}
}

// An item that an alias leads to is not read for free, wherever the alias is.
func TestKubernetesListMarksRepeatedItems(t *testing.T) {
	const list, pod = "kind: List\n", "{kind: Pod, metadata: {name: p}}"
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"an item":              {list + "items: [" + pod + "]\n", false},
		"an aliased item":      {list + "x: &p " + pod + "\nitems: [*p]\n", true},
		"aliased items":        {list + "x: &i [" + pod + "]\nitems: *i\n", true},
		"an aliased list":      {list + "x: &l {kind: List, items: [" + pod + "]}\nitems: [*l]\n", true},
		"aliased nested items": {list + "x: &i [" + pod + "]\nitems: [{kind: PodList, items: *i}]\n", true},
	} {
		nodes, _, complete := k8sObjectNodes(testSteps(), yamlNode(t, tc.body))
		if len(nodes) != 1 || !complete || nodes[0].repeated != tc.want {
			t.Errorf("%s: %+v, complete %v, want repeated %v", name, nodes, complete, tc.want)
		}
	}
}
