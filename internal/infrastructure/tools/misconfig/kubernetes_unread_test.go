package misconfig

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// unreadPod renders a Pod with the given list of containers next to one app container.
func unreadPod(list, podFields, items string) string {
	app := "  containers:\n    - {name: app, image: \"app:1\"}\n"
	if list == "containers" {
		app = ""
	}
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: web, namespace: prod}\nspec:\n" + podFields + app + "  " + list + ":\n" + items
}

// A value that does not decode costs its own field only, in every class of container. The other fields and the
// siblings keep the findings they have without the field, a rule that needs it stays silent, and the report
// names it.
func TestKubernetesUnreadFieldCostsOnlyItself(t *testing.T) {
	const sibling = "    - name: priv\n      image: c:1\n      securityContext: {privileged: true}\n"
	for _, list := range []string{"ephemeralContainers", "initContainers", "containers"} {
		class := "container"
		if list == "ephemeralContainers" {
			class = "ephemeralContainer"
		}
		for _, tc := range []struct {
			name, pod, field string
			path             string
			silent           []string // rules that need the field and fire without it
		}{
			{"allowPrivilegeEscalation", "", "allowPrivilegeEscalation: ${ALLOW_PE}", "securityContext.allowPrivilegeEscalation", []string{"kubernetes-no-priv-escalation-disabled"}},
			{"runAsUser", "", `runAsUser: "zero"`, "securityContext.runAsUser", []string{"kubernetes-no-run-as-non-root", "kubernetes-no-run-as-user"}},
			{"runAsUser over a root pod", "  securityContext: {runAsUser: 0}\n", "runAsUser: ${ID}", "securityContext.runAsUser", []string{"kubernetes-run-as-root"}},
			{"capabilities", "", "capabilities: {add: [SYS_ADMIN], drop: \"${DROP}\"}", "securityContext.capabilities.drop", []string{"kubernetes-caps-not-dropped"}},
			{"key that occurs twice", "", "seccompProfile: {type: A, type: B}", "securityContext.seccompProfile", []string{"kubernetes-no-seccomp"}},
		} {
			t.Run(list+"/"+tc.name, func(t *testing.T) {
				bad := "    - name: bad\n      image: b:1\n      securityContext:\n        readOnlyRootFilesystem: true\n"
				body := unreadPod(list, tc.pod, bad+"        "+tc.field+"\n"+sibling)
				report := reportOf(t, "pod.yaml", body)
				without := reportOf(t, "pod.yaml", unreadPod(list, tc.pod, bad+"\n"+sibling)) // a blank line keeps the lines

				if n := len(countRule(report.Findings, "kubernetes-privileged")); n != 1 {
					t.Errorf("the privileged sibling is reported %d times, want 1", n)
				}
				rules := func(fs []ports.MisconfigRawFinding) map[string]int {
					return rulesOf(findingsFor(fs, "Pod/web "+class+"=bad"))
				}
				got, want := rules(report.Findings), rules(without.Findings)
				for _, rule := range tc.silent {
					if want[rule] != 1 {
						t.Fatalf("%s does not fire without the field, so its silence proves nothing", rule)
					}
					delete(want, rule)
				}
				if tc.name == "capabilities" {
					want["kubernetes-dangerous-capability"] = 1 // the list beside the unread one is still judged
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("rules on the container = %v, want %v", got, want)
				}
				line := slices.Index(strings.Split(body, "\n"), "        "+tc.field) + 1
				if want := []string{fmt.Sprintf("pod.yaml:%d: Pod/web %s=bad %s (not evaluated)", line, class, tc.path)}; !slices.Equal(report.UnresolvedInputs, want) {
					t.Errorf("unresolved = %q, want %q", report.UnresolvedInputs, want)
				}
			})
		}
	}
}

// An entry that is not a container is named, and the entries after it keep their own lines.
func TestKubernetesUnreadEntryKeepsItsSiblings(t *testing.T) {
	for _, list := range []string{"ephemeralContainers", "initContainers", "containers"} {
		report := reportOf(t, "pod.yaml", unreadPod(list, "", "    - ${SIDECAR}\n    -\n    - name: priv\n      securityContext:\n        privileged: true\n"))
		line := map[bool]int{true: 10, false: 12}[list == "containers"]
		if fs := countRule(report.Findings, "kubernetes-privileged"); len(fs) != 1 || fs[0].Line != line {
			t.Errorf("%s: privileged findings %+v, want one on line %d", list, fs, line)
		}
		if len(report.UnresolvedInputs) != 1 || !strings.HasSuffix(report.UnresolvedInputs[0], "ontainer=#1 (not evaluated)") {
			t.Errorf("%s: unresolved = %q, want the entry", list, report.UnresolvedInputs)
		}
	}
}

// The legacy update object and a List item name an unread field too, and a custom resource that uses the field
// name for something else gives no note.
func TestKubernetesUnreadFieldInOtherObjects(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"legacy update", "apiVersion: v1\nkind: EphemeralContainers\nmetadata: {name: web}\nephemeralContainers:\n  - {name: d, securityContext: {privileged: \"${P}\"}}\n",
			[]string{"o.yaml:5: EphemeralContainers/web ephemeralContainer=d securityContext.privileged (not evaluated)"}},
		{"list item", "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: Pod\n    metadata: {name: web}\n    spec:\n      containers:\n        - {name: d, ports: \"${P}\"}\n",
			[]string{"o.yaml:9: Pod/web container=d ports (not evaluated)"}},
		{"list that is a placeholder", "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n  ephemeralContainers: ${C}\n",
			[]string{"o.yaml:5: Pod/web ephemeralContainers (not evaluated)"}},
		{"list of a placeholder", "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n  ephemeralContainers: ['${C}']\n",
			[]string{"o.yaml:5: Pod/web ephemeralContainers (not evaluated)"}},
		{"merge key over a bad base", "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n  containers:\n    - &a {name: a, ports: \"${P}\"}\n    - {<<: *a, name: b}\n",
			[]string{"o.yaml:6: Pod/web container=a ports (not evaluated)", "o.yaml:7: Pod/web container=b (not evaluated)"}},
		{"custom resource", "apiVersion: x/v1\nkind: Rollout\nmetadata: {name: web}\nspec: {ephemeralContainers: {enabled: true}}\n", nil},
		{"custom list of names", "apiVersion: x/v1\nkind: Policy\nmetadata: {name: web}\nspec: {ephemeralContainers: [a, b]}\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := reportOf(t, "o.yaml", tc.body)
			if !slices.Equal(report.UnresolvedInputs, tc.want) || report.UnassessedInputs != 0 {
				t.Errorf("unresolved = %q, unassessed = %v, want %q and none", report.UnresolvedInputs, report.UnassessedReasons, tc.want)
			}
		})
	}
}

// A merged value that the unread field overrides is not the value of the container.
func TestKubernetesUnreadFieldHidesTheMergedValue(t *testing.T) {
	report := reportOf(t, "pod.yaml", unreadPod("containers", "", `    - name: a
      securityContext: &sc {privileged: true}
    - name: b
      securityContext:
        <<: *sc
        privileged: ${P}
`))
	if fs := countRule(report.Findings, "kubernetes-privileged"); len(fs) != 1 || fs[0].Resource != "Pod/web container=a" {
		t.Errorf("privileged findings = %+v, want container a only", fs)
	}
	if len(report.UnresolvedInputs) != 1 {
		t.Errorf("unresolved = %q, want the field of container b", report.UnresolvedInputs)
	}
}

// The note of a rendered object names the file and line the object was resolved to.
func TestKubernetesUnreadFieldOfARenderedObject(t *testing.T) {
	body := unreadPod("containers", "", "    - {name: a, ports: \"${P}\"}\n")
	origin := func(k8sDoc) (string, int) { return "base/pod.yaml", 7 }
	got := scanKubernetesFrom(t.Context(), "render", []byte(body), origin).unevaluated
	if want := []string{"base/pod.yaml:7: Pod/web container=a ports (not evaluated)"}; !slices.Equal(got, want) {
		t.Errorf("unevaluated = %q, want %q", got, want)
	}
}

// A workload or RBAC object that cannot be read at all is reported as not evaluated. Another kind may be anything
// that has a kind field, so it is not.
func TestKubernetesUnreadObjectIsReported(t *testing.T) {
	const pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n"
	for _, tc := range []struct {
		name, body string
		gaps       int
	}{
		{"hostNetwork", pod + "  hostNetwork: ${H}\n", 1},
		{"pod securityContext", pod + "  securityContext: {runAsUser: \"${U}\"}\n", 1},
		{"annotation", "apiVersion: v1\nkind: Pod\nmetadata: {name: web, annotations: {a: [b]}}\n", 1},
		{"containers placeholder", pod + "  containers: ${C}\n", 1},
		{"containers mapping", pod + "  containers: {a: b}\n", 1},
		{"containers list of a placeholder", pod + "  containers: ['${C}']\n", 1},
		{"role", "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: r}\nrules: ${R}\n", 1},
		{"binding", "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: r}\nroleRef: ${R}\n", 1},
		{"deployment", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: r}\nspec: {template: \"${T}\"}\n", 1},
		{"job", "apiVersion: batch/v1\nkind: Job\nmetadata: {name: r}\nspec: {template: \"${T}\"}\n", 1},
		{"key that occurs twice", pod + "  hostNetwork: true\nspec: {hostPID: true}\n", 1},
		{"key that occurs twice in a custom resource", "apiVersion: x/v1\nkind: Job\nspec: {}\nspec: {}\n", 0},
		{"template text outside a chart", pod + "  hostNetwork: {{ .Values.h }}\n", 1},
		{"custom resource", "apiVersion: x/v1\nkind: Policy\nmetadata: {name: r}\nspec: {containers: [a]}\n", 0},
		{"custom job", "apiVersion: x/v1\nkind: Job\nmetadata: {name: r}\nspec: {template: \"${T}\"}\n", 0},
		{"custom role", "apiVersion: x/v1\nkind: Role\nmetadata: {name: r}\nrules: ${R}\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := reportOf(t, "o.yaml", tc.body)
			if report.UnassessedInputs != tc.gaps || len(report.UnassessedReasons) != tc.gaps {
				t.Fatalf("gaps = %d %v, want %d", report.UnassessedInputs, report.UnassessedReasons, tc.gaps)
			}
			if tc.gaps == 1 && !strings.Contains(report.UnassessedReasons[0], "o.yaml") {
				t.Errorf("reason %q does not name the file", report.UnassessedReasons[0])
			}
		})
	}
}

// The raw templates of a chart are not YAML until they are rendered. The render, or the note that the chart did not
// render, stands for them, so they give no note of their own. A file the render does not read keeps its note.
func TestKubernetesUnreadHelmTemplateGivesNoNote(t *testing.T) {
	const object = "apiVersion: v1\nkind: Pod\nmetadata: {name: web, namespace: a}\nspec:\n  hostNetwork: {{ .Values.h }}\n"
	const field = "apiVersion: v1\nkind: Pod\nmetadata: {name: web, namespace: a}\nspec:\n  containers:\n    - {name: a, tty: true, securityContext: {privileged: \"{{ .Values.p }}\"}}\n"
	const rendered = "---\n# Source: web/templates/pod.yaml\napiVersion: v1\nkind: Pod\nmetadata: {name: web, namespace: a}\nspec: {containers: [{name: a}]}\n"
	const badField = "---\n# Source: web/templates/field.yaml\napiVersion: v1\nkind: Pod\nmetadata: {name: web, namespace: a}\nspec: {containers: [{name: a, ports: text}]}\n"
	for _, dir := range []string{"", "deploy/web/"} {
		tree := func(extra string) string {
			root := t.TempDir()
			files := map[string]string{
				dir + "Chart.yaml":                       "apiVersion: v2\nname: web\nversion: 1.0.0\n",
				dir + "templates/pod.yaml":               object,
				dir + "templates/field.yaml":             field,
				dir + "charts/db/Chart.yaml":             "apiVersion: v2\nname: db\nversion: 1.0.0\n",
				dir + "charts/db/templates/sub/pod.yaml": object,
			}
			if extra != "" {
				files[extra] = object
			}
			writeTree(t, root, files)
			return root
		}
		run := func(s *Scanner, root string) ports.MisconfigScanReport {
			t.Helper()
			report, err := s.ScanConfigsReport(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			return report
		}
		render := func(text string) *Scanner { return New().WithHelmRunner(renderingRunner{rendered: []byte(text)}) }

		report := run(render(rendered), tree(""))
		if report.UnassessedInputs != 0 || len(report.UnresolvedInputs) != 0 || report.UnrenderedCharts != 0 {
			t.Errorf("%q rendered: unassessed %v, unresolved %q, unrendered %d, want none", dir, report.UnassessedReasons, report.UnresolvedInputs, report.UnrenderedCharts)
		}
		report = run(New(), tree(""))
		if report.UnassessedInputs != 0 || len(report.UnresolvedInputs) != 0 || report.UnrenderedCharts != 1 {
			t.Errorf("%q not rendered: unassessed %v, unresolved %q, unrendered %d, want only the chart", dir, report.UnassessedReasons, report.UnresolvedInputs, report.UnrenderedCharts)
		}
		report = run(render(rendered), tree(dir+"manifests/pod.yaml"))
		if report.UnassessedInputs != 1 || !strings.Contains(report.UnassessedReasons[0], dir+"manifests/pod.yaml") {
			t.Errorf("%q file beside the templates: unassessed %d %v, want its note", dir, report.UnassessedInputs, report.UnassessedReasons)
		}
		report = run(render(badField), tree(""))
		if len(report.UnresolvedInputs) != 1 || !strings.Contains(report.UnresolvedInputs[0], "container=a ports") {
			t.Errorf("%q field of the render: unresolved %q, want its note", dir, report.UnresolvedInputs)
		}
	}
}
