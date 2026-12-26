package misconfig

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const attributionFixtures = "testdata/kustomize_attribution"

// attrWant is one expected location. text is a substring the reported line must carry in the reported file,
// read independently of the scanner, so a finding that lands on the right line number in the wrong file, or
// on a neighbouring line, fails.
type attrWant struct {
	rule, resource string
	file           string
	line           int
	location       string
	text           string
}

// TestKustomizeFieldAttribution is the acceptance test for field attribution. Each fixture is a real overlay whose
// render was produced by `kustomize build` and committed next to it, so the test needs no binary. Every
// expected location was read off the authored files by hand.
func TestKustomizeFieldAttribution(t *testing.T) {
	cases := []struct {
		name  string
		wants []attrWant
	}{
		{
			// The issue's shape: a patch adds fields to a Job declared in a base, and an untouched field keeps
			// its base line. One patch is a strategic merge, one a JSON 6902 op list, one an inline literal.
			name: "additions",
			wants: []attrWant{
				{"kubernetes-privileged", "Job/migrate container=migrate", "overlay/job-patch.yaml", 11, ports.MisconfigLocationField, "privileged: true"},
				{"kubernetes-allow-priv-escalation", "Job/migrate container=migrate", "overlay/job-patch.yaml", 12, ports.MisconfigLocationField, "allowPrivilegeEscalation: true"},
				{"kubernetes-dangerous-capability", "Job/migrate container=migrate", "overlay/job-caps.yaml", 4, ports.MisconfigLocationField, "add:"},
				{"kubernetes-host-network", "Deployment/web", "overlay/kustomization.yaml", 20, ports.MisconfigLocationField, "hostNetwork: true"},
				{"kubernetes-host-pid", "Deployment/web", "base/web.yaml", 8, ports.MisconfigLocationField, "hostPID: true"},
				{"kubernetes-image-no-digest", "Job/migrate container=migrate", "base/job.yaml", 11, ports.MisconfigLocationField, "image: registry.example/migrate:1.0"},
				{"kubernetes-default-service-account", "Job/migrate", "base/job.yaml", 2, ports.MisconfigLocationResource, "kind: Job"},
			},
		},
		{
			// Two levels of overlays, each with a patch, a namePrefix and a namespace. The last patch to set a
			// field wins; a field only the middle level set stays there.
			name: "layers",
			wants: []attrWant{
				{"kubernetes-privileged", "Deployment/team-api container=api", "mid/raise.yaml", 11, ports.MisconfigLocationField, "privileged: true"},
				{"kubernetes-run-as-root", "Deployment/team-api container=api", "top/escalate.yaml", 12, ports.MisconfigLocationField, "runAsUser: 0"},
				{"kubernetes-allow-priv-escalation", "Deployment/team-api container=api", "top/escalate.yaml", 11, ports.MisconfigLocationField, "allowPrivilegeEscalation: true"},
				{"kubernetes-image-no-digest", "Deployment/team-api container=api", "base/api.yaml", 10, ports.MisconfigLocationField, "image: registry.example/api:1.0"},
			},
		},
		{
			// A label-selected patch may reach any resource, so the field it touches is never pinned to it or
			// to the base: the finding keeps the declaration and says so. A generated ConfigMap has no file.
			name: "ambiguous",
			wants: []attrWant{
				{"kubernetes-privileged", "Deployment/worker container=worker", "base/worker.yaml", 2, ports.MisconfigLocationResource, "kind: Deployment"},
				{"kubernetes-image-no-digest", "Deployment/worker container=worker", "base/worker.yaml", 13, ports.MisconfigLocationField, "image: registry.example/worker:1.0"},
				{"kubernetes-configmap-credential", "ConfigMap/worker-settings", "overlay/kustomization.yaml", 1, ports.MisconfigLocationRender, "resources:"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(attributionFixtures, tc.name)
			rendered, err := os.ReadFile(filepath.Join(attributionFixtures, "rendered", tc.name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: rendered}).ScanConfigs(context.Background(), root)
			if err != nil {
				t.Fatalf("ScanConfigs: %v", err)
			}
			assertAttributionPreservesFindings(t, got, rendered)
			for _, w := range tc.wants {
				f, ok := findAttributed(got, w.rule, w.resource)
				if !ok {
					t.Errorf("%s on %s: not reported", w.rule, w.resource)
					continue
				}
				if f.File != w.file || f.Line != w.line || f.Location != w.location {
					t.Errorf("%s on %s: got %s:%d (%s), want %s:%d (%s)", w.rule, w.resource, f.File, f.Line, f.Location, w.file, w.line, w.location)
					continue
				}
				if line := authoredLine(t, root, f.File, f.Line); !strings.Contains(line, w.text) {
					t.Errorf("%s on %s: %s:%d reads %q, which does not carry %q", w.rule, w.resource, f.File, f.Line, line, w.text)
				}
			}
		})
	}
}

// assertAttributionPreservesFindings: attribution moves locations and nothing else. The same rules fire on
// the same resources, as many times, as a scan of the render with no attribution at all.
func assertAttributionPreservesFindings(t *testing.T, got []ports.MisconfigRawFinding, rendered []byte) {
	t.Helper()
	result := scanKubernetesFrom(t.Context(), "kustomization.yaml", rendered, nil)
	plain := append(append(result.findings, networkPolicyFindings(result)...), secretReaderFindings(result)...)
	key := func(fs []ports.MisconfigRawFinding) []string {
		out := make([]string, 0, len(fs))
		for _, f := range fs {
			out = append(out, f.RuleID+"|"+f.Resource+"|"+string(f.Severity)+"|"+f.Title)
		}
		sort.Strings(out)
		return out
	}
	a, b := key(got), key(plain)
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("attribution changed the findings themselves:\nattributed:\n%s\nplain render:\n%s", strings.Join(a, "\n"), strings.Join(b, "\n"))
	}
	for _, f := range got {
		if f.Location == "" {
			t.Errorf("%s on %s: a rendered finding must say what its location is", f.RuleID, f.Resource)
		}
	}
}

func findAttributed(fs []ports.MisconfigRawFinding, rule, resource string) (ports.MisconfigRawFinding, bool) {
	for _, f := range fs {
		if f.RuleID == rule && f.Resource == resource {
			return f, true
		}
	}
	return ports.MisconfigRawFinding{}, false
}

func authoredLine(t *testing.T, root, rel string, line int) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("reported file %s does not exist: %v", rel, err)
	}
	lines := strings.Split(string(body), "\n")
	if line < 1 || line > len(lines) {
		t.Fatalf("reported line %s:%d is outside the file (%d lines)", rel, line, len(lines))
	}
	return lines[line-1]
}

// TestKustomizeFixtureRendersMatchTheBinary keeps the committed renders honest: when kustomize is installed,
// each must equal what it produces from the fixture today.
func TestKustomizeFixtureRendersMatchTheBinary(t *testing.T) {
	if _, err := exec.LookPath("kustomize"); err != nil {
		t.Skip("kustomize binary not on PATH")
	}
	for name, dir := range map[string]string{"additions": "additions/overlay", "layers": "layers/top", "ambiguous": "ambiguous/overlay"} {
		out, err := exec.Command("kustomize", "build", filepath.Join(attributionFixtures, dir)).Output()
		if err != nil {
			t.Fatalf("kustomize build %s: %v", dir, err)
		}
		want, err := os.ReadFile(filepath.Join(attributionFixtures, "rendered", name+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != string(want) {
			t.Errorf("rendered/%s.yaml is stale; regenerate it with kustomize build %s", name, dir)
		}
	}
}

// TestKustomizeAttributionEdgeCases covers the shapes where no single authored field line exists. A resource
// two files declare and a value a later transformer changed resolve to the declaration. An inline patch folded
// so its lines are lost resolves to its kustomization entry, labelled as a patch location, never as the
// resource declaration.
func TestKustomizeAttributionEdgeCases(t *testing.T) {
	const base = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostPID: false\n  containers:\n    - name: c\n      image: c:1.0\n"
	const rendered = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - image: c:1.0\n    name: c\n  hostPID: true\n"
	const limitsBase = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: c:1.0\n" +
		"      resources:\n        limits:\n          memory: 64Mi\n"
	const limitsRendered = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - image: c:1.0\n    name: c\n" +
		"    resources:\n      limits:\n        cpu: 100m\n        memory: 64Mi\n"
	const envBase = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: c:1.0\n" +
		"      env:\n        - name: LOG\n          value: debug\n"
	capsBase := func(entry string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: c:1.0\n" +
			"      securityContext:\n        capabilities:\n          " + entry + "\n"
	}
	capsPatch := func(entry string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n" +
			"      securityContext:\n        capabilities:\n          " + entry + "\n"
	}
	const capsRendered = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - image: c:1.0\n    name: c\n" +
		"    securityContext:\n      capabilities:\n        add:\n        - SYS_ADMIN\n        drop:\n        - ALL\n"
	cases := []struct {
		name     string
		files    map[string]string
		rendered string // defaults to the hostPID render
		rule     string // defaults to kubernetes-host-pid
		resource string // defaults to Pod/p
		file     string
		line     int
		location string
	}{
		{
			name: "a patch that selects two resources by label is ambiguous even when the base agrees",
			files: map[string]string{
				"pod.yaml":           strings.NewReplacer("hostPID: false", "hostPID: true", "name: p\n", "name: p\n  labels: {app: p}\n").Replace(base),
				"other.yaml":         strings.Replace(base, "name: p\n", "name: q\n  labels: {app: p}\n", 1),
				"pid.yaml":           "- op: replace\n  path: /spec/hostPID\n  value: true\n",
				"kustomization.yaml": "resources:\n  - pod.yaml\n  - other.yaml\npatches:\n  - path: pid.yaml\n    target:\n      labelSelector: app=p\n",
			},
			file: "pod.yaml", line: 2, location: ports.MisconfigLocationResource,
		},
		{
			name: "a block a patch merges into stays with the base that declared it",
			files: map[string]string{
				"pod.yaml":           limitsBase,
				"cpu.yaml":           "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      resources:\n        limits:\n          cpu: 100m\n",
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: cpu.yaml\n",
			},
			rendered: limitsRendered, rule: "kubernetes-no-cpu-request", resource: "Pod/p container=c",
			file: "pod.yaml", line: 9, location: ports.MisconfigLocationField,
		},
		{
			name: "a component's patch reaches the resources of the kustomization that includes it",
			files: map[string]string{
				"pod.yaml":                strings.Replace(base, "hostPID: false", "hostPID: true", 1),
				"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\npatches:\n  - path: pid.yaml\n",
				"comp/pid.yaml":           "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostPID: true\n",
				"kustomization.yaml":      "resources:\n  - pod.yaml\ncomponents:\n  - comp\n",
			},
			file: "comp/pid.yaml", line: 6, location: ports.MisconfigLocationField,
		},
		{
			name: "folded inline patch keeps the patch entry and labels it",
			files: map[string]string{
				"pod.yaml": base,
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - target:\n      kind: Pod\n      name: p\n    patch: >-\n" +
					"      [{\"op\": \"replace\", \"path\": \"/spec/hostPID\", \"value\": true}]\n",
			},
			file: "kustomization.yaml", line: 7, location: ports.MisconfigLocationPatch,
		},
		{
			name: "two declarations of one resource resolve no field",
			files: map[string]string{
				"pod.yaml":           strings.Replace(base, "hostPID: false", "hostPID: true", 1),
				"copy.yaml":          strings.Replace(base, "hostPID: false", "hostPID: true", 1),
				"kustomization.yaml": "resources:\n  - pod.yaml\n  - copy.yaml\n",
			},
			file: "pod.yaml", line: 2, location: ports.MisconfigLocationResource,
		},
		{
			name: "a base value that differs from the render is not claimed",
			files: map[string]string{
				"pod.yaml":           base,
				"kustomization.yaml": "resources:\n  - pod.yaml\n",
			},
			file: "pod.yaml", line: 2, location: ports.MisconfigLocationResource,
		},
		{
			// The render sorts env before image, so the container entry line is the env line.
			name: "an env a patch adds resolves to the patch when env opens the rendered entry",
			files: map[string]string{
				"pod.yaml": base,
				"env.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      env:\n" +
					"        - name: TOKEN\n          valueFrom:\n            secretKeyRef:\n              name: api\n              key: token\n",
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: env.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - env:\n    - name: TOKEN\n      valueFrom:\n" +
				"        secretKeyRef:\n          key: token\n          name: api\n    image: c:1.0\n    name: c\n  hostPID: false\n",
			rule: "kubernetes-secret-env-var", resource: "Pod/p container=c",
			file: "env.yaml", line: 8, location: ports.MisconfigLocationField,
		},
		{
			name: "an envFrom a patch adds resolves to the patch when it opens the rendered entry",
			files: map[string]string{
				"pod.yaml": base,
				"ef.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      envFrom:\n" +
					"        - secretRef:\n            name: api\n",
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: ef.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - envFrom:\n    - secretRef:\n        name: api\n" +
				"    image: c:1.0\n    name: c\n  hostPID: false\n",
			rule: "kubernetes-secret-env-var", resource: "Pod/p container=c",
			file: "ef.yaml", line: 8, location: ports.MisconfigLocationField,
		},
		{
			name: "an envFrom a patch adds next to a base env resolves to the patch",
			files: map[string]string{
				"pod.yaml": envBase,
				"ef.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      envFrom:\n" +
					"        - secretRef:\n            name: api\n",
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: ef.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - env:\n    - name: LOG\n      value: debug\n" +
				"    envFrom:\n    - secretRef:\n        name: api\n    image: c:1.0\n    name: c\n",
			rule: "kubernetes-secret-env-var", resource: "Pod/p container=c",
			file: "ef.yaml", line: 8, location: ports.MisconfigLocationField,
		},
		{
			name: "a secret env a patch merges into a base env list resolves to the patch",
			files: map[string]string{
				"pod.yaml": envBase,
				"env.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      env:\n" +
					"        - name: TOKEN\n          valueFrom:\n            secretKeyRef:\n              name: api\n              key: token\n",
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: env.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - env:\n    - name: LOG\n      value: debug\n" +
				"    - name: TOKEN\n      valueFrom:\n        secretKeyRef:\n          key: token\n          name: api\n    image: c:1.0\n    name: c\n",
			rule: "kubernetes-secret-env-var", resource: "Pod/p container=c",
			file: "env.yaml", line: 8, location: ports.MisconfigLocationField,
		},
		{
			name: "a literal credential a patch merges into a base env list resolves to the patch",
			files: map[string]string{
				"pod.yaml": envBase,
				"env.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      env:\n" +
					"        - name: DB_PASSWORD\n          value: example\n",
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: env.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - env:\n    - name: LOG\n      value: debug\n" +
				"    - name: DB_PASSWORD\n      value: example\n    image: c:1.0\n    name: c\n",
			rule: "kubernetes-secret-in-env", resource: "Pod/p container=c",
			file: "env.yaml", line: 8, location: ports.MisconfigLocationField,
		},
		{
			name: "a capability a patch adds to a base capabilities block resolves to the patch",
			files: map[string]string{
				"pod.yaml":           capsBase("drop: [ALL]"),
				"caps.yaml":          capsPatch("add: [SYS_ADMIN]"),
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: caps.yaml\n",
			},
			rendered: capsRendered, rule: "kubernetes-dangerous-capability", resource: "Pod/p container=c",
			file: "caps.yaml", line: 9, location: ports.MisconfigLocationField,
		},
		{
			name: "a capability the base added stays with the base when a patch only drops",
			files: map[string]string{
				"pod.yaml":           capsBase("add: [SYS_ADMIN]"),
				"caps.yaml":          capsPatch("drop: [ALL]"),
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: caps.yaml\n",
			},
			rendered: capsRendered, rule: "kubernetes-dangerous-capability", resource: "Pod/p container=c",
			file: "pod.yaml", line: 10, location: ports.MisconfigLocationField,
		},
		{
			name: "a block two patches write into keeps the declaration",
			files: map[string]string{
				"pod.yaml":           capsBase("drop: [ALL]"),
				"caps.yaml":          capsPatch("add: [SYS_ADMIN]"),
				"drop.yaml":          capsPatch("drop: [ALL]"),
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: caps.yaml\n  - path: drop.yaml\n",
			},
			rendered: capsRendered, rule: "kubernetes-dangerous-capability", resource: "Pod/p container=c",
			file: "pod.yaml", line: 2, location: ports.MisconfigLocationResource,
		},
		{
			name: "a JSON 6902 add into a base capabilities block resolves to the operation",
			files: map[string]string{
				"pod.yaml":           capsBase("drop: [ALL]"),
				"caps.yaml":          "- op: add\n  path: /spec/containers/0/securityContext/capabilities/add\n  value: [SYS_ADMIN]\n",
				"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: caps.yaml\n    target:\n      kind: Pod\n      name: p\n",
			},
			rendered: capsRendered, rule: "kubernetes-dangerous-capability", resource: "Pod/p container=c",
			file: "caps.yaml", line: 1, location: ports.MisconfigLocationField,
		},
		{
			name: "a snippet annotation a patch adds next to a base annotation resolves to the patch",
			files: map[string]string{
				"ing.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n" +
					"    kubernetes.io/ingress.class: nginx\nspec:\n  tls:\n    - secretName: web-tls\n",
				"snippet.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n" +
					"    nginx.ingress.kubernetes.io/server-snippet: return 200;\n",
				"kustomization.yaml": "resources:\n  - ing.yaml\npatches:\n  - path: snippet.yaml\n",
			},
			rendered: "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    kubernetes.io/ingress.class: nginx\n" +
				"    nginx.ingress.kubernetes.io/server-snippet: return 200;\n  name: web\nspec:\n  tls:\n  - secretName: web-tls\n",
			rule: "kubernetes-ingress-annotation-snippet", resource: "Ingress/web",
			file: "snippet.yaml", line: 5, location: ports.MisconfigLocationField,
		},
		{
			name: "a credential a patch adds to a base ConfigMap resolves to the patch",
			files: map[string]string{
				"cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  LOG: debug\n",
				"cred.yaml":          "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  DB_PASSWORD: example\n",
				"kustomization.yaml": "resources:\n  - cm.yaml\npatches:\n  - path: cred.yaml\n",
			},
			rendered: "apiVersion: v1\ndata:\n  DB_PASSWORD: example\n  LOG: debug\nkind: ConfigMap\nmetadata:\n  name: settings\n",
			rule:     "kubernetes-configmap-credential", resource: "ConfigMap/settings",
			file: "cred.yaml", line: 5, location: ports.MisconfigLocationField,
		},
		{
			name: "an unpatched base field resolves to its line",
			files: map[string]string{
				"pod.yaml":           strings.Replace(base, "hostPID: false", "hostPID: true", 1),
				"kustomization.yaml": "resources:\n  - pod.yaml\n",
			},
			file: "pod.yaml", line: 6, location: ports.MisconfigLocationField,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, tc.files)
			render, rule, resource := rendered, "kubernetes-host-pid", "Pod/p"
			if tc.rendered != "" {
				render, rule, resource = tc.rendered, tc.rule, tc.resource
			}
			got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(render)}).ScanConfigs(context.Background(), root)
			if err != nil {
				t.Fatalf("ScanConfigs: %v", err)
			}
			f, ok := findAttributed(got, rule, resource)
			if !ok {
				t.Fatalf("%s not reported: %+v", rule, got)
			}
			if f.File != tc.file || f.Line != tc.line || f.Location != tc.location {
				t.Errorf("got %s:%d (%s), want %s:%d (%s)", f.File, f.Line, f.Location, tc.file, tc.line, tc.location)
			}
		})
	}
}

// TestKustomizeBlockReRunsAreSharedAndBounded: every rule on one patched block reuses a single re-run of the
// document, and a document with more patched blocks than the limit labels the rest as the resource declaration
// instead of guessing.
func TestKustomizeBlockReRunsAreSharedAndBounded(t *testing.T) {
	scan := func(t *testing.T, containers int) (*kustomizeAttribution, []ports.MisconfigRawFinding) {
		t.Helper()
		head := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n"
		base, patch, render := head, head, head
		for i := range containers {
			base += fmt.Sprintf("    - name: c%d\n      image: c:1.0\n", i)
			patch += fmt.Sprintf("    - name: c%d\n      ports:\n        - containerPort: 80\n", i)
			render += fmt.Sprintf("  - image: c:1.0\n    name: c%d\n    ports:\n    - containerPort: 80\n", i)
		}
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"pod.yaml":           base,
			"ports.yaml":         patch,
			"kustomization.yaml": "resources:\n  - pod.yaml\npatches:\n  - path: ports.yaml\n",
		})
		attr := buildKustomizeAttribution(t.Context(), root, root)
		if attr == nil {
			t.Fatal("attribution index not built")
		}
		got := scanKubernetesAttributed(t.Context(), "kustomization.yaml", []byte(render), attr.origin(), attr.resolveField(t.Context(), "kustomization.yaml")).findings
		return attr, got
	}
	const rule = "kubernetes-no-read-only-root-fs"

	t.Run("one re-run per block", func(t *testing.T) {
		attr, got := scan(t, 3)
		// One per container entry, shared by its dozen missing-key rules.
		if attr.reRuns != 3 {
			t.Errorf("re-runs = %d, want 3", attr.reRuns)
		}
		f, ok := findAttributed(got, rule, "Pod/p container=c2")
		if !ok || f.File != "pod.yaml" || f.Line != 11 || f.Location != ports.MisconfigLocationField {
			t.Errorf("c2: got %+v, want pod.yaml:11 (field)", f)
		}
	})

	t.Run("past the limit the declaration is kept", func(t *testing.T) {
		attr, got := scan(t, maxBlockReRuns+6)
		if attr.reRuns != maxBlockReRuns {
			t.Errorf("re-runs = %d, want the limit %d", attr.reRuns, maxBlockReRuns)
		}
		first, ok := findAttributed(got, rule, "Pod/p container=c0")
		if !ok || first.File != "pod.yaml" || first.Line != 7 || first.Location != ports.MisconfigLocationField {
			t.Errorf("c0: got %+v, want pod.yaml:7 (field)", first)
		}
		last, ok := findAttributed(got, rule, fmt.Sprintf("Pod/p container=c%d", maxBlockReRuns+5))
		if !ok || last.File != "pod.yaml" || last.Line != 2 || last.Location != ports.MisconfigLocationResource {
			t.Errorf("last container: got %+v, want pod.yaml:2 (resource)", last)
		}
	})
}

func TestPatchAuthors(t *testing.T) {
	k := func(s string) pathSeg { return pathSeg{key: s} }
	item := pathSeg{item: true, name: "c"}
	cases := []struct {
		name string
		path []pathSeg
		want bool
	}{
		{"kind is identity", []pathSeg{k("kind")}, false},
		{"metadata name is identity", []pathSeg{k("metadata"), k("name")}, false},
		{"metadata namespace is identity", []pathSeg{k("metadata"), k("namespace")}, false},
		{"list item name is a merge key", []pathSeg{k("spec"), k("containers"), item, k("name")}, false},
		{"a label is authored", []pathSeg{k("metadata"), k("labels"), k("tier")}, true},
		{"a container field is authored", []pathSeg{k("spec"), k("containers"), item, k("image")}, true},
		{"a top-level name field is authored", []pathSeg{k("spec"), k("name")}, true},
		{"empty path", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := patchAuthors(tc.path); got != tc.want {
				t.Errorf("patchAuthors = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSplitPointerUnescapes(t *testing.T) {
	got := splitPointer("/metadata/annotations/a~1b~0c")
	if strings.Join(got, "|") != "metadata|annotations|a/b~c" {
		t.Errorf("splitPointer = %q", got)
	}
	if splitPointer("/") != nil {
		t.Error("the root pointer has no segments")
	}
}

// TestKustomizeIdenticalInlinePatchesKeepTheirOwnLines: two inline patches with the same text, aimed at two
// resources, each resolve to their own position in the kustomization file.
func TestKustomizeIdenticalInlinePatchesKeepTheirOwnLines(t *testing.T) {
	pod := func(name string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\nspec:\n  hostPID: false\n  containers:\n    - name: c\n      image: c:1.0\n"
	}
	render := func(name string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\nspec:\n  containers:\n  - image: c:1.0\n    name: c\n  hostPID: true\n"
	}
	inline := "    patch: |-\n      - op: replace\n        path: /spec/hostPID\n        value: true\n"
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"p.yaml": pod("p"),
		"q.yaml": pod("q"),
		// The first entry's `patch: |-` is line 8, so its `value:` is line 11; the second entry's is line 18.
		"kustomization.yaml": "resources:\n  - p.yaml\n  - q.yaml\npatches:\n  - target:\n      kind: Pod\n      name: p\n" + inline +
			"  - target:\n      kind: Pod\n      name: q\n" + inline,
	})
	got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(render("p") + "---\n" + render("q"))}).ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigs: %v", err)
	}
	for resource, line := range map[string]int{"Pod/p": 11, "Pod/q": 18} {
		f, ok := findAttributed(got, "kubernetes-host-pid", resource)
		if !ok {
			t.Fatalf("%s: kubernetes-host-pid not reported", resource)
		}
		if f.File != "kustomization.yaml" || f.Line != line || f.Location != ports.MisconfigLocationField {
			t.Errorf("%s: got %s:%d (%s), want kustomization.yaml:%d (field)", resource, f.File, f.Line, f.Location, line)
		}
		if text := authoredLine(t, root, f.File, f.Line); !strings.Contains(text, "value: true") {
			t.Errorf("%s: kustomization.yaml:%d reads %q", resource, f.Line, text)
		}
	}
}

// TestKustomizeAttributionRefusesASymlinkOutOfRoot: a reference that leaves the scanned tree through a
// symlink is not read, so the finding is labelled as coming from the render.
func TestKustomizeAttributionRefusesASymlinkOutOfRoot(t *testing.T) {
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostPID: true\n"})
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	writeTree(t, root, map[string]string{"kustomization.yaml": "resources:\n  - link/pod.yaml\n"})
	render := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostPID: true\n"
	got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(render)}).ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigs: %v", err)
	}
	f, ok := findAttributed(got, "kubernetes-host-pid", "Pod/p")
	if !ok {
		t.Fatal("kubernetes-host-pid not reported")
	}
	if f.File != "kustomization.yaml" || f.Line != 1 || f.Location != ports.MisconfigLocationRender {
		t.Errorf("got %s:%d (%s), want kustomization.yaml:1 (render)", f.File, f.Line, f.Location)
	}
}

// TestPathAtLineSplitsAListEntryFromItsFirstKey: the line that opens a list entry also holds its first key.
// It reads as the key only for a rule that reports that key, and as the entry for every other rule.
func TestPathAtLineSplitsAListEntryFromItsFirstKey(t *testing.T) {
	const doc = "spec:\n  containers:\n  - image: c:1.0\n    name: c\n  - name: d\n  - envFrom:\n    - secretRef:\n        name: api\n    name: e\n"
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &node); err != nil {
		t.Fatal(err)
	}
	root := node.Content[0]
	cases := []struct {
		name    string
		line    int
		itemKey []string
		want    string
	}{
		{"an image rule reads the image key", 3, []string{"image"}, "spec.containers[c].image"},
		{"any other rule reads the entry", 3, nil, "spec.containers[c]"},
		{"a rule about another key reads the entry", 3, []string{"env"}, "spec.containers[c]"},
		{"a later key is unambiguous", 4, nil, "spec.containers[c].name"},
		{"an entry whose first key is name", 5, nil, "spec.containers[d]"},
		{"a secret source rule reads envFrom", 6, []string{"env", "envFrom"}, "spec.containers[e].envFrom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _, ok := pathAtLine(testSteps(), root, tc.line, tc.itemKey)
			if !ok {
				t.Fatalf("line %d resolved to nothing", tc.line)
			}
			var parts []string
			for _, seg := range path {
				if seg.item {
					parts[len(parts)-1] += "[" + seg.name + "]"
					continue
				}
				parts = append(parts, seg.key)
			}
			if got := strings.Join(parts, "."); got != tc.want {
				t.Errorf("pathAtLine(%d, %q) = %s, want %s", tc.line, tc.itemKey, got, tc.want)
			}
		})
	}
}
