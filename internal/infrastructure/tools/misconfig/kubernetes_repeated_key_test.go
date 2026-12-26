package misconfig

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// An object that repeats kind or apiVersion is reported as an unassessed input whenever any of the given
// values is a built-in Kubernetes kind that the rules cover. A ConfigMap without a repeated key and a custom
// or uncovered kind give no new notice.
func TestKubernetesRepeatedIdentityKeyIsReported(t *testing.T) {
	const privPodTail = "metadata:\n  name: a\nspec:\n  containers:\n  - name: c\n    image: x\n    securityContext:\n      privileged: true\n"
	for _, tc := range []struct {
		name, file, body string
		gaps             int
	}{
		{"covered group after malformed group", "pod.yml", "apiVersion: /v1\napiVersion: v1\nkind: Pod\n", 1},
		{"kind repeated by a key alias", "pod.yml", "apiVersion: v1\n&field kind: Pod\n*field : Namespace\n", 1},
		{"apiVersion repeated by a key alias", "pod.yml", "&field apiVersion: v1\n*field : example.org/v1\nkind: Pod\n", 1},
		{"covered kind in the middle", "pod.yaml", "apiVersion: v1\nkind: Event\nkind: Pod\nkind: Namespace\n", 1},
		{"covered group in the middle", "role.yaml",
			"apiVersion: x/v1\napiVersion: rbac.authorization.k8s.io/v1\napiVersion: y/v1\nkind: RoleBinding\n", 1},
		{"autoscaling", "hpa.yaml",
			"apiVersion: autoscaling/v2\nkind: Widget\nkind: HorizontalPodAutoscaler\n", 1},
		{"policy", "pdb.yaml", "apiVersion: policy/v1\nkind: Widget\nkind: PodDisruptionBudget\n", 1},
		{"discovery", "slice.yaml",
			"apiVersion: discovery.k8s.io/v1\nkind: Widget\nkind: EndpointSlice\n", 1},
		{"nested keys are unrelated", "cm.yml",
			"apiVersion: v1\nkind: ConfigMap\nmetadata: {namespace: prod}\ndata: {kind: Pod, apiVersion: v1}\n", 0},
		{"unknown group with a misleading version", "cr.yml", "apiVersion: apps.example/v1\nkind: Widget\nkind: Deployment\n", 0},
		{"merge sequence uses the first source", "cm.yml",
			"apiVersion: v1\n<<: [{kind: ConfigMap}, {kind: Pod}]\ndata: {k: [bad]}\n", 0},
		{"repeated keys in a nested field", "cm.yml", "apiVersion: v1\nkind: ConfigMap\ndata: {kind: Pod, kind: Job}\n", 0},
		{"custom group with invalid version", "pod.yml", "apiVersion: example.com/v1\napiVersion: []\nkind: Pod\n", 0},
		{"custom group on List", "cr.yml", "apiVersion: example.com/v1\nkind: List\nkind: List\nitems: []\n", 0},
		{"named group missing its name", "cr.yml", "apiVersion: /v1\nkind: Widget\nkind: Pod\n", 0},
		{"only covered kind is an alias", "pod.yaml", "k: &k Pod\napiVersion: v1\nkind: Event\nkind: *k\n", 1},
		{"only covered group is an alias", "job.yaml", "v: &v batch/v1\napiVersion: x/v1\napiVersion: *v\nkind: Job\n", 1},
		{"last JSON kind null", "pod.json", `{"apiVersion":"v1","kind":"Pod","kind":null}`, 1},
		{"last JSON version empty", "pod.json", `{"apiVersion":"v1","apiVersion":"","kind":"Pod"}`, 1},
		{"quoted kind key", "pod.yml", "apiVersion: v1\n'kind': Event\nkind: Pod\n", 1},
		{"single kind without apiVersion", "unrelated.yaml", "kind: Pod\nkindName: a\n" + privPodTail, 0},
		{"empty apiVersion List wrapper", "list.yml", "apiVersion: \"\"\nkind: List\nkind: Pod\nitems: []\n", 1},
		{"no kind", "empty.yml", "apiVersion: v1\napiVersion: v1\nkind: ~\n", 0},
		{"no scalar versions", "pod.yaml", "apiVersion: ~\napiVersion: []\nkind: Pod\n", 1},
		{"issue repro ConfigMap then Pod", "pod.yaml", "apiVersion: v1\nkind: ConfigMap\nkind: Pod\n" + privPodTail, 1},
		{"Pod then ConfigMap", "pod.yaml", "apiVersion: v1\nkind: Pod\nkind: ConfigMap\n" + privPodTail, 1},
		{"null kind then Pod", "pod.yaml", "apiVersion: v1\nkind: ~\nkind: Pod\n" + privPodTail, 1},
		{"empty string kind then Pod", "pod.yaml", "apiVersion: v1\nkind: \"\"\nkind: Pod\n" + privPodTail, 1},
		{"non-scalar kind then Pod", "pod.yaml", "apiVersion: v1\nkind: [ConfigMap]\nkind: Pod\n" + privPodTail, 1},
		{"repeated apiVersion custom then v1 Pod", "pod.yaml",
			"apiVersion: example.com/v1\napiVersion: v1\nkind: Pod\n" + privPodTail, 1},
		{"repeated apiVersion null then apps/v1 Deployment", "deploy.yaml",
			"apiVersion: ~\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a}\nspec: {}\n", 1},
		{"repeated apiVersion non-scalar then RBAC ClusterRole", "role.yaml",
			"apiVersion: [x]\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: r}\nrules: []\n", 1},
		{"repeated apiVersion custom then apps/v1 Deployment", "deploy.yaml",
			"apiVersion: example.com/v1\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a}\nspec: {}\n", 1},
		{"repeated apiVersion custom then batch/v1 Job", "job.yaml",
			"apiVersion: example.com/v1\napiVersion: batch/v1\nkind: Job\nmetadata: {name: a}\nspec: {}\n", 1},
		{"repeated apiVersion custom then RBAC ClusterRole", "role.yaml",
			"apiVersion: example.com/v1\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: r}\nrules: []\n", 1},
		{"repeated kind ConfigMap then ClusterRole", "role.yaml",
			"apiVersion: rbac.authorization.k8s.io/v1\nkind: ConfigMap\nkind: ClusterRole\nmetadata: {name: r}\nrules: []\n", 1},
		{"both apiVersion and kind repeated", "deploy.yaml",
			"apiVersion: example.com/v1\napiVersion: apps/v1\nkind: ConfigMap\nkind: Deployment\nmetadata: {name: a}\nspec: {}\n", 1},
		{"repeated kind without apiVersion value", "pod.yaml", "apiVersion:\nkind: ConfigMap\nkind: Pod\n" + privPodTail, 1},
		{"repeated apiVersion covered then custom", "pod.yaml",
			"apiVersion: v1\napiVersion: example.com/v1\nkind: Pod\n" + privPodTail, 1},
		{"repeated kind same covered value twice", "pod.yaml", "apiVersion: v1\nkind: Pod\nkind: Pod\n" + privPodTail, 1},
		{"repeated apiVersion same custom value twice", "cr.yaml",
			"apiVersion: example.com/v1\napiVersion: example.com/v1\nkind: Pod\nmetadata: {name: a}\n", 0},
		{"repeated kind ConfigMap then Ingress", "ing.yaml",
			"apiVersion: networking.k8s.io/v1\nkind: ConfigMap\nkind: Ingress\nmetadata:\n  name: a\n  annotations:\n    nginx.ingress.kubernetes.io/server-snippet: x\nspec: {}\n", 1},
		{"repeated kind Namespace then extensions Ingress", "ing.yaml",
			"apiVersion: extensions/v1beta1\nkind: Namespace\nkind: Ingress\nmetadata: {name: a}\nspec: {}\n", 1},
		{"repeated apiVersion custom then networking Ingress", "ing.yaml",
			"apiVersion: example.com/v1\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: a}\nspec: {}\n", 1},
		{"repeated kind Namespace then NetworkPolicy", "netpol.yaml",
			"apiVersion: networking.k8s.io/v1\nkind: Namespace\nkind: NetworkPolicy\nmetadata: {name: deny, namespace: a}\nspec: {podSelector: {}}\n", 1},
		{"repeated kind Namespace then Secret", "sec.yaml",
			"apiVersion: v1\nkind: Namespace\nkind: Secret\nmetadata: {name: a}\nstringData: {password: example}\n", 1},
		{"repeated kind Namespace then ServiceAccount", "sa.yaml",
			"apiVersion: v1\nkind: Namespace\nkind: ServiceAccount\nmetadata: {name: a}\n", 1},
		{"repeated kind Namespace then Service", "svc.yaml",
			"apiVersion: v1\nkind: Namespace\nkind: Service\nmetadata: {name: a}\n", 1},
		{"repeated kind Namespace then EphemeralContainers", "eph.yaml",
			"apiVersion: v1\nkind: Namespace\nkind: EphemeralContainers\nmetadata: {name: a}\nephemeralContainers:\n  - {name: d, securityContext: {privileged: true}}\n", 1},
		{"repeated kind Namespace then ConfigMap", "cm.yaml",
			"apiVersion: v1\nkind: Namespace\nkind: ConfigMap\nmetadata: {name: a}\ndata: {db_password: example}\n", 1},
		{"repeated kind Namespace then List with items", "list.yaml",
			"apiVersion: v1\nkind: Namespace\nkind: List\nitems:\n  - apiVersion: v1\n    kind: Pod\n    metadata: {name: a}\n", 1},
		{"repeated kind Namespace then List without items gives no notice", "list.yaml", "apiVersion: v1\nkind: Namespace\nkind: List\nmetadata: {name: a}\n", 0},
		{"repeated kind Namespace then DeploymentList with items", "list.yaml",
			"apiVersion: apps/v1\nkind: Namespace\nkind: DeploymentList\nitems: []\n", 1},
		{"repeated kind Namespace then ConfigMapList with items", "list.yaml",
			"apiVersion: v1\nkind: Namespace\nkind: ConfigMapList\nitems: []\n", 1},
		{"repeated kind List then Pod with empty items", "list.yaml", "apiVersion: v1\nkind: List\nkind: Pod\nitems: []\n" + privPodTail, 1},
		{"repeated kind List then Pod with null items", "list.yaml", "apiVersion: v1\nkind: List\nkind: Pod\nitems:\n" + privPodTail, 1},
		{"repeated kind DeploymentList then PodList", "list.yaml",
			"apiVersion: apps/v1\nkind: DeploymentList\nkind: PodList\nitems: []\n", 1},
		{"repeated apiVersion on List with empty items", "list.yaml", "apiVersion: example.com/v1\napiVersion: v1\nkind: List\nitems: []\n", 1},
		{"repeated kind in JSON manifest", "pod.json",
			`{"apiVersion":"v1","kind":"ConfigMap","kind":"Pod","metadata":{"name":"a"},"spec":{"containers":[{"name":"c","image":"x","securityContext":{"privileged":true}}]}}`, 1},
		{"repeated kind inside merged mapping", "pod.yaml",
			"x-base: &base\n  apiVersion: v1\n  kind: ConfigMap\n  kind: Pod\n<<: *base\n" + privPodTail, 1},
		{"duplicate merge keys supplying ConfigMap and Pod", "pod.yaml",
			"x-a: &a {kind: ConfigMap}\nx-b: &b {kind: Pod}\napiVersion: v1\n<<: *a\n<<: *b\n" + privPodTail, 1},
		{"duplicate merge keys supplying Pod and ConfigMap", "pod.yaml",
			"x-a: &a {kind: Pod}\nx-b: &b {kind: ConfigMap}\napiVersion: v1\n<<: *a\n<<: *b\n" + privPodTail, 1},
		{"repeated kind via alias value", "pod.yaml",
			"x-kind: &k Pod\napiVersion: v1\nkind: ConfigMap\nkind: *k\n" + privPodTail, 1},
		{"covered kind after alias key", "pod.yaml",
			"apiVersion: v1\n&field kind: ConfigMap\n*field : Pod\n" + privPodTail, 1},
		{"covered apiVersion after alias key", "pod.yaml",
			"&field apiVersion: example.com/v1\n*field : v1\nkind: Pod\n" + privPodTail, 1},
		{"ConfigMap without repeated key gives no notice", "cm.yaml",
			"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: prod}\ndata: {k: v}\n", 0},
		{"unreadable ConfigMap without repeated key gives no notice", "cm.yaml",
			"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: prod}\ndata: {k: [1, 2]}\n", 0},
		{"ConfigMap with repeated data key only gives no notice", "cm.yaml",
			"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: prod}\ndata: {a: b}\ndata: {c: d}\n", 0},
		{"direct ConfigMap overriding merged Pod with bad data gives no notice", "cm.yaml",
			"x-base: &base {kind: Pod}\napiVersion: v1\n<<: *base\nkind: ConfigMap\nmetadata: {name: a, namespace: prod}\ndata: {k: [1, 2]}\n", 0},
		{"custom resource with repeated kind gives no notice", "cr.yaml",
			"apiVersion: example.com/v1\nkind: Widget\nkind: Gadget\nmetadata: {name: a}\n", 0},
		{"custom resource with repeated custom apiVersion gives no notice", "cr.yaml",
			"apiVersion: example.com/v1\napiVersion: example.com/v2\nkind: Pod\nmetadata: {name: a}\n", 0},
		{"custom apiVersion and null apiVersion on Pod gives no notice", "cr.yaml",
			"apiVersion: example.com/v1\napiVersion: ~\nkind: Pod\nmetadata: {name: a}\n", 0},
		{"custom apiVersion with repeated ConfigMap and Pod gives no notice", "cr.yaml",
			"apiVersion: example.com/v1\nkind: ConfigMap\nkind: Pod\nmetadata: {name: a}\n", 0},
		{"custom top-level AllowList with repeated kind and empty items gives no notice", "cr.yaml",
			"apiVersion: example.com/v1\nkind: AllowList\nkind: BlockList\nitems: []\n", 0},
		{"uncovered core kinds repeated give no notice", "ns.yaml", "apiVersion: v1\nkind: Namespace\nkind: Event\nmetadata: {name: a}\n", 0},
		{"repeated null kinds give no notice", "null.yaml", "apiVersion: v1\nkind: ~\nkind: ~\nmetadata: {name: a}\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := reportOf(t, tc.file, tc.body)
			if report.UnassessedInputs != tc.gaps || len(report.UnassessedReasons) != tc.gaps {
				t.Fatalf("gaps = %d %v, want %d", report.UnassessedInputs, report.UnassessedReasons, tc.gaps)
			}
			if len(report.Findings) != 0 {
				t.Fatalf("unexpected findings for an ambiguous or unrelated object: %v", report.Findings)
			}
			if tc.gaps == 1 && !strings.Contains(report.UnassessedReasons[0], tc.file) {
				t.Errorf("reason %q does not name %s", report.UnassessedReasons[0], tc.file)
			}
		})
	}
}

// A direct kind that validly overrides a merged base mapping is not a repeated key, so the object is scanned
// normally without any unassessed notice.
func TestKubernetesMergeOverrideIsNotRepeatedKey(t *testing.T) {
	body := "x-base: &base\n  kind: ConfigMap\napiVersion: v1\n<<: *base\nkind: Pod\nmetadata: {name: a, namespace: prod}\nspec:\n  containers:\n    - {name: c, image: x, securityContext: {privileged: true}}\n"
	report := reportOf(t, "pod.yaml", body)
	if report.UnassessedInputs != 0 {
		t.Fatalf("valid merge override reported unassessed: %v", report.UnassessedReasons)
	}
	if got := len(countRule(report.Findings, "kubernetes-privileged")); got != 1 {
		t.Errorf("kubernetes-privileged = %d, want 1", got)
	}
}

// The same reporting holds for an item of a List (plain, typed, JSON or nested), while valid sibling items
// keep their findings and a List of ordinary ConfigMaps gives no notice.
func TestKubernetesRepeatedIdentityKeyInListItems(t *testing.T) {
	validPod := workloadObject("v1", "Pod", "prod")
	const privTail = "metadata:\n  name: bad\nspec:\n  containers:\n  - name: c\n    image: x\n    securityContext:\n      privileged: true\n"
	for _, tc := range []struct {
		name, file, body string
		gaps             int
		privCount        int
	}{
		{"unreadable custom List item remains a gap", "list.yml",
			listOf("apiVersion: x/v1\nkind: Widget\nkind: Gadget\n", validPod), 1, 1},
		{"List item without apiVersion", "list.yml", "apiVersion: v1\nkind: List\nitems: [{kind: Event, kind: Pod}]\n", 1, 0},
		{"plain nested List", "list.yaml", listOf(listOf(validPod)), 0, 1},
		{"List item with aliased kind key", "list.yml",
			listOf("apiVersion: v1\n&k kind: Event\n*k : Pod\n"+privTail, validPod), 1, 1},
		{"List item with ConfigMap then Pod", "list.yaml",
			listOf("apiVersion: v1\nkind: ConfigMap\nkind: Pod\n"+privTail, validPod), 1, 1},
		{"List item with repeated apiVersion", "list.yaml",
			listOf("apiVersion: example.com/v1\napiVersion: v1\nkind: Pod\n"+privTail, validPod), 1, 1},
		{"List item with List then Pod and empty items", "list.yaml",
			listOf("apiVersion: v1\nkind: List\nkind: Pod\nitems: []\n"+privTail, validPod), 1, 1},
		{"List item with nested custom list repeating kind gives no notice", "list.yaml",
			listOf("apiVersion: example.com/v1\nkind: AllowList\nkind: BlockList\nitems: []\n", validPod), 0, 1},
		{"List item with ConfigMap then List", "list.yaml",
			listOf("apiVersion: v1\nkind: ConfigMap\nkind: List\nitems: []\n", validPod), 1, 1},
		{"List item reached by alias with repeated kind", "list.yaml",
			"apiVersion: v1\nkind: List\nx-bad: &bad {apiVersion: v1, kind: ConfigMap, kind: Pod}\nitems:\n  - *bad\n  - " + strings.TrimPrefix(indent(validPod, 4), "    "), 1, 1},
		{"List wrapper with repeated kind still scans items", "list.yaml",
			"apiVersion: v1\nkind: List\nkind: List\nitems:\n  - " + strings.TrimPrefix(indent(validPod, 4), "    "), 1, 1},
		{
			name: "typed PodList item with repeated apiVersion",
			file: "list.yaml",
			body: "apiVersion: v1\nkind: PodList\nitems:\n" +
				"  - apiVersion: example.com/v1\n    apiVersion: v1\n    metadata: {name: bad}\n    spec: {containers: [{name: c, image: x, securityContext: {privileged: true}}]}\n" +
				"  - metadata: {name: ok, namespace: prod}\n    spec: {containers: [{name: c, image: x, securityContext: {privileged: true}}]}\n",
			gaps:      1,
			privCount: 1,
		},
		{"JSON List item with repeated kind", "list.json",
			`{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"ConfigMap","kind":"Pod","metadata":{"name":"bad"},"spec":{"containers":[{"name":"c","image":"x","securityContext":{"privileged":true}}]}},{"apiVersion":"v1","kind":"Pod","metadata":{"name":"ok","namespace":"prod"},"spec":{"containers":[{"name":"c","image":"x","securityContext":{"privileged":true}}]}}]}`, 1, 1},
		{"List with ordinary ConfigMap gives no notice", "list.yaml",
			listOf("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cfg, namespace: prod}\ndata: {a: b}\n", validPod), 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := reportOf(t, tc.file, tc.body)
			if got := len(countRule(report.Findings, "kubernetes-privileged")); got != tc.privCount {
				t.Errorf("kubernetes-privileged = %d, want %d", got, tc.privCount)
			}
			if report.UnassessedInputs != tc.gaps || len(report.UnassessedReasons) != tc.gaps {
				t.Fatalf("gaps = %d %v, want %d", report.UnassessedInputs, report.UnassessedReasons, tc.gaps)
			}
			if tc.gaps == 1 && !strings.Contains(report.UnassessedReasons[0], tc.file) {
				t.Errorf("reason %q does not name %s", report.UnassessedReasons[0], tc.file)
			}
		})
	}
}

// Multi-document manifests, multi-directory trees, rendered Helm/Kustomize outputs and large inputs with
// many repeated keys all report unassessed inputs deterministically without dropping sibling findings or
// taking quadratic time.
func TestKubernetesRepeatedIdentityKeyEdgeCases(t *testing.T) {
	t.Run("multi-document file keeps sibling findings before and after", func(t *testing.T) {
		valid := workloadObject("v1", "Pod", "prod")
		bad := "apiVersion: v1\nkind: ConfigMap\nkind: Pod\nmetadata: {name: bad}\n"
		report := reportOf(t, "multi.yaml", valid+"---\n"+bad+"---\n"+strings.Replace(valid, "name: web", "name: web2", 1))
		if got := len(countRule(report.Findings, "kubernetes-privileged")); got != 2 {
			t.Errorf("kubernetes-privileged = %d, want 2", got)
		}
		if report.UnassessedInputs != 1 || !strings.Contains(report.UnassessedReasons[0], "multi.yaml") {
			t.Fatalf("gaps = %d %v, want 1 naming multi.yaml", report.UnassessedInputs, report.UnassessedReasons)
		}
	})

	t.Run("folder order reports files deterministically", func(t *testing.T) {
		root := t.TempDir()
		bad := "apiVersion: v1\nkind: ConfigMap\nkind: Pod\nmetadata: {name: bad}\n"
		writeTree(t, root, map[string]string{
			"z/bad.yaml": bad,
			"a/bad.yaml": bad,
			"m/ok.yaml":  workloadObject("v1", "Pod", "prod"),
		})
		report, err := New().ScanConfigsReport(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(countRule(report.Findings, "kubernetes-privileged")); got != 1 {
			t.Errorf("kubernetes-privileged = %d, want 1", got)
		}
		if report.UnassessedInputs != 2 || len(report.UnassessedReasons) != 1 || !strings.HasSuffix(report.UnassessedReasons[0], ": a/bad.yaml, z/bad.yaml") {
			t.Fatalf("gaps = %d %v, want 2 ending with a/bad.yaml, z/bad.yaml", report.UnassessedInputs, report.UnassessedReasons)
		}
	})

	t.Run("rendered Helm and Kustomize outputs report repeated kind", func(t *testing.T) {
		bad := "apiVersion: v1\nkind: ConfigMap\nkind: Pod\nmetadata: {name: bad}\n"
		helmRoot := t.TempDir()
		writeTree(t, helmRoot, map[string]string{
			"Chart.yaml":         "apiVersion: v2\nname: web\nversion: 1.0.0\n",
			"templates/pod.yaml": bad,
		})
		renderedHelm := "---\n# Source: web/templates/pod.yaml\n" + bad
		report, err := New().WithHelmRunner(renderingRunner{rendered: []byte(renderedHelm)}).ScanConfigsReport(context.Background(), helmRoot)
		if err != nil {
			t.Fatal(err)
		}
		if report.UnassessedInputs != 1 || !strings.Contains(report.UnassessedReasons[0], "Chart.yaml") {
			t.Fatalf("helm render gaps = %d %v, want 1 naming Chart.yaml", report.UnassessedInputs, report.UnassessedReasons)
		}

		kustRoot := t.TempDir()
		writeTree(t, kustRoot, map[string]string{
			"kustomization.yaml": "resources:\n  - pod.yaml\n",
			"pod.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: ok, namespace: prod}\n",
		})
		report, err = New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(bad)}).ScanConfigsReport(context.Background(), kustRoot)
		if err != nil {
			t.Fatal(err)
		}
		if report.UnassessedInputs != 1 || !strings.Contains(report.UnassessedReasons[0], "kustomization.yaml") {
			t.Fatalf("kustomize render gaps = %d %v, want 1 naming kustomization.yaml", report.UnassessedInputs, report.UnassessedReasons)
		}
	})

	t.Run("many repeated unknown keys stay linear", func(t *testing.T) {
		var sb strings.Builder
		for i := range 12000 {
			fmt.Fprintf(&sb, "apiVersion: g%d.example/v1\nkind: Custom%d\n", i, i)
		}
		noHit := sb.String()
		withHit := noHit + "apiVersion: v1\nkind: Pod\n"

		start := time.Now()
		r0 := reportOf(t, "unknown.yaml", noHit)
		r1 := reportOf(t, "covered.yaml", withHit)
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Errorf("repeated-key scans took %v, want well under 10s", elapsed)
		}
		if r0.UnassessedInputs != 0 {
			t.Errorf("unknown repeated keys: gaps = %d %v, want 0", r0.UnassessedInputs, r0.UnassessedReasons)
		}
		if r1.UnassessedInputs != 1 || !strings.Contains(r1.UnassessedReasons[0], "covered.yaml") {
			t.Errorf("covered repeated keys: gaps = %d %v, want 1 naming covered.yaml", r1.UnassessedInputs, r1.UnassessedReasons)
		}
	})
}
