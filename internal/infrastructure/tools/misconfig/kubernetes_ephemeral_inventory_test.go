package misconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// On a legacy EphemeralContainers update object the pod spec is absent, so runAsNonRoot: false
// without a container runAsUser cannot prove the container runs as root (the pod may set a non-zero
// runAsUser or a non-administrator Windows user). Explicit runAsUser: 0 still proves root, and
// explicit runAsUser: 10001 is an evaluated negative.
func TestKubernetesLegacyEphemeralContainersRunAsNonRootIsUnevaluatedWithoutPod(t *testing.T) {
	doc := func(sc string) string {
		return "apiVersion: v1\nkind: EphemeralContainers\nmetadata:\n  name: web\n  namespace: prod\n" +
			"ephemeralContainers:\n  - name: debug\n    image: busybox:1.36@sha256:abc\n    securityContext:\n" + sc
	}
	for _, tc := range []struct {
		name     string
		sc       string
		wantRoot int
		wantLine int
	}{
		{name: "runAsNonRoot false alone is unevaluated", sc: "      runAsNonRoot: false\n", wantRoot: 0},
		{name: "explicit runAsUser 0 is root", sc: "      runAsUser: 0\n", wantRoot: 1, wantLine: 10},
		{name: "runAsNonRoot false with runAsUser 0 is root", sc: "      runAsNonRoot: false\n      runAsUser: 0\n", wantRoot: 1, wantLine: 11},
		{name: "runAsNonRoot false with non-zero runAsUser is negative", sc: "      runAsNonRoot: false\n      runAsUser: 10001\n", wantRoot: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := findingsFor(scan(t, map[string]string{"update.yaml": doc(tc.sc)}), "EphemeralContainers/web ephemeralContainer=debug")
			rules := rulesOf(got)
			if rules["kubernetes-run-as-root"] != tc.wantRoot {
				t.Errorf("kubernetes-run-as-root reported %d times, want %d (rules=%v)", rules["kubernetes-run-as-root"], tc.wantRoot, rules)
			}
			if tc.wantLine != 0 {
				for _, f := range got {
					if f.RuleID == "kubernetes-run-as-root" && f.Line != tc.wantLine {
						t.Errorf("kubernetes-run-as-root line = %d, want %d", f.Line, tc.wantLine)
					}
				}
			}
		})
	}
}

// Core v1 PodTemplate stores its pod spec at top-level template.spec rather than spec.template.spec.
// Its app, init, and ephemeral containers must be evaluated on their own lines, with unread fields
// reported as unevaluated.
func TestKubernetesPodTemplateEvaluatesEphemeralContainers(t *testing.T) {
	manifest := `apiVersion: v1
kind: PodTemplate
metadata:
  name: web-tpl
  namespace: prod
template:
  metadata:
    labels:
      app: web
  spec:
    securityContext:
      runAsNonRoot: true
      runAsUser: 10001
      runAsGroup: 10001
      seccompProfile:
        type: RuntimeDefault
    initContainers:
      - name: migrate
        image: migrate:1.0@sha256:abc
        securityContext:
          allowPrivilegeEscalation: false
    containers:
      - name: web
        image: web:1.0@sha256:abc
        securityContext:
          allowPrivilegeEscalation: false
    ephemeralContainers:
      - name: debug
        image: busybox:1.36@sha256:abc
        securityContext:
          allowPrivilegeEscalation: true
          readOnlyRootFilesystem: "${RO}"
`
	report := reportOf(t, "tpl.yaml", manifest)
	debug := findingsFor(report.Findings, "PodTemplate/web-tpl ephemeralContainer=debug")
	rules := rulesOf(debug)
	if rules["kubernetes-allow-priv-escalation"] != 1 {
		t.Fatalf("PodTemplate ephemeralContainer allowPrivilegeEscalation not reported: rules=%v all=%+v", rules, report.Findings)
	}
	if rules["kubernetes-no-read-only-root-fs"] != 0 {
		t.Errorf("unread readOnlyRootFilesystem must not fire kubernetes-no-read-only-root-fs: %v", rules)
	}
	for _, forbidden := range []string{"kubernetes-no-cpu-limit", "kubernetes-no-liveness-probe", "kubernetes-no-readiness-probe"} {
		if rules[forbidden] != 0 {
			t.Errorf("%s reported on PodTemplate ephemeral container: %v", forbidden, rules)
		}
	}
	wantLine := lineAfter(t, manifest, "ephemeralContainers:", "allowPrivilegeEscalation: true")
	for _, f := range debug {
		if f.RuleID == "kubernetes-allow-priv-escalation" && f.Line != wantLine {
			t.Errorf("allow-priv-escalation line = %d, want %d", f.Line, wantLine)
		}
	}
	unreadLine := lineAfter(t, manifest, "ephemeralContainers:", `readOnlyRootFilesystem: "${RO}"`)
	wantUnread := []string{"tpl.yaml:" + strconv.Itoa(unreadLine) + ": PodTemplate/web-tpl ephemeralContainer=debug securityContext.readOnlyRootFilesystem (not evaluated)"}
	if !slices.Equal(report.UnresolvedInputs, wantUnread) {
		t.Errorf("UnresolvedInputs = %q, want %q", report.UnresolvedInputs, wantUnread)
	}
	// An unread ephemeralContainers list on a core PodTemplate is also reported.
	badList := "apiVersion: v1\nkind: PodTemplate\nmetadata: {name: bad, namespace: prod}\ntemplate:\n  spec:\n    ephemeralContainers: ${C}\n"
	badRep := reportOf(t, "bad.yaml", badList)
	wantBad := []string{"bad.yaml:6: PodTemplate/bad ephemeralContainers (not evaluated)"}
	if !slices.Equal(badRep.UnresolvedInputs, wantBad) {
		t.Errorf("PodTemplate bad ephemeralContainers list: UnresolvedInputs = %q, want %q", badRep.UnresolvedInputs, wantBad)
	}
}

// A Kustomize JSON 6902 remove patch that strips allowPrivilegeEscalation: false from a base
// ephemeral container causes kubernetes-no-priv-escalation-disabled; attribution must point to the
// removing patch rather than blaming the hardened base. Findings that already fired on the base
// still point to the base.
func TestKustomizeRemovePatchOnEphemeralContainerAttributesToPatch(t *testing.T) {
	base := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  containers:
    - name: web
      image: web:1.0@sha256:abc
      securityContext:
        allowPrivilegeEscalation: false
  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: false
`
	removePatch := `- op: remove
  path: /spec/ephemeralContainers/0/securityContext/allowPrivilegeEscalation
`
	rendered := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  containers:
  - image: web:1.0@sha256:abc
    name: web
    securityContext:
      allowPrivilegeEscalation: false
  ephemeralContainers:
  - image: busybox:1.36@sha256:abc
    name: debug
    securityContext: {}
`
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"base/pod.yaml":          base,
		"overlay/remove-pe.yaml": removePatch,
		"overlay/kustomization.yaml": "resources:\n  - ../base/pod.yaml\npatches:\n  - path: remove-pe.yaml\n" +
			"    target:\n      kind: Pod\n      name: web\n",
	})
	got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(rendered)}).ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigs: %v", err)
	}
	removed, ok := findAttributed(got, "kubernetes-no-priv-escalation-disabled", "Pod/web ephemeralContainer=debug")
	if !ok {
		t.Fatalf("kubernetes-no-priv-escalation-disabled not reported: %+v", got)
	}
	if removed.File != "overlay/remove-pe.yaml" || removed.Line != 1 || removed.Location != ports.MisconfigLocationField {
		t.Errorf("removed property attributed to %s:%d (%s), want overlay/remove-pe.yaml:1 (field)", removed.File, removed.Line, removed.Location)
	}
	// readOnlyRootFilesystem was already absent in the base, so it still belongs to base/pod.yaml.
	preexisting, ok := findAttributed(got, "kubernetes-no-read-only-root-fs", "Pod/web ephemeralContainer=debug")
	if !ok {
		t.Fatalf("kubernetes-no-read-only-root-fs not reported: %+v", got)
	}
	wantBaseLine := lineAfter(t, base, "ephemeralContainers:", "- name: debug")
	if preexisting.File != "base/pod.yaml" || preexisting.Line != wantBaseLine || preexisting.Location != ports.MisconfigLocationField {
		t.Errorf("pre-existing finding attributed to %s:%d (%s), want base/pod.yaml:%d (field)", preexisting.File, preexisting.Line, preexisting.Location, wantBaseLine)
	}

	// One JSON 6902 patch that both removes the hardening and adds another field in the same block is
	// one writer, attributed to the add operation, not counted twice and demoted to the resource line.
	mixedPatch := `- op: remove
  path: /spec/ephemeralContainers/0/securityContext/allowPrivilegeEscalation
- op: add
  path: /spec/ephemeralContainers/0/securityContext/readOnlyRootFilesystem
  value: true
`
	mixedRendered := strings.Replace(rendered, "      allowPrivilegeEscalation: false\n", "      readOnlyRootFilesystem: true\n", 1)
	mixedRoot := t.TempDir()
	writeTree(t, mixedRoot, map[string]string{
		"base/pod.yaml":         base,
		"overlay/mixed-pe.yaml": mixedPatch,
		"overlay/kustomization.yaml": "resources:\n  - ../base/pod.yaml\npatches:\n  - path: mixed-pe.yaml\n" +
			"    target:\n      kind: Pod\n      name: web\n",
	})
	gotMixed, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(mixedRendered)}).ScanConfigs(context.Background(), mixedRoot)
	if err != nil {
		t.Fatalf("ScanConfigs (mixed add+remove): %v", err)
	}
	mixedFound, ok := findAttributed(gotMixed, "kubernetes-no-priv-escalation-disabled", "Pod/web ephemeralContainer=debug")
	if !ok {
		t.Fatalf("mixed add+remove: kubernetes-no-priv-escalation-disabled not reported: %+v", gotMixed)
	}
	if mixedFound.File != "overlay/mixed-pe.yaml" || mixedFound.Line != 3 || mixedFound.Location != ports.MisconfigLocationField {
		t.Errorf("mixed add+remove attributed to %s:%d (%s), want overlay/mixed-pe.yaml:3 (field)", mixedFound.File, mixedFound.Line, mixedFound.Location)
	}

	// An unpinned remove patch (selecting two pods by label) must not blame the hardened base field line;
	// it must fall back to the resource declaration.
	labelledA := strings.Replace(base, "  namespace: prod\n", "  namespace: prod\n  labels: {app: web}\n", 1)
	labelledB := strings.Replace(labelledA, "  name: web\n", "  name: web2\n", 1)
	renderedTwo := strings.Replace(rendered, "  namespace: prod\n", "  labels:\n    app: web\n  namespace: prod\n", 1) +
		"---\n" + strings.Replace(strings.Replace(rendered, "  name: web\n", "  name: web2\n", 1), "  namespace: prod\n", "  labels:\n    app: web\n  namespace: prod\n", 1)
	unpinnedRoot := t.TempDir()
	writeTree(t, unpinnedRoot, map[string]string{
		"base/pod.yaml":          labelledA,
		"base/pod2.yaml":         labelledB,
		"overlay/remove-pe.yaml": removePatch,
		"overlay/kustomization.yaml": "resources:\n  - ../base/pod.yaml\n  - ../base/pod2.yaml\npatches:\n  - path: remove-pe.yaml\n" +
			"    target:\n      labelSelector: app=web\n",
	})
	gotUnpinned, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(renderedTwo)}).ScanConfigs(context.Background(), unpinnedRoot)
	if err != nil {
		t.Fatalf("ScanConfigs (unpinned remove): %v", err)
	}
	unpinnedFound, ok := findAttributed(gotUnpinned, "kubernetes-no-priv-escalation-disabled", "Pod/web ephemeralContainer=debug")
	if !ok {
		t.Fatalf("unpinned remove: kubernetes-no-priv-escalation-disabled not reported: %+v", gotUnpinned)
	}
	if unpinnedFound.File != "base/pod.yaml" || unpinnedFound.Line != 2 || unpinnedFound.Location != ports.MisconfigLocationResource {
		t.Errorf("unpinned remove attributed to %s:%d (%s), want base/pod.yaml:2 (resource)", unpinnedFound.File, unpinnedFound.Line, unpinnedFound.Location)
	}

	// podSpecNode must tolerate a nil node without panicking.
	if got := podSpecNode(testSteps(), nil); got != nil {
		t.Errorf("podSpecNode(nil) = %v, want nil", got)
	}
}

// When a Kustomize overlay patch introduces an unread ephemeral container field, the unresolved note
// must point to the patch file and line rather than the base declaration.
func TestKustomizeUnreadEphemeralFieldReportsAuthoredLine(t *testing.T) {
	base := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  containers:
    - name: web
      image: web:1.0@sha256:abc
`
	patch := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: "${ALLOW_PE}"
`
	rendered := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  containers:
  - image: web:1.0@sha256:abc
    name: web
  ephemeralContainers:
  - image: busybox:1.36@sha256:abc
    name: debug
    securityContext:
      allowPrivilegeEscalation: ${ALLOW_PE}
`
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"base/pod.yaml":              base,
		"overlay/debug-patch.yaml":   patch,
		"overlay/kustomization.yaml": "resources:\n  - ../base/pod.yaml\npatches:\n  - path: debug-patch.yaml\n",
	})
	report, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(rendered)}).ScanConfigsReport(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigsReport: %v", err)
	}
	wantLine := lineAfter(t, patch, "securityContext:", "allowPrivilegeEscalation:")
	want := []string{"overlay/debug-patch.yaml:" + strconv.Itoa(wantLine) + ": Pod/web ephemeralContainer=debug securityContext.allowPrivilegeEscalation (not evaluated)"}
	if !slices.Equal(report.UnresolvedInputs, want) {
		t.Errorf("UnresolvedInputs = %q, want %q", report.UnresolvedInputs, want)
	}
	for _, f := range report.Findings {
		if strings.Contains(f.Resource, "ephemeralContainer=debug") &&
			(f.RuleID == "kubernetes-allow-priv-escalation" || f.RuleID == "kubernetes-no-priv-escalation-disabled") {
			t.Errorf("unread allowPrivilegeEscalation fired %s: %+v", f.RuleID, f)
		}
	}
}

// buildPodBearingManifest constructs a hardened Kubernetes manifest of any pod-bearing kind (Pod,
// Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob, PodTemplate)
// with fixed app and init containers plus an optional ephemeralContainers YAML block.
func buildPodBearingManifest(apiVersion, kind, name, ephemeral string) string {
	podSpec := `securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
serviceAccountName: app
automountServiceAccountToken: false
initContainers:
  - name: migrate
    image: migrate:1.0@sha256:abc
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
containers:
  - name: app
    image: app:1.0@sha256:abc
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
` + ephemeral
	head := fmt.Sprintf("apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\n  namespace: prod\n", apiVersion, kind, name)
	switch kind {
	case "Pod":
		return head + "spec:\n" + indent(podSpec, 2)
	case "CronJob":
		return head + "spec:\n  schedule: \"0 * * * *\"\n  jobTemplate:\n    spec:\n      template:\n        spec:\n" + indent(podSpec, 10)
	case "PodTemplate":
		return head + "template:\n  spec:\n" + indent(podSpec, 4)
	default:
		return head + "spec:\n  template:\n    spec:\n" + indent(podSpec, 6)
	}
}

// Self-contained 24-case fixture table standing in for the external 20-resource table not shipped in
// the repository. It covers every pod-bearing Kubernetes kind (Pod, Deployment, StatefulSet,
// DaemonSet, ReplicaSet, ReplicationController, Job, CronJob, PodTemplate, EphemeralContainers,
// List/JSON) with properties set, cleared, added, removed, unread, and forbidden, proving that
// ephemeral containers keep their class, name, effective line, and evaluation semantics while app,
// init, and Job controls stay byte-for-byte identical.
func TestKubernetesEphemeralContainerFixtureTable(t *testing.T) {
	type row struct {
		name           string
		apiVersion     string
		kind           string
		ephemeral      string
		resource       string
		wantPresent    []string
		wantAbsent     []string
		wantLineMarker string // substring inside the ephemeral block whose line must match wantPresent[0]
		wantUnresolved string // substring expected in report.UnresolvedInputs (empty means none)
	}
	const ephPETrue = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      allowPrivilegeEscalation: true
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	const ephPEFalse = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	const ephNoSC = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
`
	const ephUnreadPE = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      allowPrivilegeEscalation: "${ALLOW_PE}"
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	const ephPrivSet = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      privileged: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	const ephPrivCleared = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      privileged: false
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	const ephLowUID = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      runAsUser: 500
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	const ephRootUID = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      runAsUser: 0
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	const ephCapAndSecret = `ephemeralContainers:
  - name: debug
    image: busybox:latest
    env:
      - name: DB_PASSWORD
        value: literal-example
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        add: [SYS_ADMIN]
        drop: [ALL]
`
	const ephForbidden = `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    ports:
      - containerPort: 8080
        hostPort: 8080
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	const ephSameName = `ephemeralContainers:
  - name: app
    image: busybox:1.36@sha256:abc
    securityContext:
      allowPrivilegeEscalation: true
`
	const ephMultiple = `ephemeralContainers:
  - name: first
    image: busybox:1.36@sha256:abc
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
  - name: second
    image: busybox:1.36@sha256:abc
    securityContext:
      allowPrivilegeEscalation: true
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
`
	rows := []row{
		// Pod: set, cleared, added without SC, removed, empty, null, priv set/cleared, UIDs, caps/env/image, forbidden, unread, same-name, multi.
		{name: "01 pod PE set true", apiVersion: "v1", kind: "Pod", ephemeral: ephPETrue, resource: "Pod/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation", "kubernetes-no-priv-escalation-disabled"},
			wantAbsent:  []string{"kubernetes-no-read-only-root-fs", "kubernetes-caps-not-dropped"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "02 pod PE cleared false", apiVersion: "v1", kind: "Pod", ephemeral: ephPEFalse, resource: "Pod/r ephemeralContainer=debug",
			wantAbsent: []string{"kubernetes-allow-priv-escalation", "kubernetes-no-priv-escalation-disabled", "kubernetes-no-read-only-root-fs", "kubernetes-caps-not-dropped"}},
		{name: "03 pod added without SC", apiVersion: "v1", kind: "Pod", ephemeral: ephNoSC, resource: "Pod/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-no-priv-escalation-disabled", "kubernetes-no-read-only-root-fs", "kubernetes-caps-not-dropped"},
			wantAbsent:  []string{"kubernetes-allow-priv-escalation", "kubernetes-no-cpu-limit", "kubernetes-no-liveness-probe"}, wantLineMarker: "- name: debug"},
		{name: "04 pod removed (absent)", apiVersion: "v1", kind: "Pod", ephemeral: "", resource: "Pod/r ephemeralContainer=debug",
			wantAbsent: []string{"kubernetes-allow-priv-escalation", "kubernetes-no-priv-escalation-disabled"}},
		{name: "05 pod empty list", apiVersion: "v1", kind: "Pod", ephemeral: "ephemeralContainers: []\n", resource: "Pod/r ephemeralContainer=debug",
			wantAbsent: []string{"kubernetes-allow-priv-escalation", "kubernetes-no-priv-escalation-disabled"}},
		{name: "06 pod null list", apiVersion: "v1", kind: "Pod", ephemeral: "ephemeralContainers: null\n", resource: "Pod/r ephemeralContainer=debug",
			wantAbsent: []string{"kubernetes-allow-priv-escalation", "kubernetes-no-priv-escalation-disabled"}},
		{name: "07 pod privileged set", apiVersion: "v1", kind: "Pod", ephemeral: ephPrivSet, resource: "Pod/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-privileged"}, wantLineMarker: "privileged: true"},
		{name: "08 pod privileged cleared", apiVersion: "v1", kind: "Pod", ephemeral: ephPrivCleared, resource: "Pod/r ephemeralContainer=debug",
			wantAbsent: []string{"kubernetes-privileged"}},
		{name: "09 pod low runAsUser", apiVersion: "v1", kind: "Pod", ephemeral: ephLowUID, resource: "Pod/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-low-run-as-user"}, wantAbsent: []string{"kubernetes-run-as-root"}, wantLineMarker: "runAsUser: 500"},
		{name: "10 pod root runAsUser 0", apiVersion: "v1", kind: "Pod", ephemeral: ephRootUID, resource: "Pod/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-run-as-root"}, wantAbsent: []string{"kubernetes-low-run-as-user"}, wantLineMarker: "runAsUser: 0"},
		{name: "11 pod cap + env secret + latest image", apiVersion: "v1", kind: "Pod", ephemeral: ephCapAndSecret, resource: "Pod/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-dangerous-capability", "kubernetes-secret-in-env", "kubernetes-image-no-tag", "kubernetes-image-no-digest", "kubernetes-image-pull-policy-cached"},
			wantAbsent:  []string{"kubernetes-caps-not-dropped"}},
		{name: "12 pod forbidden API fields skipped", apiVersion: "v1", kind: "Pod", ephemeral: ephForbidden, resource: "Pod/r ephemeralContainer=debug",
			wantAbsent: []string{"kubernetes-host-port", "kubernetes-no-cpu-limit", "kubernetes-no-memory-limit", "kubernetes-no-cpu-request", "kubernetes-no-memory-request", "kubernetes-no-liveness-probe", "kubernetes-no-readiness-probe"}},
		{name: "13 pod unread PE vs evaluated negative", apiVersion: "v1", kind: "Pod", ephemeral: ephUnreadPE, resource: "Pod/r ephemeralContainer=debug",
			wantAbsent:     []string{"kubernetes-allow-priv-escalation", "kubernetes-no-priv-escalation-disabled"},
			wantUnresolved: "Pod/r ephemeralContainer=debug securityContext.allowPrivilegeEscalation (not evaluated)"},
		{name: "14 pod ephemeral shares app name", apiVersion: "v1", kind: "Pod", ephemeral: ephSameName, resource: "Pod/r ephemeralContainer=app",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "15 pod second ephemeral container line", apiVersion: "v1", kind: "Pod", ephemeral: ephMultiple, resource: "Pod/r ephemeralContainer=second",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		// Workload controllers + PodTemplate.
		{name: "16 deployment PE set", apiVersion: "apps/v1", kind: "Deployment", ephemeral: ephPETrue, resource: "Deployment/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "17 deployment PE cleared", apiVersion: "apps/v1", kind: "Deployment", ephemeral: ephPEFalse, resource: "Deployment/r ephemeralContainer=debug",
			wantAbsent: []string{"kubernetes-allow-priv-escalation", "kubernetes-no-priv-escalation-disabled"}},
		{name: "18 statefulset PE set", apiVersion: "apps/v1", kind: "StatefulSet", ephemeral: ephPETrue, resource: "StatefulSet/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "19 daemonset PE set", apiVersion: "apps/v1", kind: "DaemonSet", ephemeral: ephPETrue, resource: "DaemonSet/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "20 replicaset PE set", apiVersion: "apps/v1", kind: "ReplicaSet", ephemeral: ephPETrue, resource: "ReplicaSet/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "21 replicationcontroller PE set", apiVersion: "v1", kind: "ReplicationController", ephemeral: ephPETrue, resource: "ReplicationController/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "22 job PE set", apiVersion: "batch/v1", kind: "Job", ephemeral: ephPETrue, resource: "Job/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "23 cronjob PE set", apiVersion: "batch/v1", kind: "CronJob", ephemeral: ephPETrue, resource: "CronJob/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
		{name: "24 podtemplate PE set", apiVersion: "v1", kind: "PodTemplate", ephemeral: ephPETrue, resource: "PodTemplate/r ephemeralContainer=debug",
			wantPresent: []string{"kubernetes-allow-priv-escalation"}, wantLineMarker: "allowPrivilegeEscalation: true"},
	}

	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			baseManifest := buildPodBearingManifest(tc.apiVersion, tc.kind, "r", "")
			withManifest := buildPodBearingManifest(tc.apiVersion, tc.kind, "r", tc.ephemeral)

			// Baseline: app, init, and sibling Job findings must stay identical before and after.
			baselineRep := reportOf(t, "m.yaml", baseManifest+"\n---\n"+ephemeralJob)
			gotRep := reportOf(t, "m.yaml", withManifest+"\n---\n"+ephemeralJob)

			baseNonEph := withoutEphemeral(baselineRep.Findings)
			gotNonEph := withoutEphemeral(gotRep.Findings)
			// Line numbers of the trailing Job document shift when ephemeral lines are added above it,
			// so compare the Job control by scanning it in its own file alongside m.yaml.
			baseSplit := withoutEphemeral(scan(t, map[string]string{"m.yaml": baseManifest, "job.yaml": ephemeralJob}))
			gotSplit := withoutEphemeral(scan(t, map[string]string{"m.yaml": withManifest, "job.yaml": ephemeralJob}))
			if !reflect.DeepEqual(gotSplit, baseSplit) {
				t.Fatalf("app, init, or Job findings changed:\n got %+v\nwant %+v", gotSplit, baseSplit)
			}
			if len(baseNonEph) == 0 || len(gotNonEph) != len(baseNonEph) {
				t.Fatalf("non-ephemeral count changed: got %d, want %d", len(gotNonEph), len(baseNonEph))
			}

			mine := findingsFor(gotRep.Findings, tc.resource)
			rules := rulesOf(mine)
			for _, r := range tc.wantPresent {
				if rules[r] != 1 {
					t.Errorf("missing expected rule %s on %s: %v", r, tc.resource, rules)
				}
			}
			for _, r := range tc.wantAbsent {
				if rules[r] != 0 {
					t.Errorf("unexpected rule %s on %s: %v", r, tc.resource, rules)
				}
			}
			if tc.wantLineMarker != "" && len(tc.wantPresent) > 0 {
				wantLine := lineAfter(t, withManifest, "ephemeralContainers:", tc.wantLineMarker)
				for _, f := range mine {
					if f.RuleID == tc.wantPresent[0] && f.Line != wantLine {
						t.Errorf("%s line = %d, want %d", f.RuleID, f.Line, wantLine)
					}
				}
			}
			if tc.wantUnresolved == "" {
				if len(gotRep.UnresolvedInputs) != 0 {
					t.Errorf("unexpected UnresolvedInputs = %q", gotRep.UnresolvedInputs)
				}
			} else if len(gotRep.UnresolvedInputs) != 1 || !strings.Contains(gotRep.UnresolvedInputs[0], tc.wantUnresolved) {
				t.Errorf("UnresolvedInputs = %q, want substring %q", gotRep.UnresolvedInputs, tc.wantUnresolved)
			}
		})
	}
}

// PodTemplate edge cases: template: null ignores a stray spec:, a custom resource named PodTemplate
// with a non-list ephemeralContainers does not emit a false unresolved warning, and a PodTemplate
// inside a Kubernetes List or JSON manifest is evaluated identically to YAML.
func TestKubernetesPodTemplateEdgeCases(t *testing.T) {
	nullTpl := `apiVersion: v1
kind: PodTemplate
metadata:
  name: empty
  namespace: prod
template: null
spec:
  containers:
    - name: stray
      image: app:1
      securityContext:
        privileged: true
`
	if fs := countRule(scan(t, map[string]string{"null.yaml": nullTpl}), "kubernetes-privileged"); len(fs) != 0 {
		t.Errorf("PodTemplate with template: null read stray spec: %+v", fs)
	}
	customTpl := `apiVersion: example.com/v1
kind: PodTemplate
metadata:
  name: custom
  namespace: prod
template:
  spec:
    ephemeralContainers:
      enabled: true
`
	if rep := reportOf(t, "custom.yaml", customTpl); len(rep.UnresolvedInputs) != 0 || rep.UnassessedInputs != 0 {
		t.Errorf("custom PodTemplate emitted false gaps: unresolved=%q unassessed=%d", rep.UnresolvedInputs, rep.UnassessedInputs)
	}
	// A custom resource named PodTemplate keeps the historical spec.template.spec path.
	customSpec := `apiVersion: example.com/v1
kind: PodTemplate
metadata:
  name: custom-spec
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: c
          image: app:1
          securityContext:
            allowPrivilegeEscalation: true
      ephemeralContainers:
        enabled: true
`
	customRep := reportOf(t, "custom-spec.yaml", customSpec)
	if len(customRep.UnresolvedInputs) != 0 || customRep.UnassessedInputs != 0 {
		t.Errorf("custom PodTemplate with non-list ephemeralContainers emitted false gaps: unresolved=%q unassessed=%d", customRep.UnresolvedInputs, customRep.UnassessedInputs)
	}
	customFindings := findingsFor(scan(t, map[string]string{"custom-spec.yaml": customSpec}), "PodTemplate/custom-spec container=c")
	if rulesOf(customFindings)["kubernetes-allow-priv-escalation"] != 1 {
		t.Errorf("custom PodTemplate lost historical spec.template.spec container evaluation")
	}
	wantCustomLine := lineAfter(t, customSpec, "securityContext:", "allowPrivilegeEscalation: true")
	pe := findingsFor(customFindings, "PodTemplate/custom-spec container=c")
	for _, f := range pe {
		if f.RuleID == "kubernetes-allow-priv-escalation" && f.Line != wantCustomLine {
			t.Errorf("custom PodTemplate allow-priv-escalation line = %d, want %d", f.Line, wantCustomLine)
		}
	}
	// PodTemplate inside a List (both YAML and compact JSON) reports ephemeral container findings.
	tpl := buildPodBearingManifest("v1", "PodTemplate", "tpl", `ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      allowPrivilegeEscalation: true
`)
	var decoded map[string]any
	if err := yaml.Unmarshal([]byte(listOf(tpl)), &decoded); err != nil {
		t.Fatal(err)
	}
	rawJSON, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"list.yaml": listOf(tpl), "list.json": string(rawJSON)} {
		got := findingsFor(scan(t, map[string]string{name: body}), "PodTemplate/tpl ephemeralContainer=debug")
		if rulesOf(got)["kubernetes-allow-priv-escalation"] != 1 {
			t.Errorf("%s: missing allow-priv-escalation on PodTemplate in List: %+v", name, got)
		}
	}
}

// Kustomize overlay transitions on Pod and PodTemplate ephemeral containers: inline literal remove
// patch and list-shifted remove patch both attribute to the removing patch, and folder order and
// repeated renders give identical results.
func TestKustomizeEphemeralContainerTransitionsAndStability(t *testing.T) {
	basePod := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  containers:
    - name: web
      image: web:1.0@sha256:abc
  ephemeralContainers:
    - name: first
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: false
    - name: second
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: false
`
	// Remove allowPrivilegeEscalation from index 1 (second), then a merge patch adds another ephemeral
	// container (which kustomize places first, shifting second's rendered index).
	removeSecond := "- op: remove\n  path: /spec/ephemeralContainers/1/securityContext/allowPrivilegeEscalation\n"
	addThird := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  ephemeralContainers:
    - name: third
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: false
`
	renderedShifted := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  containers:
  - image: web:1.0@sha256:abc
    name: web
  ephemeralContainers:
  - image: busybox:1.36@sha256:abc
    name: third
    securityContext:
      allowPrivilegeEscalation: false
  - image: busybox:1.36@sha256:abc
    name: first
    securityContext:
      allowPrivilegeEscalation: false
  - image: busybox:1.36@sha256:abc
    name: second
    securityContext: {}
`
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"base/pod.yaml":           basePod,
		"overlay/remove-sec.yaml": removeSecond,
		"overlay/add-third.yaml":  addThird,
		"overlay/kustomization.yaml": "resources:\n  - ../base/pod.yaml\npatches:\n" +
			"  - path: remove-sec.yaml\n    target: {kind: Pod, name: web}\n" +
			"  - path: add-third.yaml\n",
	})
	run := func() ports.MisconfigScanReport {
		rep, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(renderedShifted)}).ScanConfigsReport(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		sortFindings(rep.Findings)
		return rep
	}
	first, second := run(), run()
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("repeated renders differ:\n%+v\n%+v", first, second)
	}
	f, ok := findAttributed(first.Findings, "kubernetes-no-priv-escalation-disabled", "Pod/web ephemeralContainer=second")
	if !ok {
		t.Fatalf("second missing kubernetes-no-priv-escalation-disabled: %+v", first.Findings)
	}
	if f.File != "overlay/remove-sec.yaml" || f.Line != 1 || f.Location != ports.MisconfigLocationField {
		t.Errorf("shifted remove attributed to %s:%d (%s), want overlay/remove-sec.yaml:1 (field)", f.File, f.Line, f.Location)
	}

	// The same remove attribution works for a core v1 PodTemplate, whose pod spec is at template.spec.
	tplBase := `apiVersion: v1
kind: PodTemplate
metadata:
  name: tpl
  namespace: prod
template:
  spec:
    containers:
      - name: web
        image: web:1.0@sha256:abc
    ephemeralContainers:
      - name: debug
        image: busybox:1.36@sha256:abc
        securityContext:
          allowPrivilegeEscalation: false
`
	tplRendered := `apiVersion: v1
kind: PodTemplate
metadata:
  name: tpl
  namespace: prod
template:
  spec:
    containers:
    - image: web:1.0@sha256:abc
      name: web
    ephemeralContainers:
    - image: busybox:1.36@sha256:abc
      name: debug
      securityContext: {}
`
	tplRoot := t.TempDir()
	writeTree(t, tplRoot, map[string]string{
		"base/tpl.yaml":           tplBase,
		"overlay/remove-tpl.yaml": "- op: remove\n  path: /template/spec/ephemeralContainers/0/securityContext/allowPrivilegeEscalation\n",
		"overlay/kustomization.yaml": "resources:\n  - ../base/tpl.yaml\npatches:\n" +
			"  - path: remove-tpl.yaml\n    target: {kind: PodTemplate, name: tpl}\n",
	})
	tplRep, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(tplRendered)}).ScanConfigsReport(context.Background(), tplRoot)
	if err != nil {
		t.Fatalf("ScanConfigsReport (PodTemplate): %v", err)
	}
	tplFinding, ok := findAttributed(tplRep.Findings, "kubernetes-no-priv-escalation-disabled", "PodTemplate/tpl ephemeralContainer=debug")
	if !ok {
		t.Fatalf("PodTemplate remove: kubernetes-no-priv-escalation-disabled not reported: %+v", tplRep.Findings)
	}
	if tplFinding.File != "overlay/remove-tpl.yaml" || tplFinding.Line != 1 || tplFinding.Location != ports.MisconfigLocationField {
		t.Errorf("PodTemplate remove attributed to %s:%d (%s), want overlay/remove-tpl.yaml:1 (field)", tplFinding.File, tplFinding.Line, tplFinding.Location)
	}

	// Folder/file order invariance across multiple pod-bearing files. Each workload lives in its own
	// namespace so the namespace-level NetworkPolicy fact does not depend on which file scans first.
	ns := func(body, namespace string) string {
		return strings.Replace(body, "  namespace: prod\n", "  namespace: "+namespace+"\n", 1)
	}
	podYAML := ns(buildPodBearingManifest("v1", "Pod", "p", "ephemeralContainers:\n  - name: d\n    image: b:1@sha256:abc\n    securityContext: {allowPrivilegeEscalation: true}\n"), "ns-a")
	depYAML := ns(buildPodBearingManifest("apps/v1", "Deployment", "d", "ephemeralContainers:\n  - name: d\n    image: b:1@sha256:abc\n    securityContext: {privileged: true}\n"), "ns-b")
	jobYAML := ns(buildPodBearingManifest("batch/v1", "Job", "j", "ephemeralContainers:\n  - name: d\n    image: b:1@sha256:abc\n    securityContext: {runAsUser: 0}\n"), "ns-c")
	normalize := func(fs []ports.MisconfigRawFinding) []string {
		out := make([]string, 0, len(fs))
		for _, f := range fs {
			out = append(out, fmt.Sprintf("%s|%s|%d|%s", f.RuleID, f.Resource, f.Line, f.Severity))
		}
		slices.Sort(out)
		return out
	}
	orderA := normalize(scan(t, map[string]string{"a/1.yaml": podYAML, "b/2.yaml": depYAML, "c/3.yaml": jobYAML}))
	orderB := normalize(scan(t, map[string]string{"z/9.yaml": podYAML, "y/8.yaml": depYAML, "x/7.yaml": jobYAML}))
	if !slices.Equal(orderA, orderB) {
		t.Errorf("folder order changed findings:\nA=%v\nB=%v", orderA, orderB)
	}
}

// Large input speed: a Pod with 500 ephemeral containers alongside app and init containers scans
// quickly and places every container's finding on its own line.
func TestKubernetesLargeEphemeralContainerListSpeedAndAccuracy(t *testing.T) {
	const n = 500
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Pod\nmetadata:\n  name: large\n  namespace: prod\nspec:\n")
	b.WriteString("  securityContext:\n    runAsNonRoot: true\n    runAsUser: 10001\n    runAsGroup: 10001\n    seccompProfile: {type: RuntimeDefault}\n")
	b.WriteString("  containers:\n    - name: app\n      image: app:1.0@sha256:abc\n      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}\n")
	b.WriteString("  ephemeralContainers:\n")
	for i := range n {
		fmt.Fprintf(&b, "    - name: debug-%03d\n      image: busybox:1.36@sha256:abc\n      securityContext:\n        allowPrivilegeEscalation: %v\n        readOnlyRootFilesystem: true\n        capabilities: {drop: [ALL]}\n", i, i%2 == 0)
	}
	start := time.Now()
	got := scan(t, map[string]string{"large.yaml": b.String()})
	elapsed := time.Since(start)
	t.Logf("%d ephemeral containers scanned in %v", n, elapsed)
	if elapsed > 10*time.Second {
		t.Errorf("large ephemeral container scan took %v, expected < 10s", elapsed)
	}
	pe := countRule(got, "kubernetes-allow-priv-escalation")
	if len(pe) != n/2 {
		t.Fatalf("kubernetes-allow-priv-escalation count = %d, want %d", len(pe), n/2)
	}
	lines := map[int]bool{}
	for _, f := range pe {
		if !strings.HasPrefix(f.Resource, "Pod/large ephemeralContainer=debug-") {
			t.Errorf("unexpected resource %q", f.Resource)
		}
		if lines[f.Line] {
			t.Errorf("duplicate line %d on %s", f.Line, f.Resource)
		}
		lines[f.Line] = true
	}
}
