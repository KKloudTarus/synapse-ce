package misconfig

import (
	"strings"
	"testing"
)

// podRootManifest builds a Pod whose pod-level securityContext and app-container securityContext are the
// given YAML fragments (already indented for their level). An empty fragment omits the block.
func podRootManifest(podSC, ctnSC string) string {
	var b strings.Builder
	b.WriteString(`apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
`)
	if podSC != "" {
		b.WriteString("  securityContext:\n" + podSC)
	}
	b.WriteString(`  containers:
    - name: app
      image: app:1.0@sha256:abc
`)
	if ctnSC != "" {
		b.WriteString("      securityContext:\n" + ctnSC)
	}
	return b.String()
}

// Kubernetes applies the pod's runAsUser and runAsNonRoot to every container that leaves them unset, and a
// container value overrides the pod value. kubernetes-run-as-root resolves the effective value per field.
func TestKubernetesRunAsRootResolvesPodInheritance(t *testing.T) {
	cases := []struct {
		name, podSC, ctnSC string
		wantRoot           bool
		wantLine           int // 0 means the line is not checked
	}{
		{name: "pod runAsUser 0, no container context", podSC: "    runAsUser: 0\n", wantRoot: true, wantLine: 10},
		{name: "pod runAsNonRoot false, no container context", podSC: "    runAsNonRoot: false\n", wantRoot: true, wantLine: 10},
		{name: "pod root, container context without user fields", podSC: "    runAsUser: 0\n", ctnSC: "        allowPrivilegeEscalation: false\n", wantRoot: true, wantLine: 10},
		{name: "container runAsUser 0 only", ctnSC: "        runAsUser: 0\n", wantRoot: true, wantLine: 11},
		{name: "container runAsNonRoot false only", ctnSC: "        runAsNonRoot: false\n", wantRoot: true},
		{name: "pod root, container overrides both", podSC: "    runAsUser: 0\n    runAsNonRoot: false\n", ctnSC: "        runAsUser: 10001\n        runAsNonRoot: true\n", wantRoot: false},
		{name: "pod non-root, container overrides to root", podSC: "    runAsUser: 10001\n    runAsNonRoot: true\n", ctnSC: "        runAsUser: 0\n", wantRoot: true, wantLine: 14},
		{name: "pod runAsUser 0, container sets non-zero user only", podSC: "    runAsUser: 0\n", ctnSC: "        runAsUser: 10001\n", wantRoot: false},
		{name: "pod runAsNonRoot false, container sets non-zero user", podSC: "    runAsNonRoot: false\n", ctnSC: "        runAsUser: 10001\n", wantRoot: false},
		{name: "container runAsNonRoot false with a non-zero user", ctnSC: "        runAsNonRoot: false\n        runAsUser: 10001\n", wantRoot: false},
		{name: "pod runAsNonRoot false and non-zero user", podSC: "    runAsNonRoot: false\n    runAsUser: 10001\n", wantRoot: false},
		{name: "container runAsNonRoot false, pod non-zero user", podSC: "    runAsUser: 10001\n", ctnSC: "        runAsNonRoot: false\n", wantRoot: false},
		{name: "pod non-root", podSC: "    runAsUser: 10001\n    runAsNonRoot: true\n", wantRoot: false},
		{name: "pod runAsNonRoot true, no user anywhere", podSC: "    runAsNonRoot: true\n", wantRoot: false},
		{name: "pod runAsNonRoot false, pod Windows user", podSC: "    runAsNonRoot: false\n    windowsOptions:\n      runAsUserName: ContainerUser\n", wantRoot: false},
		{name: "pod runAsNonRoot false, container Windows user", podSC: "    runAsNonRoot: false\n", ctnSC: "        windowsOptions:\n          runAsUserName: ContainerUser\n", wantRoot: false},
		{name: "pod runAsNonRoot false, pod Windows administrator", podSC: "    runAsNonRoot: false\n    windowsOptions:\n      runAsUserName: containeradministrator\n", wantRoot: true, wantLine: 12},
		{name: "container Windows administrator overrides pod user", podSC: "    runAsNonRoot: false\n    windowsOptions:\n      runAsUserName: ContainerUser\n", ctnSC: "        windowsOptions:\n          runAsUserName: ContainerAdministrator\n", wantRoot: true, wantLine: 12},
		{name: "no securityContext anywhere", wantRoot: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := findingsFor(scan(t, map[string]string{"pod.yaml": podRootManifest(tc.podSC, tc.ctnSC)}), "Pod/web container=app")
			rules := rulesOf(got)
			if want := map[bool]int{true: 1, false: 0}[tc.wantRoot]; rules["kubernetes-run-as-root"] != want {
				t.Fatalf("kubernetes-run-as-root reported %d times, want %d: %v", rules["kubernetes-run-as-root"], want, rules)
			}
			if tc.wantRoot && rules["kubernetes-no-run-as-non-root"] != 0 {
				t.Errorf("explicit root must not also be reported as a missing non-root setting: %v", rules)
			}
			if tc.wantLine == 0 {
				return
			}
			for _, f := range got {
				if f.RuleID == "kubernetes-run-as-root" && f.Line != tc.wantLine {
					t.Errorf("line = %d, want %d", f.Line, tc.wantLine)
				}
			}
		})
	}
}

// A missing user setting on both levels is still the missing-hardening rule, not explicit root.
func TestKubernetesNoUserSettingStaysMissingHardening(t *testing.T) {
	rules := rulesOf(findingsFor(scan(t, map[string]string{"pod.yaml": podRootManifest("", "")}), "Pod/web container=app"))
	if rules["kubernetes-no-run-as-non-root"] != 1 || rules["kubernetes-run-as-root"] != 0 {
		t.Fatalf("want only kubernetes-no-run-as-non-root, got %v", rules)
	}
}

// Every container class inherits the pod user: app, init and ephemeral containers each get one finding.
func TestKubernetesPodRootReportsEachInheritingContainer(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  securityContext:
    runAsUser: 0
  initContainers:
    - name: migrate
      image: migrate:1.0@sha256:abc
  containers:
    - name: app
      image: app:1.0@sha256:abc
    - name: sidecar
      image: sidecar:1.0@sha256:abc
      securityContext:
        runAsUser: 10001
        runAsNonRoot: true
  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
`
	got := scan(t, map[string]string{"pod.yaml": manifest})
	for resource, want := range map[string]int{
		"Pod/web container=migrate":        1,
		"Pod/web container=app":            1,
		"Pod/web container=sidecar":        0,
		"Pod/web ephemeralContainer=debug": 1,
	} {
		if n := rulesOf(findingsFor(got, resource))["kubernetes-run-as-root"]; n != want {
			t.Errorf("%s: kubernetes-run-as-root reported %d times, want %d", resource, n, want)
		}
	}
}

func TestRootUser(t *testing.T) {
	i := func(v int) *int { return &v }
	b := func(v bool) *bool { return &v }
	cases := []struct {
		name            string
		sc              *ctnSecCtx
		pod             *podSecCtx
		root, inherited bool
	}{
		{name: "nothing set", root: false},
		{name: "container user 0", sc: &ctnSecCtx{RunAsUser: i(0)}, root: true},
		{name: "pod user 0", pod: &podSecCtx{RunAsUser: i(0)}, root: true, inherited: true},
		{name: "pod nonroot false", pod: &podSecCtx{RunAsNonRoot: b(false)}, root: true, inherited: true},
		{name: "container user overrides pod 0", sc: &ctnSecCtx{RunAsUser: i(1000)}, pod: &podSecCtx{RunAsUser: i(0)}, root: false},
		{name: "container nonroot true, pod user 0", sc: &ctnSecCtx{RunAsNonRoot: b(true)}, pod: &podSecCtx{RunAsUser: i(0)}, root: true, inherited: true},
		{name: "container user 0 and pod nonroot false", sc: &ctnSecCtx{RunAsUser: i(0)}, pod: &podSecCtx{RunAsNonRoot: b(false)}, root: true, inherited: false},
		{name: "container nonroot false overrides pod true", sc: &ctnSecCtx{RunAsNonRoot: b(false)}, pod: &podSecCtx{RunAsNonRoot: b(true)}, root: true, inherited: false},
		{name: "pod non-root", pod: &podSecCtx{RunAsUser: i(10001), RunAsNonRoot: b(true)}, root: false},
		{name: "container nonroot false with non-zero user", sc: &ctnSecCtx{RunAsNonRoot: b(false), RunAsUser: i(10001)}, root: false},
		{name: "pod nonroot false, container non-zero user", sc: &ctnSecCtx{RunAsUser: i(10001)}, pod: &podSecCtx{RunAsNonRoot: b(false)}, root: false},
		{name: "container nonroot false, pod user 0", sc: &ctnSecCtx{RunAsNonRoot: b(false)}, pod: &podSecCtx{RunAsUser: i(0)}, root: true, inherited: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, inherited := rootUser(tc.sc, tc.pod)
			if root != tc.root || inherited != tc.inherited {
				t.Fatalf("rootUser = (%v, %v), want (%v, %v)", root, inherited, tc.root, tc.inherited)
			}
		})
	}
}
