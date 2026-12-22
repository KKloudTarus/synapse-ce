package misconfig

import "testing"

const initContainersPod = `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  initContainers:
    - name: copy
      image: copy
      ports: [{containerPort: 80, hostPort: 80}]
      securityContext: {privileged: true, runAsUser: 0}
    - name: once
      image: once
      restartPolicy: Never
    - name: proxy
      image: proxy
      restartPolicy: Always
    - name: probed
      image: probed
      restartPolicy: Always
      livenessProbe: {tcpSocket: {port: 80}}
      readinessProbe: {tcpSocket: {port: 80}}
  containers:
    - name: app
      image: app
  ephemeralContainers:
    - name: debug
      image: debug
`

// The API rejects probes on an init container that runs to completion, so asking for one is not actionable.
// restartPolicy: Always makes an init container a sidecar, which can and should declare them.
func TestKubernetesProbesAreNotAskedOfPlainInitContainers(t *testing.T) {
	got := scan(t, map[string]string{"pod.yaml": initContainersPod})
	for resource, want := range map[string]int{
		"Pod/web container=copy":           0,
		"Pod/web container=once":           0,
		"Pod/web container=proxy":          1,
		"Pod/web container=probed":         0,
		"Pod/web container=app":            1,
		"Pod/web ephemeralContainer=debug": 0,
	} {
		rules := rulesOf(findingsFor(got, resource))
		for _, rule := range []string{"kubernetes-no-liveness-probe", "kubernetes-no-readiness-probe"} {
			if rules[rule] != want {
				t.Errorf("%s on %s reported %d times, want %d", rule, resource, rules[rule], want)
			}
		}
	}
}

// Everything but the probe rules still reads a plain init container.
func TestKubernetesOtherRulesStillReadPlainInitContainers(t *testing.T) {
	got := scan(t, map[string]string{"pod.yaml": initContainersPod})
	app, once := rulesOf(findingsFor(got, "Pod/web container=app")), rulesOf(findingsFor(got, "Pod/web container=once"))
	delete(app, "kubernetes-no-liveness-probe")
	delete(app, "kubernetes-no-readiness-probe")
	if len(app) < 10 || len(once) != len(app) {
		t.Fatalf("init container rules = %v, want the app container's rules without the probes: %v", once, app)
	}
	for rule := range app {
		if once[rule] != 1 {
			t.Errorf("%s is not reported on the plain init container", rule)
		}
	}
	copied := rulesOf(findingsFor(got, "Pod/web container=copy"))
	for _, rule := range []string{"kubernetes-privileged", "kubernetes-run-as-root", "kubernetes-host-port", "kubernetes-no-memory-limit"} {
		if copied[rule] != 1 {
			t.Errorf("%s reported %d times on the plain init container, want 1", rule, copied[rule])
		}
	}
}
