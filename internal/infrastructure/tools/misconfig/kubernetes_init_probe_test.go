package misconfig

import "testing"

// The API rejects probes on a plain init container, so it gets no probe findings. A sidecar (restartPolicy:
// Always) and an app container are still checked, and the other rules still apply to every init container.
func TestKubernetesPlainInitContainerNeedsNoProbes(t *testing.T) {
	pod := `apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  initContainers:
    - name: copyutil
      image: copyutil:1.0
    - name: proxy
      image: proxy:1.0
      restartPolicy: Always
    - name: never
      image: never:1.0
      restartPolicy: Never
    - name: lower
      image: lower:1.0
      restartPolicy: always
    - name: wrongtype
      image: wrongtype:1.0
      restartPolicy: {policy: Always}
  containers:
    - name: web
      image: web:1.0
`
	fs := scan(t, map[string]string{"pod.yaml": pod})
	for name, want := range map[string]bool{"copyutil": false, "never": false, "lower": false, "wrongtype": false, "proxy": true, "web": true} {
		var got map[string]int
		for _, f := range fs {
			if f.Resource != "" && containsContainer(f.Resource, name) {
				if got == nil {
					got = map[string]int{}
				}
				got[f.RuleID]++
			}
		}
		for _, rule := range []string{"kubernetes-no-liveness-probe", "kubernetes-no-readiness-probe"} {
			if (got[rule] > 0) != want {
				t.Errorf("%s: %s reported=%v, want %v", name, rule, got[rule] > 0, want)
			}
		}
		if got["kubernetes-caps-not-dropped"] == 0 || got["kubernetes-no-memory-limit"] == 0 {
			t.Errorf("%s: other container rules no longer apply: %v", name, got)
		}
	}
}

func containsContainer(resource, name string) bool {
	return len(resource) >= len(name)+1 && resource[len(resource)-len(name)-1:] == "="+name
}
