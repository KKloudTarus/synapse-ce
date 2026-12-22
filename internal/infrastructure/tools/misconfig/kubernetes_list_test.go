package misconfig

import (
	"reflect"
	"strings"
	"testing"
)

// TestKubernetesListItemsAreChecked pins #2376: each item of a v1 List gives the same findings as the same
// object in its own document of one file, on the item's own lines, for a mix of workload kinds.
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
