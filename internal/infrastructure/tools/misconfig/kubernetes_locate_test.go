package misconfig

import (
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"gopkg.in/yaml.v3"
)

func mustYAML(t *testing.T, src string) *yaml.Node {
	t.Helper()
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(src), &node); err != nil {
		t.Fatalf("parse: %v", err)
	}
	return &node
}

// findingAt returns the line of the finding for rule on the named container resource, or 0 if none.
func findingAt(fs []ports.MisconfigRawFinding, rule, resourceSuffix string) int {
	for _, f := range fs {
		if f.RuleID == rule && strings.HasSuffix(f.Resource, resourceSuffix) {
			return f.Line
		}
	}
	return 0
}

// Each container finding points at the container it names. Before the fix every lookup searched the whole
// document, so the second container's finding landed on the first container's key.
func TestKubernetesContainerFindingsPointAtTheirOwnContainer(t *testing.T) {
	cases := []struct {
		name     string
		manifest string
		// want maps "rule|resource suffix" to the expected 1-indexed line.
		want map[string]int
	}{
		{
			name: "pod with two privileged containers",
			manifest: `apiVersion: v1
kind: Pod
metadata:
  name: two
  namespace: prod
spec:
  containers:
    - name: first
      image: a:1@sha256:abc
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
    - name: second
      image: b:1@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
        privileged: true
`,
			want: map[string]int{
				"kubernetes-privileged|container=first":             11,
				"kubernetes-allow-priv-escalation|container=first":  12,
				"kubernetes-privileged|container=second":            17,
				"kubernetes-allow-priv-escalation|container=second": 16,
			},
		},
		{
			name: "deployment with init and app container setting the same key",
			manifest: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: a:1@sha256:abc
          securityContext:
            privileged: true
      initContainers:
        - name: setup
          image: b:1@sha256:abc
          securityContext:
            privileged: true
`,
			want: map[string]int{
				"kubernetes-privileged|container=app":   13,
				"kubernetes-privileged|container=setup": 18,
			},
		},
		{
			name: "cronjob containers",
			manifest: `apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
  namespace: prod
spec:
  schedule: "0 1 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: one
              image: a:1@sha256:abc
              securityContext:
                privileged: true
            - name: two
              image: b:1@sha256:abc
              securityContext:
                privileged: true
`,
			want: map[string]int{
				"kubernetes-privileged|container=one": 16,
				"kubernetes-privileged|container=two": 20,
			},
		},
		{
			// The second container leaves readOnlyRootFilesystem unset while the first sets it, so its
			// missing-setting finding belongs on its own entry, not on the first container's key.
			name: "missing key falls back to the container entry",
			manifest: `apiVersion: v1
kind: Pod
metadata:
  name: fallback
  namespace: prod
spec:
  containers:
    - name: first
      image: a:1@sha256:abc
      securityContext:
        readOnlyRootFilesystem: false
    - name: second
      image: b:1@sha256:abc
`,
			want: map[string]int{
				"kubernetes-no-read-only-root-fs|container=first":  11,
				"kubernetes-no-read-only-root-fs|container=second": 12,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scan(t, map[string]string{"workload.yaml": tc.manifest})
			for key, line := range tc.want {
				rule, res, _ := strings.Cut(key, "|")
				if at := findingAt(got, rule, res); at != line {
					t.Errorf("%s on %s: line %d, want %d", rule, res, at, line)
				}
			}
		})
	}
}

// An aliased container list is followed to the entries it names, the way the decoder reads it, so the
// aliased initContainers finding lands on the key inside the shared entry.
func TestKubernetesContainerLocatorFollowsAliasedLists(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: alias
  namespace: prod
spec:
  containers: &ctrs
    - name: only
      image: a:1@sha256:abc
      securityContext:
        privileged: true
  initContainers: *ctrs
`
	got := scan(t, map[string]string{"pod.yaml": manifest})
	var lines []int
	for _, f := range got {
		if f.RuleID == "kubernetes-privileged" {
			lines = append(lines, f.Line)
		}
	}
	// One finding from containers and one from the aliased initContainers. Both are located in the one
	// entry the alias names, at the privileged key the file actually has.
	if len(lines) != 2 || lines[0] != 11 || lines[1] != 11 {
		t.Errorf("privileged findings at lines %v, want [11 11]", lines)
	}
}

// Containers read through a merge key are located in their own entries, and inside one entry an explicit key
// after an inline merge wins over the merged one, as it does in the decoder.
func TestKubernetesContainerFindingsFollowMergeKeys(t *testing.T) {
	cases := []struct {
		name, manifest string
		want           map[string]int
	}{
		{
			name: "containers merged into the pod spec",
			manifest: `apiVersion: v1
kind: Pod
metadata:
  name: merged
  namespace: prod
spec:
  <<:
    containers:
      - name: one
        image: a:1@sha256:abc
        securityContext:
          privileged: true
      - name: two
        image: a:1@sha256:abc
        securityContext:
          privileged: true
`,
			want: map[string]int{
				"kubernetes-privileged|container=one": 12,
				"kubernetes-privileged|container=two": 16,
			},
		},
		{
			name: "override after an inline merge",
			manifest: `apiVersion: v1
kind: Pod
metadata:
  name: override
  namespace: prod
spec:
  containers:
    - name: one
      image: a:1@sha256:abc
      securityContext:
        <<:
          privileged: false
          allowPrivilegeEscalation: true
        privileged: true
`,
			want: map[string]int{
				// The explicit privileged: true, not the merged privileged: false on line 12.
				"kubernetes-privileged|container=one": 14,
				// No override, so the merged key is the one the decoder used.
				"kubernetes-allow-priv-escalation|container=one": 13,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scan(t, map[string]string{"pod.yaml": tc.manifest})
			for key, line := range tc.want {
				rule, res, _ := strings.Cut(key, "|")
				if at := findingAt(got, rule, res); at != line {
					t.Errorf("%s on %s: line %d, want %d", rule, res, at, line)
				}
			}
		})
	}
}

// A null item in a container list survives in the YAML tree but is left out of the decoded slice. Pairing
// by raw position would shift every later container onto the null item and fall back to a whole-document
// search, which finds the earlier sibling's key. Both the explicit key and the missing-key fallback of the
// container after the null item must stay inside that container's own entry.
func TestKubernetesContainerFindingsSkipNullListItems(t *testing.T) {
	const manifest = `apiVersion: v1
kind: Pod
metadata:
  name: gap
  namespace: prod
spec:
  containers:
    - name: app1
      image: a:1@sha256:abc
      securityContext:
        privileged: true
        readOnlyRootFilesystem: false
    NULL_ITEM
    - name: app2
      image: b:1@sha256:abc
      securityContext:
        privileged: true
`
	for _, item := range []string{"-", "- ~", "- null"} {
		t.Run(item, func(t *testing.T) {
			got := scan(t, map[string]string{"pod.yaml": strings.Replace(manifest, "NULL_ITEM", item, 1)})
			want := map[string]int{
				"kubernetes-privileged|container=app1":           11,
				"kubernetes-no-read-only-root-fs|container=app1": 12,
				// Explicit key: app2's own privileged line, not app1's line 11.
				"kubernetes-privileged|container=app2": 17,
				// Missing key: app2's entry line, not app1's readOnlyRootFilesystem on line 12.
				"kubernetes-no-read-only-root-fs|container=app2": 14,
			}
			for key, line := range want {
				rule, res, _ := strings.Cut(key, "|")
				if at := findingAt(got, rule, res); at != line {
					t.Errorf("%s on %s: line %d, want %d", rule, res, at, line)
				}
			}
		})
	}
}

// A decoded container with no list entry of its own gets no key lookup, so its finding uses the list's line
// and never a key inside a sibling's entry.
func TestKubernetesUnpairedContainerUsesTheListLine(t *testing.T) {
	node := mustYAML(t, "spec:\n  containers:\n    - name: a\n      securityContext:\n        privileged: true\n")
	seq := mappingValue(testSteps(), podSpecNode(testSteps(), node), "containers")
	if seq == nil {
		t.Fatal("containers list not found")
	}
	locs := pairContainerLocs(testSteps(), seq, 2, 1)
	if len(locs) != 2 {
		t.Fatalf("%d locations, want 2", len(locs))
	}
	if locs[0].node == nil || firstKeyLine(testSteps(), locs[0].node, "privileged") != 5 {
		t.Errorf("paired container: privileged at line %d, want 5", firstKeyLine(testSteps(), locs[0].node, "privileged"))
	}
	if locs[1].node != nil {
		t.Errorf("unpaired container searches a node starting on line %d, want none", locs[1].node.Line)
	}
	if firstKeyLine(testSteps(), locs[1].node, "privileged") != 0 {
		t.Error("unpaired container found the sibling's privileged key")
	}
	if locs[1].fallback != seq.Line {
		t.Errorf("unpaired container falls back to line %d, want the list line %d", locs[1].fallback, seq.Line)
	}
}

func TestKubernetesPodSpecNode(t *testing.T) {
	cases := []struct {
		name, manifest string
		wantContainers int
		wantInit       int
	}{
		{"pod", "kind: Pod\nspec:\n  containers:\n    - name: a\n  initContainers:\n    - name: b\n    - name: c\n", 1, 2},
		{"deployment", "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: a\n        - name: b\n", 2, 0},
		{"cronjob", "kind: CronJob\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n            - name: a\n", 1, 0},
		{"no spec", "kind: ConfigMap\ndata:\n  a: b\n", 0, 0},
		{"scalar spec", "kind: Pod\nspec: nope\n", 0, 0},
		{"null template", "kind: Pod\nspec:\n  template: ~\n  containers:\n    - name: a\n", 1, 0},
		{"null jobTemplate", "kind: Deployment\nspec:\n  jobTemplate: null\n  template:\n    spec:\n      containers:\n        - name: a\n        - name: b\n", 2, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := mustYAML(t, tc.manifest)
			ps := podSpecNode(testSteps(), node)
			if got := len(sequenceItems(mappingValue(testSteps(), ps, "containers"))); got != tc.wantContainers {
				t.Errorf("containers: %d items, want %d", got, tc.wantContainers)
			}
			if got := len(sequenceItems(mappingValue(testSteps(), ps, "initContainers"))); got != tc.wantInit {
				t.Errorf("initContainers: %d items, want %d", got, tc.wantInit)
			}
		})
	}
}

// A rendered document (Helm or Kustomize) is remapped to the file the finding names, so every finding on it
// keeps that file's line. Locating keys inside each container must not leak render-stream lines through.
func TestKubernetesRenderedContainerFindingsKeepTheRemappedLine(t *testing.T) {
	render := `apiVersion: v1
kind: Pod
metadata:
  name: rendered
  namespace: prod
spec:
  containers:
    - name: first
      image: a:1@sha256:abc
      securityContext:
        privileged: true
    - name: second
      image: b:1@sha256:abc
      securityContext:
        privileged: true
`
	origin := func(k8sDoc) (string, int) { return "overlays/prod/pod.yaml", 7 }
	res := scanKubernetesFrom(t.Context(), "render", []byte(render), origin)
	var n int
	for _, f := range res.findings {
		if f.File != "overlays/prod/pod.yaml" || f.Line != 7 {
			t.Errorf("%s on %s: %s:%d, want overlays/prod/pod.yaml:7", f.RuleID, f.Resource, f.File, f.Line)
		}
		if f.RuleID == "kubernetes-privileged" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("privileged findings on the render: %d, want 2", n)
	}
}
