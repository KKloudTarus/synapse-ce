package misconfig

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ephemeralPod renders a Pod whose app and init containers are hardened the same way in every case, so a
// change in their findings can only come from the ephemeral section under test.
func ephemeralPod(ephemeral string) string {
	return `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  serviceAccountName: web
  automountServiceAccountToken: false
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
` + ephemeral
}

const ephemeralJob = `apiVersion: batch/v1
kind: Job
metadata:
  name: report
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: report
          image: report:1.0@sha256:abc
          securityContext:
            allowPrivilegeEscalation: true
`

// findingsFor returns the findings whose resource names the given container, sorted for comparison.
func findingsFor(fs []ports.MisconfigRawFinding, resource string) []ports.MisconfigRawFinding {
	var out []ports.MisconfigRawFinding
	for _, f := range fs {
		if f.Resource == resource {
			out = append(out, f)
		}
	}
	sortFindings(out)
	return out
}

func withoutEphemeral(fs []ports.MisconfigRawFinding) []ports.MisconfigRawFinding {
	var out []ports.MisconfigRawFinding
	for _, f := range fs {
		if !strings.Contains(f.Resource, "ephemeralContainer=") {
			out = append(out, f)
		}
	}
	sortFindings(out)
	return out
}

func sortFindings(fs []ports.MisconfigRawFinding) {
	sort.Slice(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Line < b.Line
	})
}

func rulesOf(fs []ports.MisconfigRawFinding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.RuleID]++
	}
	return m
}

// An ephemeral container's declared allowPrivilegeEscalation is evaluated like an app or init container's,
// labelled with its own class and name, and placed on its own line. Clear, set, absent and removed values
// each give their own answer, and the app, init and Job findings stay identical in every case.
func TestKubernetesEphemeralContainerPrivilegeEscalation(t *testing.T) {
	baseline := withoutEphemeral(scan(t, map[string]string{"pod.yaml": ephemeralPod(""), "job.yaml": ephemeralJob}))
	if len(rulesOf(baseline)) == 0 {
		t.Fatal("baseline produced no findings; the comparison below would prove nothing")
	}
	const debug = "Pod/web ephemeralContainer=debug"
	for _, tc := range []struct {
		name      string
		ephemeral string
		resource  string
		// wantLine is the 1-indexed line of the reported key in pod.yaml, 0 when no finding is expected.
		wantAllowed   bool
		wantNotDenied bool
		wantLine      int
	}{
		{
			name: "set to true",
			ephemeral: `  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
`,
			resource: debug, wantAllowed: true, wantNotDenied: true, wantLine: 29,
		},
		{
			name: "cleared to false",
			ephemeral: `  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: false
`,
			resource: debug,
		},
		{
			name: "added without a securityContext",
			ephemeral: `  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
`,
			resource: debug, wantNotDenied: true, wantLine: 26,
		},
		{
			name: "shares the app container name",
			ephemeral: `  ephemeralContainers:
    - name: web
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
`,
			resource: "Pod/web ephemeralContainer=web", wantAllowed: true, wantNotDenied: true, wantLine: 29,
		},
		{name: "removed", ephemeral: "", resource: debug},
		{name: "empty list", ephemeral: "  ephemeralContainers: []\n", resource: debug},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scan(t, map[string]string{"pod.yaml": ephemeralPod(tc.ephemeral), "job.yaml": ephemeralJob})
			if other := withoutEphemeral(got); !reflect.DeepEqual(other, baseline) {
				t.Fatalf("app, init and Job findings changed:\n got %+v\nwant %+v", other, baseline)
			}
			mine := findingsFor(got, tc.resource)
			rules := rulesOf(mine)
			if (rules["kubernetes-allow-priv-escalation"] == 1) != tc.wantAllowed {
				t.Errorf("allow-priv-escalation on %s: got %v, want present=%v", tc.resource, rules, tc.wantAllowed)
			}
			if (rules["kubernetes-no-priv-escalation-disabled"] == 1) != tc.wantNotDenied {
				t.Errorf("no-priv-escalation-disabled on %s: got %v, want present=%v", tc.resource, rules, tc.wantNotDenied)
			}
			if tc.wantLine != 0 {
				for _, f := range mine {
					if f.RuleID == "kubernetes-allow-priv-escalation" || f.RuleID == "kubernetes-no-priv-escalation-disabled" {
						if f.Line != tc.wantLine {
							t.Errorf("%s line = %d, want %d (the ephemeral container's own field)", f.RuleID, f.Line, tc.wantLine)
						}
					}
				}
			}
			if tc.ephemeral == "" || strings.Contains(tc.ephemeral, "[]") {
				if len(mine) != 0 {
					t.Errorf("no ephemeral container is declared, got %+v", mine)
				}
			}
		})
	}
}

// The API rejects resources, probes and ports on an ephemeral container, so their absence there is not
// reported, while the app container keeps those findings.
func TestKubernetesEphemeralContainerSkipsForbiddenFields(t *testing.T) {
	got := scan(t, map[string]string{"pod.yaml": ephemeralPod(`  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: false
`)})
	forbidden := []string{
		"kubernetes-no-cpu-limit", "kubernetes-no-memory-limit", "kubernetes-no-cpu-request",
		"kubernetes-no-memory-request", "kubernetes-no-liveness-probe", "kubernetes-no-readiness-probe",
	}
	debug := rulesOf(findingsFor(got, "Pod/web ephemeralContainer=debug"))
	app := rulesOf(findingsFor(got, "Pod/web container=web"))
	for _, rule := range forbidden {
		if debug[rule] != 0 {
			t.Errorf("%s reported on an ephemeral container, which cannot declare the field", rule)
		}
		if app[rule] != 1 {
			t.Errorf("%s missing on the app container: %v", rule, app)
		}
	}
	// The container-level hardening rules still apply to the ephemeral container.
	for _, rule := range []string{"kubernetes-no-read-only-root-fs", "kubernetes-caps-not-dropped"} {
		if debug[rule] != 1 {
			t.Errorf("%s not evaluated for the ephemeral container: %v", rule, debug)
		}
	}
	// Pod-level runAsNonRoot, runAsUser, runAsGroup and seccomp are inherited, so nothing is missing.
	for _, rule := range []string{"kubernetes-no-run-as-non-root", "kubernetes-no-seccomp", "kubernetes-no-run-as-user", "kubernetes-no-run-as-group"} {
		if debug[rule] != 0 {
			t.Errorf("%s reported although the pod sets it: %v", rule, debug)
		}
	}
}

// The legacy EphemeralContainers update object carries the containers without their pod spec. A declared
// positive is still reported, but a setting the pod could supply is unevaluated rather than missing.
func TestKubernetesEphemeralContainersUpdateObject(t *testing.T) {
	update := `apiVersion: v1
kind: EphemeralContainers
metadata:
  name: web
  namespace: prod
ephemeralContainers:
  - name: debug
    image: busybox:1.36@sha256:abc
    securityContext:
      allowPrivilegeEscalation: true
`
	got := scan(t, map[string]string{"update.yaml": update})
	debug := findingsFor(got, "EphemeralContainers/web ephemeralContainer=debug")
	rules := rulesOf(debug)
	if rules["kubernetes-allow-priv-escalation"] != 1 {
		t.Fatalf("the declared allowPrivilegeEscalation: true was not reported: %v", rules)
	}
	for _, f := range debug {
		if f.RuleID == "kubernetes-allow-priv-escalation" && f.Line != 10 {
			t.Errorf("line = %d, want 10", f.Line)
		}
	}
	for _, rule := range []string{"kubernetes-no-run-as-non-root", "kubernetes-no-seccomp", "kubernetes-no-run-as-user", "kubernetes-no-run-as-group"} {
		if rules[rule] != 0 {
			t.Errorf("%s reported although the pod spec is not part of the object: %v", rule, rules)
		}
	}
	if rules["kubernetes-caps-not-dropped"] != 1 {
		t.Errorf("a container-only rule must still be evaluated: %v", rules)
	}
	if len(got) != len(debug) {
		t.Errorf("only the ephemeral container should produce findings, got %+v", got)
	}
}

// A rendered overlay that adds an ephemeral container reports it through the render path, and rendering the
// same input twice gives the same findings.
func TestKubernetesEphemeralContainerThroughRenderIsStable(t *testing.T) {
	rendered := ephemeralPod(`  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
`)
	run := func() []ports.MisconfigRawFinding {
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"base/kustomization.yaml":          "resources:\n  - pod.yaml\n",
			"base/pod.yaml":                    ephemeralPod(""),
			"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n",
		})
		got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(rendered)}).ScanConfigs(context.Background(), root)
		if err != nil {
			t.Fatalf("ScanConfigs: %v", err)
		}
		sortFindings(got)
		return got
	}
	first, second := run(), run()
	debug := rulesOf(findingsFor(first, "Pod/web ephemeralContainer=debug"))
	if debug["kubernetes-allow-priv-escalation"] != 1 {
		t.Fatalf("the rendered ephemeral container's allowPrivilegeEscalation: true was not reported: %v", debug)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("repeated renders differ:\n%+v\n%+v", first, second)
	}
}

// lineAfter returns the 1-indexed line of the first line containing marker that follows the first line
// containing anchor, so expected lines are read from the fixture instead of being counted by hand.
func lineAfter(t *testing.T, doc, anchor, marker string) int {
	t.Helper()
	seenAnchor := false
	for i, line := range strings.Split(doc, "\n") {
		if !seenAnchor {
			seenAnchor = strings.Contains(line, anchor)
			continue
		}
		if strings.Contains(line, marker) {
			return i + 1
		}
	}
	t.Fatalf("marker %q after %q not found in fixture", marker, anchor)
	return 0
}

// An annotation named ephemeralContainers sits before spec in a valid Pod. The ephemeral container's
// findings must still point at its own fields in spec.ephemeralContainers, never at the annotation and never
// at the first app or init container that uses the same key.
func TestKubernetesEphemeralContainerIgnoresSameNamedAnnotation(t *testing.T) {
	ephemeral := `  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
`
	pod := strings.Replace(ephemeralPod(ephemeral), "  namespace: prod\n",
		"  namespace: prod\n  annotations:\n    ephemeralContainers: debug\n", 1)
	want := lineAfter(t, pod, "spec:", "allowPrivilegeEscalation: true")
	got := findingsFor(scan(t, map[string]string{"pod.yaml": pod}), "Pod/web ephemeralContainer=debug")
	found := false
	for _, f := range got {
		if f.RuleID != "kubernetes-allow-priv-escalation" {
			continue
		}
		found = true
		if f.Line != want {
			t.Errorf("allow-priv-escalation line = %d, want %d (the ephemeral container's own field)", f.Line, want)
		}
	}
	if !found {
		t.Fatalf("the ephemeral container's allowPrivilegeEscalation: true was not reported: %+v", got)
	}
}

// ephemeralContainerNodes follows the decoder's path for every pod-bearing shape and matches no same-named
// key outside it.
func TestEphemeralContainerNodesFollowsPodSpecPath(t *testing.T) {
	for _, tc := range []struct {
		name   string
		doc    string
		legacy bool
		// wantLine is the line of the single list item, 0 when no list is expected.
		wantLine int
	}{
		{
			name: "pod with same-named annotation",
			doc: `kind: Pod
metadata:
  annotations:
    ephemeralContainers: debug
spec:
  ephemeralContainers:
    - name: debug
`,
			wantLine: 7,
		},
		{
			name: "annotation only",
			doc: `kind: Pod
metadata:
  annotations:
    ephemeralContainers: debug
spec:
  containers:
    - name: web
`,
		},
		{
			name: "deployment template",
			doc: `kind: Deployment
metadata:
  labels:
    ephemeralContainers: x
spec:
  template:
    metadata:
      annotations:
        ephemeralContainers: x
    spec:
      ephemeralContainers:
        - name: debug
`,
			wantLine: 12,
		},
		{
			name: "cronjob job template",
			doc: `kind: CronJob
spec:
  jobTemplate:
    spec:
      template:
        spec:
          ephemeralContainers:
            - name: debug
`,
			wantLine: 8,
		},
		{
			name: "list beside template is not the pod spec",
			doc: `kind: Deployment
spec:
  ephemeralContainers:
    - name: stray
  template:
    spec:
      containers:
        - name: web
`,
		},
		{
			name: "configmap data key",
			doc: `kind: ConfigMap
data:
  ephemeralContainers: debug
`,
		},
		{
			name: "legacy update object",
			doc: `kind: EphemeralContainers
metadata:
  annotations:
    ephemeralContainers: x
ephemeralContainers:
  - name: debug
`,
			legacy:   true,
			wantLine: 6,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root yaml.Node
			if err := yaml.Unmarshal([]byte(tc.doc), &root); err != nil {
				t.Fatalf("parse fixture: %v", err)
			}
			items := ephemeralContainerNodes(testSteps(), &root, tc.legacy)
			if tc.wantLine == 0 {
				if items != nil {
					t.Fatalf("expected no list, got %d items", len(items))
				}
				return
			}
			if len(items) != 1 || items[0].Line != tc.wantLine {
				var lines []int
				for _, it := range items {
					lines = append(lines, it.Line)
				}
				t.Fatalf("items at lines %v, want one item at line %d", lines, tc.wantLine)
			}
		})
	}
}

// A null item between two ephemeral containers is in the YAML sequence but not in the decoded slice. The
// second decoded container must pair with its own entry: its image key, and the entry line used when a key
// is absent. This holds for the pod spec list and for the legacy update object.
func TestEphemeralContainerLocsSkipNullItems(t *testing.T) {
	for _, tc := range []struct {
		name   string
		doc    string
		legacy bool
	}{
		{
			name: "pod spec, null keyword",
			doc: `kind: Pod
spec:
  ephemeralContainers:
    - name: app1
      image: busybox:1
    - null
    - name: app2
      image: busybox:2
`,
		},
		{
			name: "pod spec, empty entry",
			doc: `kind: Pod
spec:
  ephemeralContainers:
    - name: app1
      image: busybox:1
    -
    - name: app2
      image: busybox:2
`,
		},
		{
			name: "legacy update object, tilde",
			doc: `kind: EphemeralContainers
ephemeralContainers:
  - name: app1
    image: busybox:1
  - ~
  - name: app2
    image: busybox:2
`,
			legacy: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root yaml.Node
			if err := yaml.Unmarshal([]byte(tc.doc), &root); err != nil {
				t.Fatalf("parse: %v", err)
			}
			var decoded struct {
				Spec struct {
					EphemeralContainers []k8sContainer `yaml:"ephemeralContainers"`
				} `yaml:"spec"`
				EphemeralContainers []k8sContainer `yaml:"ephemeralContainers"`
			}
			if err := yaml.Unmarshal([]byte(tc.doc), &decoded); err != nil {
				t.Fatalf("decode: %v", err)
			}
			containers := decoded.Spec.EphemeralContainers
			if tc.legacy {
				containers = decoded.EphemeralContainers
			}
			if len(containers) != 2 || containers[1].Name != "app2" {
				t.Fatalf("decoded containers = %+v, want app1 and app2 with the null dropped", containers)
			}
			locs := ephemeralContainerLocs(testSteps(), &root, tc.legacy, len(containers), 1)
			wantImage := lineAfter(t, tc.doc, "name: app2", "image: busybox:2")
			wantEntry := lineAfter(t, tc.doc, "ephemeralContainers:", "- name: app2")
			image := mappingValue(testSteps(), locs[1].node, "image")
			if image == nil || image.Line != wantImage {
				t.Errorf("app2 image located at %+v, want line %d", image, wantImage)
			}
			if locs[1].fallback != wantEntry {
				t.Errorf("app2 fallback line = %d, want %d (its own entry, for absent keys)", locs[1].fallback, wantEntry)
			}
			if first := mappingValue(testSteps(), locs[0].node, "image"); first == nil || first.Line != lineAfter(t, tc.doc, "name: app1", "image: busybox:1") {
				t.Errorf("app1 image located at %+v", first)
			}
		})
	}
}

// decodedItems keeps exactly the items the decoder keeps: it drops null scalars, including one reached through
// an alias, and keeps a mapping, a quoted "null" string and an alias to a mapping.
func TestDecodedItemsDropsOnlyNulls(t *testing.T) {
	doc := `anchors:
  - &nothing ~
  - &box {name: box}
list:
  - name: a
  - null
  - *nothing
  - "null"
  - *box
  -
`
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &root); err != nil {
		t.Fatalf("parse: %v", err)
	}
	items := decodedItems(sequenceItems(mappingValue(testSteps(), root.Content[0], "list")))
	if len(items) != 3 {
		t.Fatalf("kept %d items, want 3 (mapping, quoted string, alias to mapping)", len(items))
	}
	if items[0].Kind != yaml.MappingNode || items[1].Value != "null" || items[1].ShortTag() != "!!str" || items[2].Kind != yaml.AliasNode {
		t.Errorf("kept items = %+v %+v %+v", items[0], items[1], items[2])
	}
}

// The decoder reads a pod spec list through a merge key and through aliases. The locator must read the same
// list, so each decoded container pairs with its own entry: its name, its image key, and the entry line used
// when a key is absent. A sibling container's key is never used.
func TestEphemeralContainerLocsFollowMergesAndAliases(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		// want lists, per decoded container, the name and the image line (0 when the entry has no image)
		// and the entry line used as the missing-key fallback.
		want []struct {
			name      string
			imageLine int
			entryLine int
		}
	}{
		{
			name: "list under a merge key",
			doc: `kind: Pod
spec:
  containers:
    - name: earlier
      image: one
  <<:
    ephemeralContainers:
      - name: second
        image: two
`,
			want: []struct {
				name      string
				imageLine int
				entryLine int
			}{{"second", 9, 8}},
		},
		{
			name: "list under a merge key, image absent",
			doc: `kind: Pod
spec:
  containers:
    - name: earlier
      image: one
  <<:
    ephemeralContainers:
      - name: second
`,
			want: []struct {
				name      string
				imageLine int
				entryLine int
			}{{"second", 0, 8}},
		},
		{
			name: "list under a merge key through an alias",
			doc: `kind: Pod
debug: &debug
  ephemeralContainers:
    - name: second
      image: two
spec:
  containers:
    - name: earlier
      image: one
  <<: *debug
`,
			want: []struct {
				name      string
				imageLine int
				entryLine int
			}{{"second", 5, 4}},
		},
		{
			name: "alias to a sequence",
			doc: `kind: Pod
x-debug: &debug
  - name: first
    image: one
  - name: second
    image: two
spec:
  containers:
    - name: web
      image: web
  ephemeralContainers: *debug
`,
			want: []struct {
				name      string
				imageLine int
				entryLine int
			}{{"first", 4, 3}, {"second", 6, 5}},
		},
		{
			name: "aliased entries",
			doc: `kind: Pod
anchors:
  - &one {name: first, image: one}
  - &two {name: second}
spec:
  ephemeralContainers:
    - *one
    - *two
`,
			want: []struct {
				name      string
				imageLine int
				entryLine int
			}{{"first", 3, 3}, {"second", 0, 4}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root yaml.Node
			if err := yaml.Unmarshal([]byte(tc.doc), &root); err != nil {
				t.Fatalf("parse: %v", err)
			}
			var decoded struct {
				Spec struct {
					EphemeralContainers []k8sContainer `yaml:"ephemeralContainers"`
				} `yaml:"spec"`
			}
			if err := yaml.Unmarshal([]byte(tc.doc), &decoded); err != nil {
				t.Fatalf("decode: %v", err)
			}
			containers := decoded.Spec.EphemeralContainers
			if len(containers) != len(tc.want) {
				t.Fatalf("decoded %d ephemeral containers, want %d", len(containers), len(tc.want))
			}
			locs := ephemeralContainerLocs(testSteps(), &root, false, len(containers), 1)
			for i, want := range tc.want {
				if containers[i].Name != want.name {
					t.Fatalf("decoded container %d = %q, want %q", i, containers[i].Name, want.name)
				}
				if name := mappingValue(testSteps(), locs[i].node, "name"); name == nil || name.Value != want.name {
					t.Errorf("container %q paired with entry %+v", want.name, name)
				}
				line := firstKeyLine(testSteps(), locs[i].node, "image")
				if line != want.imageLine {
					t.Errorf("container %q image at line %d, want %d", want.name, line, want.imageLine)
				}
				if locs[i].fallback != want.entryLine {
					t.Errorf("container %q fallback line = %d, want %d", want.name, locs[i].fallback, want.entryLine)
				}
			}
		})
	}
}

// A decoded container with no pairable entry gets no key lookup. Its findings fall back to the list's line,
// or to the document line when the list cannot be resolved, and never to a sibling's key.
func TestPairContainerLocsNeverBorrowsASibling(t *testing.T) {
	doc := `kind: Pod
spec:
  ephemeralContainers:
    - name: only
      image: one
`
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &root); err != nil {
		t.Fatalf("parse: %v", err)
	}
	list := mappingValue(testSteps(), podSpecNode(testSteps(), &root), "ephemeralContainers")
	locs := pairContainerLocs(testSteps(), list, 2, 1)
	if locs[0].node == nil || firstKeyLine(testSteps(), locs[0].node, "image") != 5 {
		t.Fatalf("first container not paired with its entry: %+v", locs[0])
	}
	if locs[1].node != nil {
		t.Errorf("unpaired container searches %+v, want no key lookup", locs[1].node)
	}
	if locs[1].fallback != 4 {
		t.Errorf("unpaired container fallback = %d, want the list line 4", locs[1].fallback)
	}

	none := pairContainerLocs(testSteps(), nil, 1, 7)
	if none[0].node != nil || none[0].fallback != 7 {
		t.Errorf("container without a list = %+v, want no node and the document line 7", none[0])
	}
}

// A literal key wins over a merged one, the first merge source that has the key supplies it, and a quoted
// "<<" is an ordinary key, as in the decoder.
func TestMappingValueFollowsMergeKeys(t *testing.T) {
	doc := `literal:
  <<: {key: merged}
  key: own
ordered:
  <<: [{key: first}, {key: second}]
quoted:
  "<<": {key: hidden}
`
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &root); err != nil {
		t.Fatalf("parse: %v", err)
	}
	top := root.Content[0]
	if v := mappingValue(testSteps(), mappingValue(testSteps(), top, "literal"), "key"); v == nil || v.Value != "own" {
		t.Errorf("literal key = %+v, want own", v)
	}
	if v := mappingValue(testSteps(), mappingValue(testSteps(), top, "ordered"), "key"); v == nil || v.Value != "first" {
		t.Errorf("ordered merge key = %+v, want first", v)
	}
	if v := mappingValue(testSteps(), mappingValue(testSteps(), top, "quoted"), "key"); v != nil {
		t.Errorf("quoted << resolved %+v, want no merge", v)
	}
}

// TestFirstKeyLinePrefersAnOverrideAfterAnInlineMerge pins the key search inside one container entry: an
// explicit key wins over a merged one wherever the inline << sits, and the merged line is used only when the
// entry has no key of its own.
func TestFirstKeyLinePrefersAnOverrideAfterAnInlineMerge(t *testing.T) {
	for _, tc := range []struct {
		name   string
		doc    string
		key    string
		marker string
	}{
		{
			name: "override after an inline merge",
			doc: `- name: app
  <<: {image: inherited-one, imagePullPolicy: Never}
  image: override-two
`,
			key:    "image",
			marker: "image: override-two",
		},
		{
			name: "override before an inline merge",
			doc: `- name: app
  image: override-two
  <<: {image: inherited-one}
`,
			key:    "image",
			marker: "image: override-two",
		},
		{
			name: "nested override after a block merge",
			doc: `- name: app
  <<:
    securityContext:
      privileged: false
  securityContext:
    privileged: true
`,
			key:    "privileged",
			marker: "privileged: true",
		},
		{
			name: "inherited key without an override",
			doc: `- name: app
  <<: {image: inherited-one}
  imagePullPolicy: Always
`,
			key:    "image",
			marker: "image: inherited-one",
		},
		{
			name: "last of two merge keys",
			doc: `- name: app
  <<: {image: first-one}
  <<: {image: last-one}
`,
			key:    "image",
			marker: "image: last-one",
		},
		{
			name: "quoted << is an ordinary key",
			doc: `- name: app
  "<<": {image: quoted-one}
  image: own-two
`,
			key:    "image",
			marker: "image: quoted-one",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root yaml.Node
			if err := yaml.Unmarshal([]byte(tc.doc), &root); err != nil {
				t.Fatalf("parse: %v", err)
			}
			entry := sequenceItems(root.Content[0])[0]
			want := lineAfter(t, "\n"+tc.doc, "", tc.marker) - 1
			if got := firstKeyLine(testSteps(), entry, tc.key); got != want {
				t.Errorf("firstKeyLine(%q) = %d, want %d (the line of %q)", tc.key, got, want, tc.marker)
			}
		})
	}
}

// The explicit-insecure rules read an ephemeral container's own securityContext, as they do for an app or
// init container, and each finding lands on the ephemeral entry's key, not on the pod-level runAsUser.
func TestKubernetesEphemeralContainerExplicitInsecureSettings(t *testing.T) {
	got := scan(t, map[string]string{"pod.yaml": ephemeralPod(`  ephemeralContainers:
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        privileged: true
        runAsUser: 0
        capabilities:
          add: [SYS_ADMIN]
`)})
	lines := map[string]int{}
	for _, f := range findingsFor(got, "Pod/web ephemeralContainer=debug") {
		lines[f.RuleID] = f.Line
	}
	for rule, want := range map[string]int{
		"kubernetes-privileged":           29,
		"kubernetes-run-as-root":          30,
		"kubernetes-dangerous-capability": 31,
	} {
		if lines[rule] != want {
			t.Errorf("%s on line %d, want %d: %v", rule, lines[rule], want, lines)
		}
	}
}

// The API rejects ports on an ephemeral container, so a hostPort written there is not evaluated, while the
// same entry as an app container is reported.
func TestKubernetesEphemeralContainerSkipsHostPort(t *testing.T) {
	entry := `    - name: debug
      image: busybox:1.36@sha256:abc
      ports:
        - containerPort: 8080
          hostPort: 8080
`
	ephemeral := scan(t, map[string]string{"pod.yaml": ephemeralPod("  ephemeralContainers:\n" + entry)})
	if n := rulesOf(findingsFor(ephemeral, "Pod/web ephemeralContainer=debug"))["kubernetes-host-port"]; n != 0 {
		t.Errorf("kubernetes-host-port reported %d times on an ephemeral container", n)
	}
	app := scan(t, map[string]string{"pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n" + entry})
	if n := rulesOf(findingsFor(app, "Pod/web container=debug"))["kubernetes-host-port"]; n != 1 {
		t.Errorf("kubernetes-host-port reported %d times on the app container, want 1", n)
	}
}

// ephemeralContainers is only a container list in a pod spec and in the legacy update object. Anywhere
// else, or with another value, it must not hide the document: each manifest reports exactly what it
// reports without the stray key. The key is appended last so no other line moves.
func TestKubernetesStrayEphemeralContainersKeyKeepsFindings(t *testing.T) {
	const pod = `apiVersion: v1
kind: Pod
metadata:
  name: p
spec:
  containers:
    - name: app
      image: a:1
      securityContext:
        privileged: true
`
	const rollout = `apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata:
  name: r
spec:
  template:
    spec:
      containers:
        - name: app
          image: a:1
          securityContext:
            privileged: true
`
	for _, tc := range []struct{ name, doc, stray string }{
		{"top-level scalar on a pod", pod, "ephemeralContainers: enabled\n"},
		{"scalar in a pod spec", pod, "  ephemeralContainers: enabled\n"},
		{"mapping in a rollout spec", rollout, "  ephemeralContainers:\n    enabled: true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := scan(t, map[string]string{"m.yaml": tc.doc})
			if rulesOf(want)["kubernetes-privileged"] != 1 {
				t.Fatalf("baseline lacks the privileged finding: %v", rulesOf(want))
			}
			got := scan(t, map[string]string{"m.yaml": tc.doc + tc.stray})
			sortFindings(want)
			sortFindings(got)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("findings changed by the stray key:\n got %v\nwant %v", rulesOf(got), rulesOf(want))
			}
		})
	}
}

func TestKubernetesEphemeralContainersThroughAnAliasAreEvaluated(t *testing.T) {
	doc := `debug: &eph
  - name: dbg
    image: b:1
    securityContext:
      privileged: true
apiVersion: v1
kind: Pod
metadata:
  name: p
spec:
  containers:
    - name: app
      image: a:1
  ephemeralContainers: *eph
`
	var privileged []string
	for _, f := range scan(t, map[string]string{"m.yaml": doc}) {
		if f.RuleID == "kubernetes-privileged" {
			privileged = append(privileged, f.Resource)
		}
	}
	if len(privileged) != 1 || !strings.Contains(privileged[0], "ephemeralContainer=dbg") {
		t.Fatalf("privileged findings = %v, want one on ephemeralContainer=dbg", privileged)
	}
}
