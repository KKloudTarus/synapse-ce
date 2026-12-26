package misconfig

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestKustomizeAttributionRegressions covers minimal overlays isolated from differential testing against
// earlier attribution: prefix strategic-merge patches around JSON 6902 container edits, JSON 6902
// list-item tracking across subsequent reorders, JSON 6902 ancestor writes omitting a reported child,
// JSON 6902 metadata.namespace removals/replacements, and unpinned merge patches into container resources.
func TestKustomizeAttributionRegressions(t *testing.T) {
	const (
		podOne = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
			"    - name: app\n      image: app:1.0\n      securityContext:\n        privileged: false\n"
		podTwo = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
			"    - name: first\n      image: first:1.0\n      securityContext:\n        privileged: false\n" +
			"    - name: second\n      image: second:1.0\n      securityContext:\n        privileged: false\n"
		twoDeployments = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\n" +
			"spec:\n  selector:\n    matchLabels:\n      app: x\n  template:\n    metadata:\n      labels:\n        app: x\n" +
			"    spec:\n      containers:\n        - name: app\n          image: app:1.0\n          resources:\n            limits:\n              memory: 64Mi\n" +
			"---\n" +
			"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: prod\n" +
			"spec:\n  selector:\n    matchLabels:\n      app: y\n  template:\n    metadata:\n      labels:\n        app: y\n" +
			"    spec:\n      containers:\n        - name: app\n          image: app:1.0\n"
	)

	type check struct {
		rule string
		want map[string]string
	}
	cases := []struct {
		name     string
		files    map[string]string
		rendered string
		checks   []check
	}{
		{
			name: "prefix SMP before and after JSON 6902 op on sole container",
			files: map[string]string{
				"a.yaml": podOne,
				"smp-before.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
					"    - name: app\n      securityContext:\n        capabilities:\n          add: [SYS_ADMIN]\n",
				"ops.yaml": "- op: replace\n  path: /spec/containers/0/securityContext/privileged\n  value: true\n",
				"smp-after.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
					"    - name: app\n      env:\n        - name: LOG\n          value: info\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: smp-before.yaml\n" +
					"  - path: ops.yaml\n    target: {kind: Pod, name: api}\n" +
					"  - path: smp-after.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
				"  - env:\n    - name: LOG\n      value: info\n    image: app:1.0\n    name: app\n" +
				"    securityContext:\n      capabilities:\n        add:\n        - SYS_ADMIN\n      privileged: true\n",
			checks: []check{{
				rule: "kubernetes-privileged",
				want: map[string]string{"Pod/api container=app": "ops.yaml:3 field"},
			}},
		},
		{
			name: "prefix SMP on first of two containers before and after JSON 6902 op on second",
			files: map[string]string{
				"a.yaml": podTwo,
				"smp-before.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
					"    - name: first\n      image: first:2.0\n",
				"ops.yaml": "- op: replace\n  path: /spec/containers/1/securityContext/privileged\n  value: true\n",
				"smp-after.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
					"    - name: first\n      env:\n        - name: LOG\n          value: info\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: smp-before.yaml\n" +
					"  - path: ops.yaml\n    target: {kind: Pod, name: api}\n" +
					"  - path: smp-after.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
				"  - env:\n    - name: LOG\n      value: info\n    image: first:2.0\n    name: first\n" +
				"    securityContext:\n      privileged: false\n" +
				"  - image: second:1.0\n    name: second\n    securityContext:\n      privileged: true\n",
			checks: []check{{
				rule: "kubernetes-privileged",
				want: map[string]string{"Pod/api container=second": "ops.yaml:3 field"},
			}},
		},
		{
			name: "prefix SMP before and after JSON 6902 op overwriting base value",
			files: map[string]string{
				"a.yaml": strings.Replace(podOne, "privileged: false", "privileged: true", 1),
				"smp-before.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
					"    - name: app\n      securityContext:\n        capabilities:\n          add: [SYS_ADMIN]\n",
				"ops.yaml": "- op: add\n  path: /spec/containers/0/securityContext\n  value:\n" +
					"    privileged: true\n    allowPrivilegeEscalation: true\n",
				"smp-after.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
					"    - name: app\n      securityContext:\n        runAsUser: 0\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: smp-before.yaml\n" +
					"  - path: ops.yaml\n    target: {kind: Pod, name: api}\n" +
					"  - path: smp-after.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
				"  - image: app:1.0\n    name: app\n    securityContext:\n" +
				"      allowPrivilegeEscalation: true\n      privileged: true\n      runAsUser: 0\n",
			checks: []check{{
				rule: "kubernetes-privileged",
				want: map[string]string{"Pod/api container=app": "ops.yaml:4 field"},
			}},
		},
		{
			name: "JSON 6902 prepend then indexed edit then SMP reorder",
			files: map[string]string{
				"a.yaml": podOne,
				"ops.yaml": "- op: add\n  path: /spec/containers/0\n  value:\n" +
					"    name: prepended\n    image: pre:1.0\n    securityContext:\n      allowPrivilegeEscalation: true\n" +
					"- op: add\n  path: /spec/containers/0/securityContext\n  value:\n" +
					"    privileged: true\n    allowPrivilegeEscalation: true\n",
				"reorder.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
					"    - name: app\n      env:\n        - name: X\n          value: \"1\"\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: ops.yaml\n    target: {kind: Pod, name: api}\n" +
					"  - path: reorder.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n" +
				"  - env:\n    - name: X\n      value: \"1\"\n    image: app:1.0\n    name: app\n    securityContext:\n      privileged: false\n" +
				"  - image: pre:1.0\n    name: prepended\n    securityContext:\n      allowPrivilegeEscalation: true\n      privileged: true\n",
			checks: []check{{
				rule: "kubernetes-privileged",
				want: map[string]string{"Pod/api container=prepended": "ops.yaml:11 field"},
			}},
		},
		{
			name: "JSON 6902 ancestor op omitting child falls back to resource",
			files: map[string]string{
				"a.yaml": "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: jobs\n  namespace: dev\n" +
					"spec:\n  selector:\n    matchLabels:\n      app: x\n  template:\n    metadata:\n      labels:\n        app: x\n" +
					"    spec:\n      containers:\n        - name: app\n          image: app:1.0\n          securityContext:\n            privileged: false\n",
				"op0.yaml": "- op: add\n  path: /spec/template/spec/containers/0/securityContext\n  value:\n    privileged: true\n" +
					"- op: remove\n  path: /metadata/namespace\n",
				"op1.yaml": "- op: replace\n  path: /metadata/namespace\n  value: default\n" +
					"- op: add\n  path: /spec/template/spec/containers/0/securityContext\n  value:\n    runAsUser: 0\n",
				"kustomization.yaml": "resources: [a.yaml]\npatchesJson6902:\n" +
					"  - path: op0.yaml\n    target: {group: apps, version: v1, kind: StatefulSet, name: jobs, namespace: dev}\n" +
					"  - path: op1.yaml\n    target: {group: apps, version: v1, kind: StatefulSet, name: jobs, namespace: dev}\n",
			},
			rendered: "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: jobs\nspec:\n" +
				"  selector:\n    matchLabels:\n      app: x\n  template:\n    metadata:\n      labels:\n        app: x\n" +
				"    spec:\n      containers:\n      - image: app:1.0\n        name: app\n        securityContext:\n          privileged: true\n",
			checks: []check{{
				rule: "kubernetes-privileged",
				want: map[string]string{"StatefulSet/jobs container=app": "a.yaml:2 resource"},
			}},
		},
		{
			name: "JSON 6902 remove metadata namespace keeps key and field lines",
			files: map[string]string{
				"base/a.yaml": "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: web\n" +
					"spec:\n  template:\n    spec:\n      restartPolicy: Never\n      containers:\n" +
					"        - name: app\n          image: app:1.0\n          securityContext:\n            privileged: true\n",
				"base/kustomization.yaml": "resources: [a.yaml]\nnamespace: stage\n",
				"rm.yaml":                 "- op: remove\n  path: /metadata/namespace\n",
				"kustomization.yaml": "resources: [base]\npatches:\n" +
					"  - path: rm.yaml\n    target: {kind: Job, name: web}\n",
			},
			rendered: "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
				"      containers:\n      - image: app:1.0\n        name: app\n        securityContext:\n          privileged: true\n" +
				"      restartPolicy: Never\n",
			checks: []check{
				{
					rule: "kubernetes-privileged",
					want: map[string]string{"Job/web container=app": "base/a.yaml:13 field"},
				},
				{
					rule: "kubernetes-default-namespace",
					want: map[string]string{"Job/web": "rm.yaml:1 field"},
				},
			},
		},
		{
			name: "JSON 6902 remove metadata namespace then kustomization namespace keeps later SMP pinned",
			files: map[string]string{
				"base/a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: prod\n" +
					"spec:\n  containers:\n" +
					"    - name: app\n      image: app:1.0\n      env:\n        - name: DB_PASSWORD\n          value: secret123\n",
				"base/kustomization.yaml": "resources: [a.yaml]\n",
				"mid/rm.yaml":             "- op: remove\n  path: /metadata/namespace\n",
				"mid/kustomization.yaml": "resources: [../base]\nnamespace: prod\nnamePrefix: dev-\npatches:\n" +
					"  - path: rm.yaml\n    target: {kind: Pod, name: api}\n",
				"smp.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: dev-api\n  namespace: prod\n" +
					"spec:\n  containers:\n    - name: app\n      env:\n        - name: LOG\n          value: info\n",
				"kustomization.yaml": "resources: [mid]\npatches:\n  - path: smp.yaml\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: dev-api\n  namespace: prod\nspec:\n  containers:\n" +
				"  - env:\n    - name: LOG\n      value: info\n    - name: DB_PASSWORD\n      value: secret123\n" +
				"    image: app:1.0\n    name: app\n",
			checks: []check{{
				rule: "kubernetes-secret-in-env",
				want: map[string]string{"Pod/dev-api container=app": "base/a.yaml:10 field"},
			}},
		},
		{
			name: "JSON 6902 replace metadata namespace to default attributes default-namespace to patch",
			files: map[string]string{
				"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: dev\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n",
				"ns.yaml": "- op: replace\n  path: /metadata/namespace\n  value: default\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: ns.yaml\n    target: {kind: Pod, name: api}\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: default\nspec:\n  containers:\n" +
				"  - image: app:1.0\n    name: app\n",
			checks: []check{{
				rule: "kubernetes-default-namespace",
				want: map[string]string{"Pod/api": "ns.yaml:3 field"},
			}},
		},
		{
			name: "JSON 6902 remove metadata namespace beside unpinned SMP attributes default-namespace to patch",
			files: map[string]string{
				"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: dev\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n" +
					"---\n" +
					"apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: dev\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n",
				"labels.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: not-used\n  labels:\n    tier: front\n",
				"rm.yaml":     "- op: remove\n  path: /metadata/namespace\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: labels.yaml\n    target: {kind: Pod}\n" +
					"  - path: rm.yaml\n    target: {kind: Pod, name: api}\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  labels:\n    tier: front\n  name: web\n  namespace: dev\n" +
				"spec:\n  containers:\n  - image: app:1.0\n    name: app\n" +
				"---\n" +
				"apiVersion: v1\nkind: Pod\nmetadata:\n  labels:\n    tier: front\n  name: api\n" +
				"spec:\n  containers:\n  - image: app:1.0\n    name: app\n",
			checks: []check{{
				rule: "kubernetes-default-namespace",
				want: map[string]string{"Pod/api": "rm.yaml:1 field"},
			}},
		},
		{
			name: "folded inline JSON 6902 setting default namespace labels patch location",
			files: map[string]string{
				"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: dev\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - target: {kind: Pod, name: api}\n" +
					"    patch: >-\n" +
					"      - op: replace\n" +
					"        path: /metadata/namespace\n" +
					"        value: default\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: default\nspec:\n  containers:\n" +
				"  - image: app:1.0\n    name: app\n",
			checks: []check{{
				rule: "kubernetes-default-namespace",
				want: map[string]string{"Pod/api": "kustomization.yaml:4 patch"},
			}},
		},
		{
			name: "kustomization namespace default after JSON 6902 patch falls back to resource",
			files: map[string]string{
				"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: prod\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n",
				"ns.yaml": "- op: replace\n  path: /metadata/namespace\n  value: default\n",
				"kustomization.yaml": "resources: [a.yaml]\nnamespace: default\npatches:\n" +
					"  - path: ns.yaml\n    target: {kind: Pod, name: api}\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: default\nspec:\n  containers:\n" +
				"  - image: app:1.0\n    name: app\n",
			checks: []check{{
				rule: "kubernetes-default-namespace",
				want: map[string]string{"Pod/api": "a.yaml:2 resource"},
			}},
		},
		{
			name: "mid sets stage then overlay sets default falls back to resource",
			files: map[string]string{
				"base/a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n",
				"base/kustomization.yaml": "resources: [a.yaml]\n",
				"mid/kustomization.yaml":  "resources: [../base]\nnamespace: stage\n",
				"kustomization.yaml":      "resources: [mid]\nnamespace: default\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: default\nspec:\n  containers:\n" +
				"  - image: app:1.0\n    name: app\n",
			checks: []check{{
				rule: "kubernetes-default-namespace",
				want: map[string]string{"Pod/api": "base/a.yaml:2 resource"},
			}},
		},
		{
			name: "unpinned JSON 6902 setting default namespace falls back to resource",
			files: map[string]string{
				"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: dev\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n" +
					"---\n" +
					"apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: dev\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n",
				"ns.yaml": "- op: replace\n  path: /metadata/namespace\n  value: default\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: ns.yaml\n    target: {kind: Pod}\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: default\nspec:\n  containers:\n  - image: app:1.0\n    name: app\n" +
				"---\n" +
				"apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\nspec:\n  containers:\n  - image: app:1.0\n    name: app\n",
			checks: []check{{
				rule: "kubernetes-default-namespace",
				want: map[string]string{"Pod/api": "a.yaml:2 resource", "Pod/web": "a.yaml:12 resource"},
			}},
		},
		{
			name: "YAML alias in JSON 6902 value resolves to anchored key line",
			files: map[string]string{
				"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: prod\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n      securityContext:\n        privileged: false\n",
				"ops.yaml": "- op: add\n  path: /spec/containers/0/securityContext\n  value: &sc\n    privileged: true\n" +
					"- op: add\n  path: /spec/containers/0/securityContext\n  value: *sc\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: ops.yaml\n    target: {kind: Pod, name: api}\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: prod\nspec:\n  containers:\n" +
				"  - image: app:1.0\n    name: app\n    securityContext:\n      privileged: true\n",
			checks: []check{{
				rule: "kubernetes-privileged",
				want: map[string]string{"Pod/api container=app": "ops.yaml:4 field"},
			}},
		},
		{
			name: "unpinned SMP merging resources limits keeps base resources field for missing requests",
			files: map[string]string{
				"a.yaml": twoDeployments,
				"patch.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n" +
					"spec:\n  template:\n    spec:\n      containers:\n        - name: app\n          resources:\n            limits:\n              cpu: 100m\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: patch.yaml\n    target: {kind: De.*}\n",
			},
			rendered: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\n" +
				"spec:\n  selector:\n    matchLabels:\n      app: x\n  template:\n    metadata:\n      labels:\n        app: x\n" +
				"    spec:\n      containers:\n      - image: app:1.0\n        name: app\n        resources:\n          limits:\n            cpu: 100m\n            memory: 64Mi\n" +
				"---\n" +
				"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: prod\n" +
				"spec:\n  selector:\n    matchLabels:\n      app: \"y\"\n  template:\n    metadata:\n      labels:\n        app: \"y\"\n" +
				"    spec:\n      containers:\n      - image: app:1.0\n        name: app\n        resources:\n          limits:\n            cpu: 100m\n",
			checks: []check{{
				rule: "kubernetes-no-cpu-request",
				want: map[string]string{
					"Deployment/api container=app": "a.yaml:18 field",
					"Deployment/web container=app": "a.yaml:23 resource",
				},
			}},
		},
		{
			name: "unpinned SMP deleting resources via null falls back to resource",
			files: map[string]string{
				"a.yaml": twoDeployments,
				"patch.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n" +
					"spec:\n  template:\n    spec:\n      containers:\n        - name: app\n          resources:\n            requests: null\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: patch.yaml\n    target: {kind: De.*}\n",
			},
			rendered: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\n" +
				"spec:\n  selector:\n    matchLabels:\n      app: x\n  template:\n    metadata:\n      labels:\n        app: x\n" +
				"    spec:\n      containers:\n      - image: app:1.0\n        name: app\n        resources:\n          limits:\n            memory: 64Mi\n" +
				"---\n" +
				"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: prod\n" +
				"spec:\n  selector:\n    matchLabels:\n      app: \"y\"\n  template:\n    metadata:\n      labels:\n        app: \"y\"\n" +
				"    spec:\n      containers:\n      - image: app:1.0\n        name: app\n        resources: {}\n",
			checks: []check{{
				rule: "kubernetes-no-cpu-request",
				want: map[string]string{
					"Deployment/api container=app": "a.yaml:2 resource",
					"Deployment/web container=app": "a.yaml:23 resource",
				},
			}},
		},
		{
			name: "duplicate container names with unpinned SMP on resources falls back to resource",
			files: map[string]string{
				"a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: prod\n" +
					"spec:\n  containers:\n" +
					"    - name: app\n      image: app:1.0\n      resources:\n        limits:\n          memory: 64Mi\n" +
					"    - name: app\n      image: app:2.0\n      resources:\n        limits:\n          memory: 128Mi\n" +
					"---\n" +
					"apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: prod\n" +
					"spec:\n  containers:\n    - name: app\n      image: app:1.0\n",
				"patch.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n" +
					"spec:\n  containers:\n    - name: app\n      resources:\n        limits:\n          cpu: 100m\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n  - path: patch.yaml\n    target: {kind: Pod}\n",
			},
			rendered: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: prod\n" +
				"spec:\n  containers:\n  - image: app:2.0\n    name: app\n    resources:\n      limits:\n        memory: 128Mi\n" +
				"---\n" +
				"apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: prod\n" +
				"spec:\n  containers:\n  - image: app:1.0\n    name: app\n    resources:\n      limits:\n        cpu: 100m\n",
			checks: []check{{
				rule: "kubernetes-no-cpu-request",
				want: map[string]string{
					"Pod/api container=app": "a.yaml:2 resource",
					"Pod/web container=app": "a.yaml:20 resource",
				},
			}},
		},
		{
			name: "CronJob prefix SMP before and after JSON 6902 op on sole container",
			files: map[string]string{
				"a.yaml": "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\n  namespace: prod\n" +
					"spec:\n  schedule: \"*/5 * * * *\"\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          restartPolicy: Never\n" +
					"          containers:\n            - name: app\n              image: app:1.0\n              securityContext:\n                privileged: false\n",
				"smp-before.yaml": "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\n  namespace: prod\n" +
					"spec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n            - name: app\n              env:\n                - name: A\n                  value: \"1\"\n",
				"ops.yaml": "- op: replace\n  path: /spec/jobTemplate/spec/template/spec/containers/0/securityContext/privileged\n  value: true\n",
				"smp-after.yaml": "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\n  namespace: prod\n" +
					"spec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n            - name: app\n              env:\n                - name: B\n                  value: \"2\"\n",
				"kustomization.yaml": "resources: [a.yaml]\npatches:\n" +
					"  - path: smp-before.yaml\n" +
					"  - path: ops.yaml\n    target: {kind: CronJob, name: nightly}\n" +
					"  - path: smp-after.yaml\n",
			},
			rendered: "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\n  namespace: prod\n" +
				"spec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n" +
				"          - env:\n            - name: B\n              value: \"2\"\n            - name: A\n              value: \"1\"\n" +
				"            image: app:1.0\n            name: app\n            securityContext:\n              privileged: true\n" +
				"          restartPolicy: Never\n  schedule: '*/5 * * * *'\n",
			checks: []check{{
				rule: "kubernetes-privileged",
				want: map[string]string{"CronJob/nightly container=app": "ops.yaml:3 field"},
			}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, tc.files)
			got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(tc.rendered)}).ScanConfigs(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			assertAttributionPreservesFindings(t, got, []byte(tc.rendered))
			for _, chk := range tc.checks {
				where := map[string]string{}
				for _, f := range countRule(got, chk.rule) {
					if where[f.Resource] != "" {
						where[f.Resource] += ", "
					}
					where[f.Resource] += fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Location)
				}
				if !maps.Equal(where, chk.want) {
					t.Errorf("rule %s: got %v, want %v", chk.rule, where, chk.want)
				}
			}
		})
	}
}

func TestListHistoryChargesResolvedMappingsAndShifts(t *testing.T) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte("items: [{name: app}]"), &doc); err != nil {
		t.Fatal(err)
	}
	root := doc.Content[0]
	list := []pathSeg{{key: "items"}}
	var mapping yaml.Node
	var fields strings.Builder
	for i := range 128 {
		fmt.Fprintf(&fields, "field%d: value\n", i)
	}
	if err := yaml.Unmarshal([]byte(fields.String()+"name: app"), &mapping); err != nil {
		t.Fatal(err)
	}
	alias := &yaml.Node{Kind: yaml.AliasNode, Alias: mapping.Content[0]}
	budget := func() *nodeSteps { return &nodeSteps{ctx: t.Context(), left: 220, share: 220} }
	steps := budget()
	if _, _, ok := uniqueItemNames(steps, &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{alias}}); ok || !steps.spent() {
		t.Error("alias bypassed the sequence walk budget")
	}
	v := k8sListItems{steps: budget()}
	op := k8sJSONOp{verb: "replace", path: []string{"items", "0"}, value: alias}
	if v.pointsAt(op, 0, 0, 1, []pathSeg{{key: "items"}, {item: true, name: "other"}}) || !v.steps.spent() {
		t.Error("item lookup bypassed the alias budget")
	}
	var inserts, deletes []k8sJSONOp
	for i := range 32 {
		value := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Value: "name"}, {Kind: yaml.ScalarNode, Value: fmt.Sprintf("app%d", i)},
		}}
		deletes = append(deletes, k8sJSONOp{verb: "add", path: []string{"items", "-"}, value: value})
		inserts = append(inserts, k8sJSONOp{verb: "add", path: []string{"items", "0"}, value: value})
	}
	for range 32 {
		deletes = append(deletes, k8sJSONOp{verb: "remove", path: []string{"items", "0"}})
	}
	for name, ops := range map[string][]k8sJSONOp{
		"front deletes": deletes,
		"replace alias": {{verb: "replace", path: []string{"items", "0"}, value: alias}},
		"front inserts": inserts,
	} {
		t.Run(name, func(t *testing.T) {
			v := k8sListItems{steps: budget(), r: &k8sAttrResource{decl: k8sDecl{node: root}, patches: &k8sPatchList{k8sPatchLayer: &k8sPatchLayer{ops: ops}}}}
			v.history(list)
			if !v.steps.spent() {
				t.Error("list replay bypassed work budget")
			}
		})
	}
}
