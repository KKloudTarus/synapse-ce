package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// podRootManifests holds two pods. web sets runAsUser: 0 at pod level: the init, app and ephemeral
// containers inherit it, and sidecar overrides both fields. permit sets runAsNonRoot: false at pod level
// while its only container names a non-zero runAsUser, so no container in it runs as root.
const podRootManifests = `apiVersion: v1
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
---
apiVersion: v1
kind: Pod
metadata:
  name: permit
  namespace: prod
spec:
  securityContext:
    runAsNonRoot: false
  containers:
    - name: worker
      image: worker:1.0@sha256:abc
      securityContext:
        runAsUser: 10001
`

// TestCLIReportsContainersInheritingPodRootUser runs the stock CLI on a pod whose root user comes from the
// pod securityContext. Each inheriting container gets one kubernetes-run-as-root on its own entry line, the
// overriding sidecar gets none, and a container with an explicit non-zero user is not root even when the
// pod sets runAsNonRoot: false.
func TestCLIReportsContainersInheritingPodRootUser(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	osv := fakeOSV(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	if err := os.MkdirAll(project, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "pods.yaml"), []byte(podRootManifests), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := scanCommand(bin, work, project, osv.URL)
	cmd.Args = []string{bin, "scan", project, "--json"}
	out, err := cmd.Output()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("scan: %v", err)
	}
	var report struct {
		Findings []struct {
			RuleKey        string `json:"RuleKey"`
			Description    string `json:"Description"`
			SourceLocation struct {
				File      string `json:"file"`
				StartLine int    `json:"start_line"`
			} `json:"SourceLocation"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json report: %v\n%.2000s", err, out)
	}

	type key struct{ resource, rule string }
	count := map[key]int{}
	lines := map[key][]int{}
	for _, f := range report.Findings {
		resource, _, ok := strings.Cut(f.Description, " [")
		if !ok || f.SourceLocation.File != "pods.yaml" {
			continue
		}
		k := key{resource, f.RuleKey}
		count[k]++
		lines[k] = append(lines[k], f.SourceLocation.StartLine)
	}

	cases := []struct {
		resource string
		root     int
		line     int
	}{
		{"Pod/web container=migrate", 1, 10},
		{"Pod/web container=app", 1, 13},
		{"Pod/web container=sidecar", 0, 0},
		{"Pod/web ephemeralContainer=debug", 1, 21},
		{"Pod/permit container=worker", 0, 0},
	}
	for _, tc := range cases {
		root := key{tc.resource, "kubernetes-run-as-root"}
		if count[root] != tc.root {
			t.Errorf("%s: kubernetes-run-as-root reported %d times, want %d", tc.resource, count[root], tc.root)
			continue
		}
		if tc.root == 1 && (len(lines[root]) != 1 || lines[root][0] != tc.line) {
			t.Errorf("%s: kubernetes-run-as-root on lines %v, want [%d]", tc.resource, lines[root], tc.line)
		}
		if missing := (key{tc.resource, "kubernetes-no-run-as-non-root"}); tc.root == 1 && count[missing] != 0 {
			t.Errorf("%s: explicit inherited root is also reported as a missing non-root setting", tc.resource)
		}
	}
}
