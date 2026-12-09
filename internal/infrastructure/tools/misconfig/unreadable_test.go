package misconfig

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// makeUnreadable removes every permission from path and skips the test when that does not stop this process
// reading it: root and Windows read past mode 000.
func makeUnreadable(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("mode 000 does not block reads on Windows")
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, info.Mode().Perm()) })
	var readErr error
	if info.IsDir() {
		_, readErr = os.ReadDir(path)
	} else {
		_, readErr = os.ReadFile(path)
	}
	if readErr == nil {
		t.Skip("mode 000 does not stop this process reading; running as root?")
	}
}

const privilegedPod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: web\n      image: nginx:1.25\n      securityContext:\n        privileged: true\n"

// A directory or configuration file the scanner would read and cannot is skipped and named, and the
// manifests in the rest of the tree are still evaluated. Before #1823 the walk passed over it and the report
// claimed full coverage. A directory the scanner skips by name (dist) stays silent.
func TestScanConfigsReportNamesUnreadablePaths(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"k8s/deploy.yaml":         privilegedPod,
		"k8s/locked.yaml":         privilegedPod,
		"k8s/private/deploy.yaml": privilegedPod,
		"dist/locked/deploy.yaml": privilegedPod,
		"k8s/listonly/pod.yaml":   privilegedPod,
	})
	// A directory that can be listed but not searched (mode r--): its entries are named, none can be read.
	listOnly := filepath.Join(root, "k8s", "listonly")
	if err := os.Chmod(listOnly, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(listOnly, 0o755) })
	makeUnreadable(t, filepath.Join(root, "k8s", "private"))
	makeUnreadable(t, filepath.Join(root, "k8s", "locked.yaml"))
	makeUnreadable(t, filepath.Join(root, "dist", "locked"))

	report, err := New().ScanConfigsReport(context.Background(), root)
	if err != nil {
		t.Fatalf("an unreadable directory below the root must not fail the scan: %v", err)
	}
	want := []string{"k8s/listonly/pod.yaml", "k8s/locked.yaml", "k8s/private"}
	if got := report.Unreadable.Paths; !slices.Equal(got, want) || report.Unreadable.Total != len(want) {
		t.Fatalf("unreadable = %+v, want %q", report.Unreadable, want)
	}
	if report.Truncated {
		t.Fatal("an unreadable path is not the file cap; Truncated must stay false")
	}
	files := map[string]bool{}
	for _, f := range report.Findings {
		files[f.File] = true
	}
	if !files["k8s/deploy.yaml"] || len(files) != 1 {
		t.Fatalf("findings must come from the readable k8s/deploy.yaml only, got files %v", files)
	}
}

// An unreadable scan root still fails.
func TestScanConfigsReportFailsOnUnreadableRoot(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"deploy.yaml": privilegedPod})
	makeUnreadable(t, root)
	if _, err := New().ScanConfigsReport(context.Background(), root); err == nil {
		t.Fatal("an unreadable root must fail the scan")
	}
}

func TestScanConfigsReportNamesUnreadableRenderDescriptors(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"app/Chart.yaml":             "apiVersion: v2\nname: app\nversion: 1.0.0\n",
		"base/Kustomization":         "resources: []\n",
		"overlay/kustomization.yaml": "resources: []\n",
		"site/kustomization.yml":     "",
		"app/charts/sub/Chart.yaml":  "apiVersion: v2\nname: sub\nversion: 1.0.0\n",
		"pod.yaml":                   privilegedPod,
	})
	wanted := []string{"app/Chart.yaml", "base/Kustomization", "overlay/kustomization.yaml", "site/kustomization.yml"}
	for _, rel := range wanted {
		makeUnreadable(t, filepath.Join(root, rel))
	}
	makeUnreadable(t, filepath.Join(root, "app/charts/sub/Chart.yaml"))
	for name, scanner := range map[string]*Scanner{
		"rendering disabled": New(),
		"rendering fails":    New().WithHelmRunner(failingRunner{}).WithKustomizeRunner(failingRunner{}),
	} {
		t.Run(name, func(t *testing.T) {
			report, err := scanner.ScanConfigsReport(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if report.Unreadable.Total != len(wanted) || !slices.Equal(report.Unreadable.Paths, wanted) {
				t.Errorf("unreadable = %+v, want %q", report.Unreadable, wanted)
			}
			if report.UnrenderedCharts != 1 || report.UnassessedInputs != 3 {
				t.Errorf("unrendered charts = %d, unassessed overlays = %d", report.UnrenderedCharts, report.UnassessedInputs)
			}
			if hits := countRule(report.Findings, "kubernetes-privileged"); len(hits) != 1 || hits[0].File != "pod.yaml" {
				t.Errorf("privileged pod findings = %+v", hits)
			}
		})
	}
}

func TestConfigClassificationIgnoresCheckoutName(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nginx-project")
	writeTree(t, root, map[string]string{
		"docs/help.txt":           "server {\n ssl_protocols TLSv1;\n}\n",
		"config/nginx/server.txt": "server {\n ssl_protocols TLSv1;\n}\n",
	})
	r, err := New().ScanConfigsReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, f := range r.Findings {
		files = append(files, f.File)
	}
	if len(files) == 0 || slices.Contains(files, "docs/help.txt") || !slices.Contains(files, "config/nginx/server.txt") {
		t.Fatalf("nginx finding paths %q", files)
	}
}

func TestNginxDirectoryScanRoot(t *testing.T) {
	for _, name := range []string{"sites-enabled", "sites-available", "conf.d", "nginx", filepath.Join("sites-enabled", "tenant-a")} {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), name)
			writeTree(t, root, map[string]string{"example": "server {\n ssl_protocols TLSv1;\n}\n"})
			t.Chdir(root)
			report, err := New().ScanConfigsReport(t.Context(), ".")
			if err != nil || len(report.Findings) == 0 || report.Findings[0].File != "example" {
				t.Fatalf("extensionless site: findings=%v err=%v", report.Findings, err)
			}
			makeUnreadable(t, filepath.Join(root, "example"))
			report, err = New().ScanConfigsReport(t.Context(), root)
			if err != nil || !slices.Equal(report.Unreadable.Paths, []string{"example"}) {
				t.Fatalf("unreadable extensionless site: gap=%+v err=%v", report.Unreadable, err)
			}
		})
	}
}
