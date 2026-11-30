package misconfig

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestScanRootNamedLikeASkippedDirectory pins that the skip list applies below the root only: a checkout
// whose own directory is called vendor, build, dist or target is the project, and its configs are scanned.
func TestScanRootNamedLikeASkippedDirectory(t *testing.T) {
	pod := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: c\n" +
		"    image: nginx:1.25.3\n    securityContext:\n      privileged: true\n"
	for _, name := range []string{"vendor", "build", "dist", "target"} {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), name)
			if err := os.MkdirAll(filepath.Join(root, name), 0o750); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{filepath.Join(root, "pod.yaml"), filepath.Join(root, name, "pod.yaml")} {
				if err := os.WriteFile(p, []byte(pod), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := New().ScanConfigs(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			files := map[string]bool{}
			for _, f := range got {
				files[f.File] = true
			}
			if !files["pod.yaml"] {
				t.Errorf("root named %s: no finding for the root-level pod.yaml: %+v", name, got)
			}
			if files[name+"/pod.yaml"] {
				t.Errorf("a nested %s/ directory must still be skipped: %+v", name, got)
			}
		})
	}
}
