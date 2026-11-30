package sast

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestAnalyzeSourceRootNamedLikeASkippedDirectory pins that the skip list applies below the root only: a
// checkout whose own directory is called vendor, build, dist or target is the project, and its source is
// scanned.
func TestAnalyzeSourceRootNamedLikeASkippedDirectory(t *testing.T) {
	const src = "def run(x)\n eval(params[:x])\nend\n"
	for _, name := range []string{"vendor", "build", "dist", "target"} {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), name)
			if err := os.MkdirAll(filepath.Join(root, name), 0o750); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{filepath.Join(root, "app.rb"), filepath.Join(root, name, "app.rb")} {
				if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := New().AnalyzeSource(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			files := map[string]bool{}
			for _, f := range got {
				files[f.File] = true
			}
			if !files["app.rb"] {
				t.Errorf("root named %s: no finding for the root-level app.rb: %+v", name, got)
			}
			if files[name+"/app.rb"] {
				t.Errorf("a nested %s/ directory must still be skipped: %+v", name, got)
			}
		})
	}
}
