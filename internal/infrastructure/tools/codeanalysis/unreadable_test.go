package codeanalysis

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

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const emptyExcept = "def run(task):\n    try:\n        task()\n    except Exception: pass\n"

// A directory below the root the analyzer would read and cannot is skipped and named, and the rest of the
// tree is still analyzed. Before #1823 it failed the whole analysis, and with it a project scan's code-quality
// engine. A file it cannot open is named the same way. A directory it skips by name (dist) stays silent.
func TestAnalyzeNamesUnreadablePaths(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"src/app.py":           emptyExcept,
		"src/locked.py":        emptyExcept,
		"src/private/job.py":   emptyExcept,
		"dist/locked/build.py": emptyExcept,
	})
	makeUnreadable(t, filepath.Join(root, "src", "private"))
	makeUnreadable(t, filepath.Join(root, "src", "locked.py"))
	makeUnreadable(t, filepath.Join(root, "dist", "locked"))

	report, err := New().Analyze(context.Background(), root)
	if err != nil {
		t.Fatalf("an unreadable directory below the root must not fail the analysis: %v", err)
	}
	want := []string{"src/locked.py", "src/private"}
	if got := report.Unreadable.Paths; !slices.Equal(got, want) || report.Unreadable.Total != len(want) {
		t.Fatalf("unreadable = %+v, want %q", report.Unreadable, want)
	}
	files := map[string]bool{}
	for _, f := range report.Findings {
		files[f.File] = true
	}
	if !files["src/app.py"] || len(files) != 1 {
		t.Fatalf("findings must come from the readable src/app.py only, got files %v", files)
	}
}

// An unreadable analysis root still fails.
func TestAnalyzeFailsOnUnreadableRoot(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"app.py": emptyExcept})
	makeUnreadable(t, root)
	if _, err := New().Analyze(context.Background(), root); err == nil {
		t.Fatal("an unreadable root must fail the analysis")
	}
}
