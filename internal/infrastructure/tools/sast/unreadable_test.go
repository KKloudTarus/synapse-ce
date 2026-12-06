package sast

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

const md5Source = "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n"

// A directory or file the analyzer would scan and cannot read is skipped and named, and the findings in the
// rest of the tree are still reported. Before #1823 the walk swallowed the error and the report claimed
// nothing was missing. A directory the analyzer skips by name (dist) stays silent: it would not have read it.
func TestAnalyzeSourceReportNamesUnreadablePaths(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"src/app.py":           md5Source,
		"src/locked.py":        md5Source,
		"src/private/vault.py": md5Source,
		"dist/locked/build.py": md5Source,
		"src/listonly/job.py":  md5Source,
	})
	// A directory that can be listed but not searched (mode r--): its entries are named, none can be read.
	listOnly := filepath.Join(root, "src", "listonly")
	if err := os.Chmod(listOnly, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(listOnly, 0o755) })
	makeUnreadable(t, filepath.Join(root, "src", "private"))
	makeUnreadable(t, filepath.Join(root, "src", "locked.py"))
	makeUnreadable(t, filepath.Join(root, "dist", "locked"))

	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatalf("an unreadable directory below the root must not fail the scan: %v", err)
	}
	want := []string{"src/listonly/job.py", "src/locked.py", "src/private"}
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

// An unreadable scan root still fails: there is no readable part to report on.
func TestAnalyzeSourceReportFailsOnUnreadableRoot(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"app.py": md5Source})
	makeUnreadable(t, root)
	if _, err := New().AnalyzeSourceReport(context.Background(), root); err == nil {
		t.Fatal("an unreadable root must fail the analysis")
	}
}
