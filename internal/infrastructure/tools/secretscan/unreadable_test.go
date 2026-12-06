package secretscan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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

// githubToken is built at run time so no credential-shaped literal sits in the repository.
func githubToken() string { return "ghp_" + strings.Repeat("aB3dE5", 6) }

// A directory or file the scanner would read and cannot marks the report truncated, as it always has, and is
// now named. A directory the scanner skips by name (dist) stays silent and leaves the report complete.
func TestScanFilesNamesUnreadablePaths(t *testing.T) {
	secret := "token = \"" + githubToken() + "\"\n"
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"src/creds.py":         secret,
		"src/locked.py":        secret,
		"src/private/creds.py": secret,
		"dist/locked/creds.py": secret,
		"src/bundle.zip":       "PK not really a zip",
	})
	makeUnreadable(t, filepath.Join(root, "src", "bundle.zip"))
	makeUnreadable(t, filepath.Join(root, "src", "private"))
	makeUnreadable(t, filepath.Join(root, "src", "locked.py"))
	makeUnreadable(t, filepath.Join(root, "dist", "locked"))

	report, err := New().ScanFiles(context.Background(), root)
	if err != nil {
		t.Fatalf("an unreadable directory below the root must not fail the scan: %v", err)
	}
	want := []string{"src/bundle.zip", "src/locked.py", "src/private"}
	if got := report.Unreadable.Paths; !slices.Equal(got, want) || report.Unreadable.Total != len(want) || !report.Truncated {
		t.Fatalf("truncated=%v unreadable=%+v, want truncated and %q", report.Truncated, report.Unreadable, want)
	}
	if len(report.Findings) != 1 || report.Findings[0].File != "src/creds.py" {
		t.Fatalf("findings must come from the readable src/creds.py only: %+v", report.Findings)
	}
}

func TestScanFilesIgnoresUnreadableSkippedDirectory(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"app.py": "print(1)\n", "dist/locked/creds.py": "x = 1\n"})
	makeUnreadable(t, filepath.Join(root, "dist", "locked"))
	report, err := New().ScanFiles(context.Background(), root)
	if err != nil || report.Truncated || report.Unreadable.Total != 0 {
		t.Fatalf("a skipped directory must stay silent: report=%+v err=%v", report, err)
	}
}
