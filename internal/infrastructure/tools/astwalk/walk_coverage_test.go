package astwalk

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWalkSourceWithIssuesReportsSkippedPythonCandidates(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "large.py"), make([]byte, maxFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "broken.ipynb"), []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	var issues []sourceIssue
	truncated, err := walkSourceWithIssues(context.Background(), root, func(string, string, []byte) {
		t.Fatal("unparseable candidate must not be visited")
	}, func(issue sourceIssue) {
		issues = append(issues, issue)
	})
	if err != nil || truncated != (walkCoverage{}) {
		t.Fatalf("walk: truncated=%v err=%v", truncated, err)
	}
	if !hasSourceIssue(issues, "large.py", sourceIssueOversized) {
		t.Errorf("missing oversized issue: %+v", issues)
	}
	if !hasSourceIssue(issues, "broken.ipynb", sourceIssueMalformedNotebook) {
		t.Errorf("missing malformed notebook issue: %+v", issues)
	}
}

func TestWalkSourceWithIssuesVisitsPythonByExtension(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "script.py"), []byte("value = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	visited := false
	var issues []sourceIssue
	_, err := walkSourceWithIssues(context.Background(), root, func(rel, lang string, _ []byte) {
		visited = rel == "script.py" && lang == "Python"
	}, func(issue sourceIssue) {
		issues = append(issues, issue)
	})
	if err != nil || !visited || len(issues) != 0 {
		t.Fatalf("walk: visited=%v issues=%+v err=%v", visited, issues, err)
	}
}

func hasSourceIssue(issues []sourceIssue, rel string, reason sourceIssueReason) bool {
	for _, issue := range issues {
		if issue.Rel == rel && issue.Reason == reason {
			return true
		}
	}
	return false
}

func TestWalkSourceFailsOnMissingRoot(t *testing.T) {
	_, err := walkSource(context.Background(), filepath.Join(t.TempDir(), "absent"), func(string, string, []byte) {})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing root: %v, want not found", err)
	}
}

func TestWalkSourcePermissionCoverage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission modes")
	}
	root := t.TempDir()
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ok.py"), []byte("n = 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(private, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(private, 0o700) })
	if _, err := os.ReadDir(private); err == nil {
		t.Skip("process can list mode 000 directories")
	}
	var visited []string
	partial, err := walkSource(context.Background(), root, func(rel, lang string, data []byte) { visited = append(visited, rel) })
	if err != nil || !partial || len(visited) != 1 || visited[0] != "ok.py" {
		t.Fatalf("partial=%v, visited=%q, err=%v", partial, visited, err)
	}
	if err := os.Chmod(private, 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := walkSource(context.Background(), private, func(string, string, []byte) {}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("list-only root: %v", err)
	}
}

func TestWalkContentRequiresExactlyTheWalkSize(t *testing.T) {
	for _, tc := range []struct {
		actual   string
		expected int64
		valid    bool
	}{{"", 0, true}, {"abc", 3, true}, {"abc", 4, false}, {"abc", 2, false}} {
		r := strings.NewReader(tc.actual)
		data, err := readWalkContent(r, tc.expected)
		if (err == nil) != tc.valid || tc.valid && string(data) != tc.actual {
			t.Fatalf("size %d for %q: %q %v", tc.expected, tc.actual, data, err)
		}
	}
}

func TestWalkSourceIgnoresUnreadableExcludedNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission modes")
	}
	root := t.TempDir()
	path := filepath.Join(root, ".settings.py")
	if err := os.WriteFile(path, []byte("hidden = 1"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("process can read mode 000 files")
	}
	if err := os.WriteFile(filepath.Join(root, "ok.py"), []byte("value = 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	vendor := filepath.Join(root, "bower_components")
	if err := os.Mkdir(vendor, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(vendor, 0o700) })
	var visited []string
	coverage, err := walkSourceWithIssues(t.Context(), root, func(rel, _ string, _ []byte) { visited = append(visited, rel) }, func(issue sourceIssue) {
		t.Errorf("reported excluded file: %+v", issue)
	})
	if err != nil || coverage != (walkCoverage{}) || len(visited) != 1 || visited[0] != "ok.py" {
		t.Fatalf("visited=%q coverage=%+v err=%v", visited, coverage, err)
	}
}
