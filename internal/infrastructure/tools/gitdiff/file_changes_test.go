package gitdiff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
)

func TestParseRawChangesAndHunks(t *testing.T) {
	raw := []byte(":100644 100644 aaaaaaa bbbbbbb M\x00a file.go\x00")
	changes, _, err := parseRawChanges(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Status != projectanalysis.FileStatusModified || changes[0].OldPath != "a file.go" {
		t.Fatalf("changes=%+v", changes)
	}

	hunks, err := parseHunks([]byte("@@ -1,2 +1,2 @@\n one\n-old\n+new\n\\ No newline at end of file\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hunks) != 1 || len(hunks[0].Rows) != 3 {
		t.Fatalf("hunks=%+v", hunks)
	}
	if got := hunks[0].Rows[2]; got.Kind != projectanalysis.DiffRowAdded || got.NewLine != 2 || !got.NoFinalNewline {
		t.Fatalf("added row=%+v", got)
	}
	added, removed, modified := changedRanges(hunks)
	if len(added) != 1 || added[0] != (projectanalysis.LineRange{Start: 2, End: 2}) ||
		len(removed) != 1 || removed[0] != (projectanalysis.LineRange{Start: 2, End: 2}) ||
		len(modified) != 1 || modified[0] != added[0] {
		t.Fatalf("ranges added=%+v removed=%+v modified=%+v", added, removed, modified)
	}
}

func TestFileChangesPreservesRenameHunks(t *testing.T) {
	dir := t.TempDir()
	gitFileChanges(t, dir, "init", "-b", "main")
	gitFileChanges(t, dir, "config", "user.email", "test@example.com")
	gitFileChanges(t, dir, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "old.go"), []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitFileChanges(t, dir, "add", "old.go")
	gitFileChanges(t, dir, "commit", "-m", "base")
	base := strings.TrimSpace(gitFileChanges(t, dir, "rev-parse", "HEAD"))
	gitFileChanges(t, dir, "mv", "old.go", "new.go")
	if err := os.WriteFile(filepath.Join(dir, "new.go"), []byte("one\nupdated\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitFileChanges(t, dir, "add", "new.go")
	gitFileChanges(t, dir, "commit", "-m", "rename")
	head := strings.TrimSpace(gitFileChanges(t, dir, "rev-parse", "HEAD"))

	changes, err := FileChanges(context.Background(), dir, base, head)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Status != projectanalysis.FileStatusRenamed || changes[0].OldPath != "old.go" || changes[0].NewPath != "new.go" {
		t.Fatalf("changes=%+v", changes)
	}
	if len(changes[0].Hunks) != 1 || len(changes[0].Hunks[0].Rows) != 4 {
		t.Fatalf("hunks=%+v", changes[0].Hunks)
	}
	if got := changes[0].Hunks[0].Rows[1]; got.Kind != projectanalysis.DiffRowRemoved || got.OldLine != 2 {
		t.Fatalf("removed row=%+v", got)
	}
	if got := changes[0].Hunks[0].Rows[2]; got.Kind != projectanalysis.DiffRowAdded || got.NewLine != 2 {
		t.Fatalf("added row=%+v", got)
	}
}

func TestFileChangesKeepsCopyAndSourceHunksSeparate(t *testing.T) {
	dir := t.TempDir()
	gitFileChanges(t, dir, "init", "-b", "main")
	gitFileChanges(t, dir, "config", "user.email", "test@example.com")
	gitFileChanges(t, dir, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "source.go"), []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitFileChanges(t, dir, "add", "source.go")
	gitFileChanges(t, dir, "commit", "-m", "base")
	base := strings.TrimSpace(gitFileChanges(t, dir, "rev-parse", "HEAD"))
	if err := os.WriteFile(filepath.Join(dir, "copy.go"), []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "source.go"), []byte("one\nupdated\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitFileChanges(t, dir, "add", "source.go", "copy.go")
	gitFileChanges(t, dir, "commit", "-m", "copy and edit source")
	head := strings.TrimSpace(gitFileChanges(t, dir, "rev-parse", "HEAD"))

	changes, err := FileChanges(context.Background(), dir, base, head)
	if err != nil {
		t.Fatal(err)
	}
	var copyChange, sourceChange *projectanalysis.FileChange
	for i := range changes {
		switch changes[i].Status {
		case projectanalysis.FileStatusCopied:
			copyChange = &changes[i]
		case projectanalysis.FileStatusModified:
			sourceChange = &changes[i]
		}
	}
	if copyChange == nil || sourceChange == nil {
		t.Fatalf("changes=%+v", changes)
	}
	if len(copyChange.Hunks) != 0 || len(copyChange.Added) != 0 {
		t.Fatalf("copy must not own source edit hunks: %+v", copyChange)
	}
	if len(sourceChange.Hunks) != 1 || len(sourceChange.Added) != 1 || sourceChange.Added[0] != (projectanalysis.LineRange{Start: 2, End: 2}) {
		t.Fatalf("source=%+v", sourceChange)
	}
}

func gitFileChanges(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is required to build the diff fixtures")
	}
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	// Run git without the developer's global and system configuration. A machine-level
	// core.hooksPath or commit template makes these fixtures fail for one engineer and pass for
	// another, which is worse than either outcome: the suite stops meaning the same thing
	// everywhere.
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestParseRawRename(t *testing.T) {
	raw := []byte(":100644 100644 aaaaaaa bbbbbbb R100\x00old.go\x00new.go\x00")
	changes, _, err := parseRawChanges(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Status != projectanalysis.FileStatusRenamed || changes[0].OldPath != "old.go" || changes[0].NewPath != "new.go" {
		t.Fatalf("changes=%+v", changes)
	}
}

// A repository chooses its file names, so the text of one file must never be recorded under the name of another.
func TestFileChangesKeepsTheTextOfAFileUnderItsOwnName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not allow these file names")
	}
	commit := func(t *testing.T, dir string, files map[string]string) string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() != ".git" {
				if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
					t.Fatal(err)
				}
			}
		}
		for name, text := range files {
			path, mode := filepath.Join(dir, strings.TrimSuffix(name, "*")), os.FileMode(0o600)
			if strings.HasSuffix(name, "*") {
				mode = 0o700
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), mode); err != nil {
				t.Fatal(err)
			}
		}
		gitFileChanges(t, dir, "add", "-A")
		gitFileChanges(t, dir, "-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "--no-gpg-sign", "-qm", "test: change")
		return strings.TrimSpace(gitFileChanges(t, dir, "rev-parse", "HEAD"))
	}
	code := "one\ntwo\nthree\nfour\nfive\n"
	env := "A=1\nB=2\nC=3\nD=4\nPASSWORD="
	// A name that ends with "*" is written without it, as an executable file.
	for _, tc := range []struct {
		name         string
		base, head   map[string]string
		path         string
		want         string
		wantModeOnly bool
	}{
		{"glob", map[string]string{"[.]env": code, ".env": env + "old\n"}, map[string]string{"[.]env*": code, ".env": env + "new\n"}, "[.]env", "", true},
		{"exclusion", map[string]string{":!x.go": code, ".env": env + "old\n"}, map[string]string{":!x.go*": code, ".env": env + "new\n"}, ":!x.go", "", true},
		{"folder that takes the name of a file", map[string]string{"a.go": code, "b.go/.env": env + "old\n"}, map[string]string{"b.go": code, "a.go/.env": env + "new\n"}, "b.go", "", false},
		{"folder that pairs better with another file", map[string]string{"a.go": code, "b.go/x": "p\nq\nr\ns\nt\n"}, map[string]string{"b.go": code + "six\n", "o.go": "p\nq\nr\ns\nt\nu\n"}, "b.go", "six", false},
		{"deleted file with a similar file below its name", map[string]string{"a.go": code + "six\n", "b.go": code}, map[string]string{"a.go/x.go": code}, "a.go", "one\ntwo\nthree\nfour\nfive\nsix", false},
		{"binary file in a folder of that name", map[string]string{"a.go": code, "b.go/z": "\x00\x01" + env}, map[string]string{"b.go": code + "six\n", "a.go/z": "\x00\x02" + env}, "b.go", "six", false},
		{"glob with its own change", map[string]string{"k8s/*.go": code, "k8s/a.go": "a\n"}, map[string]string{"k8s/*.go": code + "six\n", "k8s/a.go": "b\n"}, "k8s/*.go", "six", false},
		{"name that is no valid pattern", map[string]string{":(x)a.go": code}, map[string]string{":(x)a.go": code + "six\n"}, ":(x)a.go", "six", false},
		{"quoted name", map[string]string{"t\u1ec7p \"m\u1edbi\".go": code}, map[string]string{"t\u1ec7p \"m\u1edbi\".go": code + "six\n"}, "t\u1ec7p \"m\u1edbi\".go", "six", false},
		{"text that names a binary patch", map[string]string{"a.go": code}, map[string]string{"a.go": code + "Binary files a and b differ\n"}, "a.go", "Binary files a and b differ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			gitFileChanges(t, dir, "init", "-q")
			base := commit(t, dir, tc.base)
			head := commit(t, dir, tc.head)
			changes, err := FileChanges(context.Background(), dir, base, head)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, change := range changes {
				var changed []string
				for _, hunk := range change.Hunks {
					for _, row := range hunk.Rows {
						if row.Kind != projectanalysis.DiffRowContext {
							changed = append(changed, row.Text)
						}
						if strings.HasPrefix(row.Text, "PASSWORD=") && !strings.HasSuffix(change.NewPath, "/.env") && change.NewPath != ".env" {
							t.Errorf("%q holds the text of another file: %q", change.NewPath, row.Text)
						}
					}
				}
				if change.NewPath != tc.path && (change.NewPath != "" || change.OldPath != tc.path) {
					continue
				}
				found = true
				if got := strings.Join(changed, "\n"); got != tc.want || change.Binary || (change.Status == projectanalysis.FileStatusModeOnly) != tc.wantModeOnly {
					t.Errorf("text=%q status=%s binary=%v", got, change.Status, change.Binary)
				}
			}
			if !found {
				t.Errorf("no change for %q in %+v", tc.path, changes)
			}
		})
	}
}
