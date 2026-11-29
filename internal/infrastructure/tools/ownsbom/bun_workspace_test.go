package ownsbom

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspacesMatch(t *testing.T) {
	tests := []struct {
		name   string
		globs  []string
		member string
		want   bool
	}{
		{"single-level glob", []string{"packages/*"}, "packages/a", true},
		{"single-level glob does not reach deeper", []string{"packages/*"}, "packages/a/b", false},
		{"leading ./ and trailing / are ignored", []string{"./packages/*/"}, "packages/a", true},
		{"literal member", []string{"web"}, "web", true},
		{"recursive glob reaches any depth", []string{"apps/**"}, "apps/web/ui", true},
		{"recursive glob needs a segment below it", []string{"apps/**"}, "apps", false},
		{"other directory", []string{"packages/*"}, "tools/x", false},
		{"negated glob never matches", []string{"!packages/a"}, "packages/a", false},
		{"malformed glob never matches", []string{"packages/["}, "packages/[", false},
		{"no globs", nil, "packages/a", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := workspacesMatch(tt.globs, tt.member); got != tt.want {
				t.Errorf("workspacesMatch(%q, %q) = %v, want %v", tt.globs, tt.member, got, tt.want)
			}
		})
	}
}

func TestBunBinaryLockfileCovered(t *testing.T) {
	tests := []struct {
		name     string
		rootJSON string
		textDirs []string // relative to root; "." is the root
		member   string
		want     bool
	}{
		{"bun.lock beside it", `{}`, []string{"packages/a"}, "packages/a", true},
		{"workspace root lists it (array)", `{"workspaces":["packages/*"]}`, []string{"."}, "packages/a", true},
		{"workspace root lists it (packages object)", `{"workspaces":{"packages":["packages/*"]}}`, []string{"."}, "packages/a", true},
		{"workspace root does not list it", `{"workspaces":["packages/*"]}`, []string{"."}, "tools/x", false},
		{"workspace root has no bun.lock", `{"workspaces":["packages/*"]}`, nil, "packages/a", false},
		{"ancestor is no workspace root", `{"name":"root"}`, []string{"."}, "packages/a", false},
		{"workspaces of another type", `{"workspaces":"packages/*"}`, []string{"."}, "packages/a", false},
		{"the root itself without bun.lock", `{"workspaces":["*"]}`, nil, ".", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(tt.rootJSON), 0o644); err != nil {
				t.Fatal(err)
			}
			text := map[string]bool{}
			for _, d := range tt.textDirs {
				text[filepath.Join(root, filepath.FromSlash(d))] = true
			}
			got := BunBinaryLockfileCovered(root, filepath.Join(root, filepath.FromSlash(tt.member)), func(d string) bool { return text[d] })
			if got != tt.want {
				t.Errorf("covered = %v, want %v", got, tt.want)
			}
		})
	}
}

// A directory outside the root is never covered, whatever the callback says about its ancestors.
func TestBunBinaryLockfileCoveredStaysUnderRoot(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Dir(root)
	if BunBinaryLockfileCovered(filepath.Join(root, "sub"), filepath.Join(outside, "x"), func(d string) bool { return d == outside }) {
		t.Fatal("a directory outside the root was treated as covered")
	}
}

func TestSkipDirMatchesTheRegistryPrunedSet(t *testing.T) {
	for _, name := range []string{".git", "node_modules", "vendor", ".idea", ".vscode", ".hg", ".svn"} {
		if !SkipDir(name) {
			t.Errorf("SkipDir(%q) = false", name)
		}
	}
	for _, name := range []string{"packages", "src", "web"} {
		if SkipDir(name) {
			t.Errorf("SkipDir(%q) = true", name)
		}
	}
}
