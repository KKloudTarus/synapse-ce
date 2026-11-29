package acquire

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Bun writes two lockfiles. bun.lock is text, and the owned Bun parser reads it. bun.lockb is the binary
// format Bun wrote before 1.2, and nothing but Bun can read it. The workspace inspection has to count the
// first as a resolving lockfile, and report the second, when no bun.lock stands beside it, as an ecosystem
// the scan could not resolve, so the result says why it is incomplete instead of saying nothing.
func TestInspectWorkspaceBunLockfiles(t *testing.T) {
	binary := "#!/usr/bin/env bun\nbun-lockfile-format-v0\n\x00\x01\x02\x03"
	tests := []struct {
		name           string
		files          map[string]string
		wantLockfile   bool
		wantUnresolved bool
	}{
		{
			name:         "text lockfile is a resolving lockfile",
			files:        map[string]string{"package.json": "{}", "bun.lock": "{}"},
			wantLockfile: true,
		},
		{
			name:           "binary lockfile alone is unresolved",
			files:          map[string]string{"package.json": "{}", "bun.lockb": binary},
			wantUnresolved: true,
		},
		{
			// Bun 1.2 reads bun.lock first, and `bun install --save-text-lockfile` leaves the old binary
			// file in place, so both side by side is a migrated project whose text lockfile is the truth.
			name:         "binary lockfile beside a text one is covered",
			files:        map[string]string{"package.json": "{}", "bun.lock": "{}", "bun.lockb": binary},
			wantLockfile: true,
		},
		{
			// A lockfile covers its own directory, so a text lockfile at the root says nothing about a
			// package that still has only the binary one.
			name: "a text lockfile elsewhere does not cover a binary one",
			files: map[string]string{
				"package.json": "{}", "bun.lock": "{}",
				filepath.Join("web", "package.json"): "{}", filepath.Join("web", "bun.lockb"): binary,
			},
			wantLockfile:   true,
			wantUnresolved: true,
		},
		{
			// The owned producer never reads a lockfile inside an installed package, so it cannot make a
			// project with no lockfile of its own look locked.
			name: "a text lockfile under node_modules is not counted",
			files: map[string]string{
				"package.json": "{}",
				filepath.Join("node_modules", "x", "package.json"): "{}", filepath.Join("node_modules", "x", "bun.lock"): "{}",
			},
		},
		{
			// A published tarball can carry a bun.lockb. Nothing the user runs can clear it, and the scan
			// never reads it.
			name: "a binary lockfile under node_modules is not flagged",
			files: map[string]string{
				"package.json": "{}", "bun.lock": "{}",
				filepath.Join("node_modules", "somepkg", "package.json"): "{}", filepath.Join("node_modules", "somepkg", "bun.lockb"): binary,
			},
			wantLockfile: true,
		},
		{
			name: "a member's leftover binary lockfile is covered by the workspace root (array form)",
			files: map[string]string{
				"package.json": `{"name":"root","workspaces":["packages/*"]}`, "bun.lock": "{}",
				filepath.Join("packages", "a", "package.json"): "{}", filepath.Join("packages", "a", "bun.lockb"): binary,
			},
			wantLockfile: true,
		},
		{
			name: "a member's leftover binary lockfile is covered by the workspace root (packages form)",
			files: map[string]string{
				"package.json": `{"name":"root","workspaces":{"packages":["./packages/*"]}}`, "bun.lock": "{}",
				filepath.Join("packages", "a", "package.json"): "{}", filepath.Join("packages", "a", "bun.lockb"): binary,
			},
			wantLockfile: true,
		},
		{
			name: "a nested member is covered by a recursive workspace glob",
			files: map[string]string{
				"package.json": `{"name":"root","workspaces":["apps/**"]}`, "bun.lock": "{}",
				filepath.Join("apps", "web", "ui", "package.json"): "{}", filepath.Join("apps", "web", "ui", "bun.lockb"): binary,
			},
			wantLockfile: true,
		},
		{
			name: "a package the workspace globs do not list stays unresolved",
			files: map[string]string{
				"package.json": `{"name":"root","workspaces":["packages/*"]}`, "bun.lock": "{}",
				filepath.Join("tools", "x", "package.json"): "{}", filepath.Join("tools", "x", "bun.lockb"): binary,
			},
			wantLockfile:   true,
			wantUnresolved: true,
		},
		{
			// The globs match, but the workspace root has no text lockfile to cover the member with.
			name: "a workspace root without bun.lock covers no member",
			files: map[string]string{
				"package.json": `{"name":"root","workspaces":["packages/*"]}`, "bun.lockb": binary,
				filepath.Join("packages", "a", "package.json"): "{}", filepath.Join("packages", "a", "bun.lockb"): binary,
			},
			wantUnresolved: true,
		},
		{
			// A bun.lock in a non-workspace ancestor says nothing about a package below it.
			name: "an ancestor bun.lock with no workspaces covers nothing below it",
			files: map[string]string{
				"package.json": `{"name":"root"}`, "bun.lock": "{}",
				filepath.Join("packages", "a", "package.json"): "{}", filepath.Join("packages", "a", "bun.lockb"): binary,
			},
			wantLockfile:   true,
			wantUnresolved: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			lockfiles, _, unresolved, err := inspectWorkspace(dir, 0)
			if err != nil {
				t.Fatalf("inspectWorkspace: %v", err)
			}
			if got := slices.Contains(lockfiles, "bun.lock"); got != tt.wantLockfile {
				t.Errorf("lockfiles = %v, bun.lock counted = %v, want %v", lockfiles, got, tt.wantLockfile)
			}
			if slices.Contains(lockfiles, "bun.lockb") {
				t.Errorf("lockfiles = %v: bun.lockb is never read, so it must never count as a resolving lockfile", lockfiles)
			}
			if got := slices.Contains(unresolved, "bun"); got != tt.wantUnresolved {
				t.Errorf("unresolved ecosystems = %v, bun reported = %v, want %v", unresolved, got, tt.wantUnresolved)
			}
		})
	}
}
