package acquire

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The completeness walk ignores what the owned producer never reads. Before, a yarn.lock inside an installed
// package made a project with no lockfile of its own count as locked, and a package.json there marked a
// third-party package as a first-party module.
func TestInspectWorkspaceIgnoresPrunedDirectories(t *testing.T) {
	tests := []struct {
		name          string
		files         map[string]string
		wantLockfiles []string
		wantModules   []string
	}{
		{
			name: "lockfiles and manifests under node_modules, vendor and .git are ignored",
			files: map[string]string{
				"package.json": `{"name":"app"}`,
				filepath.Join("node_modules", "lodash", "package.json"): `{"name":"lodash"}`,
				filepath.Join("node_modules", "lodash", "yarn.lock"):    "",
				filepath.Join("vendor", "dep", "go.sum"):                "",
				filepath.Join(".git", "x", "Cargo.lock"):                "",
			},
			wantLockfiles: []string{},
			wantModules:   []string{"app"},
		},
		{
			name: "the same files outside a pruned directory count",
			files: map[string]string{
				"package.json": `{"name":"app"}`,
				filepath.Join("lib", "x", "package.json"): `{"name":"x"}`,
				filepath.Join("lib", "x", "yarn.lock"):    "",
			},
			wantLockfiles: []string{"yarn.lock"},
			wantModules:   []string{"app", "x"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTree(t, dir, tt.files)
			lockfiles, modules, _, err := inspectWorkspace(dir, 0)
			if err != nil {
				t.Fatalf("inspectWorkspace: %v", err)
			}
			if !slices.Equal(lockfiles, tt.wantLockfiles) {
				t.Errorf("lockfiles = %v, want %v", lockfiles, tt.wantLockfiles)
			}
			if !slices.Equal(modules, tt.wantModules) {
				t.Errorf("local modules = %v, want %v", modules, tt.wantModules)
			}
		})
	}
}

// A pruned directory still counts toward the workspace size cap, because the other engines read the whole
// tree.
func TestInspectWorkspaceCapCountsPrunedDirectories(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{filepath.Join("node_modules", "big", "index.js"): strings.Repeat("x", 64)})
	if _, _, _, err := inspectWorkspace(dir, 32); err == nil {
		t.Fatal("inspectWorkspace accepted a tree over the cap because the bytes sat under node_modules")
	}
}

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
