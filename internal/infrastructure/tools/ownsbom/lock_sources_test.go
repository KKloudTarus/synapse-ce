package ownsbom

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

const (
	lockSourceRemote = "https://lock-user:lock-secret@git.example.com/needed.git?ticket=lock-query"
	lockSourceRef    = "1111111111111111111111111111111111111111"
)

// generateLockSource scans a tree with app/<lock>, app/engine, app/vendor/engine and shared.
func generateLockSource(t *testing.T, lock, content string) *sbom.SBOM {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"app/engine", "app/vendor/engine", "shared"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(root, "app", "archive.whl.txt"), "")
	mustWrite(t, filepath.Join(root, "app", lock), content)
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func checkLockSource(t *testing.T, doc *sbom.SBOM, component, warning string, missing bool) {
	t.Helper()
	if len(doc.Components) != 1 || doc.Components[0].PURL != component {
		t.Errorf("components %+v, want only %s", doc.Components, component)
	}
	var want []string
	if warning != "" {
		want = []string{warning}
	}
	if doc.UnresolvedRequiredSelection != missing || !slices.Equal(doc.Warnings, want) {
		t.Errorf("flag=%v warnings=%q, want %v and %q", doc.UnresolvedRequiredSelection, doc.Warnings, missing, want)
	}
	for _, warning := range doc.Warnings {
		for _, part := range []string{"lock-user", "lock-secret", "lock-query", "example.com", lockSourceRef} {
			if strings.Contains(warning, part) {
				t.Errorf("a warning contains the locator part %q", part)
			}
		}
	}
}

func TestGemfileLockSources(t *testing.T) {
	const unread = "Gemfile.lock requires needed from a path that this scan does not read, which the inventory does not list"
	const local = "Gemfile.lock takes these packages from folders of the scanned project, which the inventory does not list: needed"
	for _, tc := range []struct {
		name, section, warning string
		missing                bool
	}{
		{"git", "GIT\n  remote: " + lockSourceRemote + "\n  revision: " + lockSourceRef + "\n  branch: main\n  specs:\n    needed (0.1.0)\n      rack (>= 3)\n",
			"Gemfile.lock requires needed from a git source, which the inventory does not list", true},
		{"git with a name that is not a gem name", "GIT\n  remote: " + lockSourceRemote + "\n  specs:\n    " + lockSourceRemote + " (0.1.0)\n",
			"Gemfile.lock requires a package from a git source, which the inventory does not list", true},
		{"plugin source", "PLUGIN SOURCE\n  remote: " + lockSourceRemote + "\n  type: other\n  specs:\n    needed (0.1.0)\n",
			"Gemfile.lock requires needed from a source other than a gem server, which the inventory does not list", true},
		{"git without specs", "GIT\n  remote: " + lockSourceRemote + "\n  specs:\n", "", false},
		{"project itself", "PATH\n  remote: .\n  specs:\n    needed (0.1.0)\n      rack (>= 3)\n    needed-extra (0.1.0)\n", "", false},
		{"scanned folder", "PATH\n  remote: engine\n  specs:\n    needed (0.1.0)\n", local, false},
		{"scanned folder beside the lock's", "PATH\n  remote: ../shared\n  specs:\n    needed (0.1.0)\n", local, false},
		{"skipped folder", "PATH\n  remote: vendor/engine\n  specs:\n    needed (0.1.0)\n", unread, true},
		{"folder that is not there", "PATH\n  remote: absent\n  specs:\n    needed (0.1.0)\n", unread, true},
		{"folder outside the scan", "PATH\n  remote: ../../elsewhere\n  specs:\n    needed (0.1.0)\n", unread, true},
		{"absolute folder", "PATH\n  remote: /\n  specs:\n    needed (0.1.0)\n", unread, true},
		{"path without a remote", "PATH\n  remote: .\n  specs:\n    project (0.1.0)\n\nPATH\n  specs:\n    needed (0.1.0)\n", unread, true},
	} {
		for _, eol := range []string{"\n", "\r\n"} {
			t.Run(tc.name, func(t *testing.T) {
				lock := tc.section + "\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.8)\n\nDEPENDENCIES\n  needed!\n  rack\n"
				checkLockSource(t, generateLockSource(t, "Gemfile.lock", strings.ReplaceAll(lock, "\n", eol)), "pkg:gem/rack@3.0.8", tc.warning, tc.missing)
			})
		}
	}
}

func TestPipfileLockSources(t *testing.T) {
	const unread = "Pipfile.lock requires needed from a path that this scan does not read, which the inventory does not list"
	const local = "Pipfile.lock takes these packages from folders of the scanned project, which the inventory does not list: needed"
	const git = "Pipfile.lock requires needed from a git source, which the inventory does not list"
	const archive = "Pipfile.lock requires needed from an archive URL, which the inventory does not list"
	for _, tc := range []struct {
		name, entry, warning string
		missing              bool
	}{
		{"git", `"needed": {"git": "` + lockSourceRemote + `", "ref": "` + lockSourceRef + `"}`, git, true},
		{"git with a version", `"needed": {"git": "` + lockSourceRemote + `", "version": "==0.1.0"}`, git, true},
		{"editable git", `"needed": {"editable": true, "git": "` + lockSourceRemote + `", "path": "."}`, git, true},
		{"mercurial", `"needed": {"hg": "` + lockSourceRemote + `"}`, "Pipfile.lock requires needed from a version control source, which the inventory does not list", true},
		{"git with a key that is not a name", `"` + lockSourceRemote + `": {"git": "` + lockSourceRemote + `"}`,
			"Pipfile.lock requires a package from a git source, which the inventory does not list", true},
		{"archive URL", `"needed": {"file": "` + lockSourceRemote + `", "version": "==0.1.0"}`, archive, true},
		{"archive URL as a path", `"needed": {"path": "` + lockSourceRemote + `"}`, archive, true},
		{"project itself", `"needed": {"editable": true, "path": "."}, "e1839a8": {"path": "./", "version": "==0.1.0"}`, "", false},
		{"project itself as a file", `"needed": {"file": "."}`, "", false},
		{"scanned folder", `"needed": {"editable": true, "path": "./engine"}`, local, false},
		{"local archive", `"needed": {"path": "archive.whl.txt"}`, unread, true},
		{"skipped folder", `"needed": {"path": "vendor/engine"}`, unread, true},
		{"folder outside the scan", `"needed": {"path": "../../elsewhere"}`, unread, true},
		{"path that is not text", `"needed": {"path": 1}`, unread, true},
		{"null source", `"needed": {"git": null, "path": null, "version": "*"}`, "", false},
	} {
		for _, category := range []string{"default", "develop", "docs"} {
			t.Run(tc.name+" in "+category, func(t *testing.T) {
				lock := `{"_meta": {}, "` + category + `": {"requests": {"version": "==2.31.0"}, ` + tc.entry + `}}`
				checkLockSource(t, generateLockSource(t, "Pipfile.lock", lock), "pkg:pypi/requests@2.31.0", tc.warning, tc.missing)
			})
		}
	}
}
