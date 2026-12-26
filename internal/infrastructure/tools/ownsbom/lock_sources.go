package ownsbom

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// lockSources reports the packages that a lock takes from somewhere other than its package registry. They are
// never components, because a package URL would name the registry package with the same name.
type lockSources struct {
	notes *producerNotes
	in    ParseInput
	lock  string
	local []string
}

func newLockSources(ctx context.Context, in ParseInput, lock string) *lockSources {
	return &lockSources{notes: producerNotesFrom(ctx), in: in, lock: lock}
}

// lockPackageName matches a name that a note can quote. A lock key can hold a URL with credentials instead.
var lockPackageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// missing records a required package. The note never carries the locator, which can hold credentials.
func (s *lockSources) missing(name, source string) {
	if !lockPackageName.MatchString(name) {
		name = "a package"
	}
	s.notes.missingPackage(s.lock, name, source)
}

// path records a package from a local path. The lock's own directory is the project itself. Another folder
// that this scan reads is first-party code, so its package is named without lowering the coverage.
func (s *lockSources) path(name, target string) {
	switch {
	case target != "" && filepath.Clean(target) == ".":
	case s.scanned(target) && lockPackageName.MatchString(name):
		s.local = append(s.local, name)
	default:
		s.missing(name, "a path that this scan does not read")
	}
}

// done adds one note for all packages from scanned folders.
func (s *lockSources) done() {
	if len(s.local) > 0 {
		slices.Sort(s.local)
		s.notes.add(s.lock + " takes these packages from folders of the scanned project, which the inventory does not list: " + strings.Join(slices.Compact(s.local), ", "))
	}
}

// scanned reports whether target, relative to the lock, is a folder below the scan root that the scan does
// not skip. The path comes from the lock, so os.Root keeps the lookup inside the scan root.
func (s *lockSources) scanned(target string) bool {
	if target == "" || filepath.IsAbs(target) || s.in.Dir == "" || s.in.Root == "" {
		return false
	}
	rel, err := filepath.Rel(s.in.Root, filepath.Join(s.in.Dir, filepath.FromSlash(target)))
	if err != nil || !filepath.IsLocal(rel) || slices.ContainsFunc(strings.Split(filepath.ToSlash(rel), "/"), SkipDir) {
		return false
	}
	root, err := os.OpenRoot(s.in.Root)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(rel)
	return err == nil && info.IsDir()
}
