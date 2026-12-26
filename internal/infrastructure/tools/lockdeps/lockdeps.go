// Package lockdeps reads from lock files which packages other packages depend on. It matches by name and takes every
// kind of dependency, because its answer only decides whether the absence of an import proves anything. It reads bytes
// and runs nothing.
package lockdeps

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	maxLockBytes = 32 << 20
	maxLockFiles = 1000
	maxEntries   = 500_000 // directory entries the walk visits
)

// Reader implements ports.PackageDependents.
type Reader struct{}

var _ ports.PackageDependents = Reader{}

// found collects what the lock files of one ecosystem say.
type found struct {
	name     func(string) string // normalizes a package name
	locked   map[string]bool
	depended map[string]bool
}

func (f *found) lock(name string) { f.locked[f.name(name)] = true }

func (f *found) depend(name string) { f.depended[f.name(name)] = true }

// lockFormat reads one lock file. local reports whether a path, relative to the directory of the lock file, lies in the
// scanned tree. It returns false when the file cannot be read completely.
type lockFormat func(content []byte, local func(rel string) bool, out *found) bool

type ecosystem struct {
	name  func(string) string
	locks map[string]lockFormat
}

var ecosystems = map[string]ecosystem{
	"cargo":    {dashed, map[string]lockFormat{"Cargo.lock": readCargo}},
	"composer": {strings.ToLower, map[string]lockFormat{"composer.lock": readComposer}},
	"gem":      {strings.ToLower, map[string]lockFormat{"Gemfile.lock": readGemfile, "gems.locked": readGemfile}},
	"pypi":     {pythonName, map[string]lockFormat{"poetry.lock": readPoetry, "uv.lock": readUV, "pdm.lock": readPDM}},
	"npm": {strings.ToLower, map[string]lockFormat{
		"package-lock.json": readNPM, "npm-shrinkwrap.json": readNPM, "yarn.lock": readYarn, "pnpm-lock.yaml": readPnpm,
		"bun.lock": readBun, "bun.lockb": unreadable,
	}},
}

func unreadable([]byte, func(string) bool, *found) bool { return false }

// Dependents reads the lock files of the ecosystem purlType below dir. Dependencies of the project's own packages do not
// count, because their source is scanned.
func (Reader) Dependents(ctx context.Context, dir, purlType string) (ports.DependentPackages, error) {
	eco, ok := ecosystems[purlType]
	if !ok {
		return ports.DependentPackages{}, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ports.DependentPackages{}, err
	}
	defer func() { _ = root.Close() }()
	out := &found{name: eco.name, locked: map[string]bool{}, depended: map[string]bool{}}
	complete := true
	entries, files := 0, 0
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			complete = false // a lock file can be there
			return fs.SkipDir
		}
		if entries++; entries > maxEntries {
			complete = false
			return fs.SkipAll
		}
		if d.IsDir() {
			if name := d.Name(); p != "." && (name == "node_modules" || name == "vendor" || strings.HasPrefix(name, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		read, ok := eco.locks[d.Name()]
		if !ok {
			return nil
		}
		content, ok := readFile(root, p)
		if files++; files > maxLockFiles || !ok {
			complete = false
			return nil
		}
		local := func(rel string) bool { return isLocal(root, path.Dir(p), rel) }
		if bytes.Contains(content, []byte("<<<<<<< ")) || !read(content, local, out) { // a merge conflict
			complete = false
		}
		return nil
	})
	if err != nil {
		return ports.DependentPackages{}, err
	}
	return ports.DependentPackages{Normalize: eco.name, Locked: out.locked, Depended: out.depended, Complete: complete}, nil
}

// isLocal reports whether rel leads from dir to a directory in the tree that the import scans read.
func isLocal(root *os.Root, dir, rel string) bool {
	rel = strings.ReplaceAll(rel, `\`, "/")
	if rel == "" || path.IsAbs(rel) || strings.Contains(rel, ":") {
		return false
	}
	p := path.Join(dir, rel)
	for element := range strings.SplitSeq(p, "/") {
		if element == "node_modules" || element == "vendor" || element == "target" || p != "." && strings.HasPrefix(element, ".") {
			return false
		}
	}
	info, err := root.Stat(p)
	return err == nil && info.IsDir()
}

func readFile(root *os.Root, p string) ([]byte, bool) {
	f, err := root.Open(p)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	content, err := io.ReadAll(io.LimitReader(f, maxLockBytes+1))
	return content, err == nil && len(content) <= maxLockBytes
}

func dashed(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

// pythonName follows PEP 503.
func pythonName(name string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '-' || r == '_' || r == '.' }), "-")
}
