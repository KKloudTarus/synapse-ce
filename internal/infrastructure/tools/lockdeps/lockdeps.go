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
	"slices"
	"strings"
	"syscall"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	maxLockBytes  = 32 << 20 // for one file
	maxTotalBytes = ports.MaxDependencyBytes
	maxLockFiles  = 10_000
	maxEntries    = 500_000 // directory entries the walk visits
	maxLocalPaths = 10_000  // paths that are looked up in the tree
)

// Reader implements ports.PackageDependents.
type Reader struct{}

var _ ports.PackageDependents = Reader{}

// found collects what the lock files of one ecosystem say.
type found struct {
	name            func(string) string // normalizes a package name
	locked          map[string]bool     // by name and version
	depended        map[string]bool
	own             map[string]bool // the names of the Python packages whose source is in the tree
	programs        map[string][]string
	aliases         map[string][]string  // the packages that are installed under another name
	dir             string               // directory of the current lock or manifest
	crates          map[string][2]string // crate identity by manifest directory
	duplicateCrates map[[2]string]bool
	unplaced        []tomlPackage // the packages that Cargo.lock gives no source for
}

func (f *found) lock(name, version string) {
	f.locked[ports.LockedPackage(f.name(name), version)] = true
}

// program records a command that the package name installs. An empty command has an unknown name.
func (f *found) program(name, command string) {
	key := f.name(name)
	if !slices.Contains(f.programs[key], command) {
		f.programs[key] = append(f.programs[key], command)
	}
}

func (f *found) depend(name string) { f.depended[f.name(name)] = true }

// alias records that the package target is installed as name. A setting can name it that way.
func (f *found) alias(name, target string) {
	if name, target = f.name(name), f.name(target); name != target && target != "" {
		f.aliases[name] = append(f.aliases[name], target)
		f.program(target, name)
	}
}

// finish adds what is known only after the last file.
func (f *found) finish() map[[2]string]bool {
	var local map[[2]string]bool
	for _, p := range f.unplaced {
		key := [2]string{p.name, p.version}
		if f.crates[p.dir] == key && p.version != "" && !f.duplicateCrates[key] {
			if local == nil {
				local = map[[2]string]bool{}
			}
			local[key] = true
		} else {
			p.listedRequirements(f.depend) // a path outside the tree, or a submodule that is not checked out
		}
	}
	for name, targets := range f.aliases {
		if f.depended[name] {
			for _, target := range targets {
				f.depended[target] = true
			}
		}
	}
	return local
}

// lockFormat reads one lock file. local reports whether a path, relative to the directory of the lock file, leads to a
// package in the scanned tree. It returns false when the file cannot be read completely.
type lockFormat func(content []byte, local func(rel string) bool, out *found) bool

type ecosystem struct {
	name      func(string) string
	locks     map[string]lockFormat
	manifests []string // the names, or their ends, of the file that a package has in its directory
}

var ecosystems = map[string]ecosystem{
	"cargo":    {dashed, map[string]lockFormat{"Cargo.lock": readCargo, "Cargo.toml": readCrate}, []string{"Cargo.toml"}},
	"composer": {strings.ToLower, map[string]lockFormat{"composer.lock": readComposer}, []string{"composer.json"}},
	"gem":      {strings.ToLower, map[string]lockFormat{"Gemfile.lock": readGemfile, "gems.locked": readGemfile}, []string{".gemspec"}},
	"pypi":     {pythonName, map[string]lockFormat{"poetry.lock": readPoetry, "uv.lock": readUV, "pdm.lock": readPDM}, []string{"pyproject.toml", "setup.py", "setup.cfg"}},
	"npm": {strings.ToLower, map[string]lockFormat{
		"package-lock.json": readNPM, "npm-shrinkwrap.json": readNPM, "yarn.lock": readYarn, "pnpm-lock.yaml": readPnpm,
		"bun.lock": readBun, "bun.lockb": unreadable,
	}, []string{"package.json"}},
}

func unreadable([]byte, func(string) bool, *found) bool { return false }

// Dependents reads the lock files of the ecosystem purlType below dir. Dependencies of the project's own packages do not
// count, because their source is scanned.
func (Reader) Dependents(ctx context.Context, dir, purlType string, remaining *int64) (ports.DependentPackages, error) {
	packages, _, err := read(ctx, dir, purlType, remaining)
	return packages, err
}

// read returns also the names of the locked packages whose source is in the tree.
func read(ctx context.Context, dir, purlType string, remaining *int64) (packages ports.DependentPackages, own map[string]bool, err error) {
	eco, ok := ecosystems[purlType]
	if !ok || remaining == nil || *remaining < 0 {
		return ports.DependentPackages{}, nil, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ports.DependentPackages{}, nil, err
	}
	defer func() { _ = root.Close() }()
	out := &found{name: eco.name, locked: map[string]bool{}, depended: map[string]bool{}, own: map[string]bool{}, aliases: map[string][]string{}, programs: map[string][]string{}, crates: map[string][2]string{}}
	complete := true
	entries, files := 0, 0
	projects := map[string]bool{}
	places := localPaths{root: root, manifests: eco.manifests, known: map[string]bool{}}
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
			if p != "." && ownsbom.SkipDir(d.Name()) { // the SBOM takes no components from there
				return fs.SkipDir
			}
			return nil
		}
		dir := path.Dir(p)
		name := d.Name()
		if places.isManifest(name) || purlType == "gem" && (name == "Gemfile" || name == "gems.rb") ||
			purlType == "pypi" && name == "requirements.txt" {
			if _, seen := projects[dir]; !seen {
				projects[dir] = false
			}
		}
		read, ok := eco.locks[d.Name()]
		if !ok {
			return nil
		}
		if files++; files > maxLockFiles || !d.Type().IsRegular() {
			complete = false
			return nil
		}
		if d.Name() != "Cargo.toml" {
			projects[dir] = true
		}
		content, ok := readFile(root, p, min(maxLockBytes, *remaining))
		if *remaining -= int64(len(content)); !ok {
			complete = false
			return nil
		}
		out.dir = dir
		local := func(rel string) bool { return places.has(dir, rel) }
		if bytes.Contains(content, []byte("<<<<<<< ")) || !read(content, local, out) { // a merge conflict
			complete = false
		}
		return nil
	})
	if err != nil {
		return ports.DependentPackages{}, nil, err
	}
	// An independent project cannot borrow coverage from a sibling with the same versions.
	for dir, locked := range projects {
		if !locked && !places.known[dir] {
			complete = false
			break
		}
	}
	local := out.finish()
	return ports.DependentPackages{LocalCrates: local, Normalize: eco.name, Locked: out.locked, Depended: out.depended, Programs: out.programs, Complete: complete}, out.own, nil
}

// LockedNames returns the normalized names of the packages that the lock files of the ecosystem purlType below dir
// install, as far as these can be read. The packages of the project itself are not among them.
func LockedNames(ctx context.Context, dir, purlType string) map[string]bool {
	remaining := int64(maxTotalBytes)
	packages, own, err := read(ctx, dir, purlType, &remaining)
	if err != nil {
		return nil
	}
	names := make(map[string]bool, len(packages.Locked))
	for key := range packages.Locked {
		if at := strings.LastIndexByte(key, '@'); at > 0 && !own[key[:at]] {
			names[key[:at]] = true
		}
	}
	return names
}

// localPaths answers whether a path leads to a package whose source the import scans read.
type localPaths struct {
	root      *os.Root
	manifests []string
	known     map[string]bool
}

func (l localPaths) has(dir, rel string) bool {
	rel = strings.ReplaceAll(rel, `\`, "/")
	if rel == "" || path.IsAbs(rel) || strings.Contains(rel, ":") {
		return false
	}
	p := path.Join(dir, rel)
	for element := range strings.SplitSeq(p, "/") {
		if ownsbom.SkipDir(element) || element == "bower_components" || element == "jspm_packages" ||
			element == "eggs" || element == "site-packages" || element == "__pycache__" ||
			element == "target" || p != "." && strings.HasPrefix(element, ".") {
			return false
		}
	}
	found, ok := l.known[p]
	if !ok && len(l.known) < maxLocalPaths {
		found = l.hasManifest(p)
		l.known[p] = found
	}
	return found
}

func (l localPaths) isManifest(name string) bool {
	return slices.ContainsFunc(l.manifests, func(manifest string) bool {
		return name == manifest || strings.HasPrefix(manifest, ".") && strings.HasSuffix(name, manifest)
	})
}

// hasManifest reports whether a package lies in dir. The directory of a submodule that is not checked out is empty.
func (l localPaths) hasManifest(dir string) bool {
	f, err := l.root.OpenFile(dir, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	names, _ := f.Readdirnames(maxManifestEntries)
	return slices.ContainsFunc(names, func(name string) bool {
		if !l.isManifest(name) {
			return false
		}
		info, err := l.root.Lstat(path.Join(dir, name))
		return err == nil && info.Mode().IsRegular()
	})
}

// maxManifestEntries bounds the entries of one directory in which a manifest is searched.
const maxManifestEntries = 10_000

func readFile(root *os.Root, p string, limit int64) ([]byte, bool) {
	f, err := root.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	content, err := io.ReadAll(io.LimitReader(f, limit+1))
	return content, err == nil && int64(len(content)) <= limit
}

func dashed(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

// pythonName follows PEP 503.
func pythonName(name string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '-' || r == '_' || r == '.' }), "-")
}
