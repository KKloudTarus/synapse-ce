package srcimports

import (
	"context"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// maxLockBytes bounds composer.lock, which holds the metadata of every installed package.
const maxLockBytes = 32 << 20

// maxLocksBytes bounds all composer.lock files of a scan together.
const maxLocksBytes = 128 << 20

// phpPossiblePackages returns the packages that source can use although no import carries their name, by the autoload
// rules in the lock files. The keys of psr-4 and psr-0 are namespaces, and named has the parts of the namespaces that
// source names. all is true when a lock file does not tell, or when there is none.
func phpPossiblePackages(ctx context.Context, dir string, locks []string, named map[string]bool) (names []string, all bool) {
	missing, _ := DirectDependencies(ctx, dir, "composer")
	remaining := int64(maxLocksBytes)
	for _, file := range locks {
		content, ok := readBoundedFile(ctx, dir, file, min(maxLockBytes, remaining))
		if !ok || ctx.Err() != nil {
			return nil, true
		}
		remaining -= int64(len(content))
		type entry struct {
			Name     string
			Autoload json.RawMessage
		}
		var lock struct {
			Packages    []entry `json:"packages"`
			PackagesDev []entry `json:"packages-dev"`
		}
		if json.Unmarshal(content, &lock) != nil {
			return nil, true
		}
		for _, p := range append(lock.Packages, lock.PackagesDev...) {
			if file == "composer.lock" {
				delete(missing, strings.ToLower(p.Name))
			}
			if phpMayUse(p.Autoload, named) {
				names = append(names, p.Name)
			}
		}
	}
	// A nested project cannot supply missing ownership data for the root manifest.
	for name := range missing {
		if strings.Contains(name, "/") {
			names = append(names, name)
		}
	}
	return names, len(locks) == 0
}

func phpMayUse(autoload json.RawMessage, named map[string]bool) bool {
	var rules map[string]json.RawMessage
	if json.Unmarshal(autoload, &rules) != nil || rules["classmap"] != nil || rules["files"] != nil {
		return true // the names of its classes are not in the lock file
	}
	namespaces := 0
	for _, standard := range []string{"psr-4", "psr-0"} {
		if rules[standard] == nil {
			continue
		}
		var roots map[string]json.RawMessage
		if json.Unmarshal(rules[standard], &roots) != nil {
			return true
		}
		for namespace := range roots {
			root, _, ok := strings.Cut(strings.TrimPrefix(namespace, `\`), `\`)
			// A key without a separator is the start of a class name, such as Twig_, or empty for any class.
			if !ok || named[strings.ToLower(root)] {
				return true
			}
			namespaces++
		}
	}
	return namespaces == 0
}

// rustCrate is what a Cargo.toml tells about the names of its dependencies.
type rustCrate struct {
	names   map[string]bool // names of crates in source, by the keys of the dependencies
	build   map[string]bool // the same for the build script
	own     map[string]bool // the package and its library
	library bool            // the manifest has a library. One at the default place can do without.
	keys    []string        // the dependencies
	renamed []string        // packages that a dependency has another name for
}

var (
	cargoTableRE   = regexp.MustCompile(`^\[+\s*([^\]]*?)\s*\]+`)
	cargoRenameRE  = regexp.MustCompile(`\bpackage["']?\s*=\s*["']([^"']+)["']`)
	cargoNameRE    = regexp.MustCompile(`^name\s*=\s*["']([^"']+)["']`)
	rustCrateNames = strings.NewReplacer("-", "_", `"`, "", "'", "")
)

// readRustCrate reads a manifest without comments.
func readRustCrate(manifest string) rustCrate {
	c := rustCrate{names: map[string]bool{}, build: map[string]bool{}, own: map[string]bool{}}
	table, text := "", ""
	add := func(table, key string) {
		key = strings.ToLower(strings.Trim(strings.TrimSpace(key), `"'`))
		c.keys = append(c.keys, key)
		switch name := rustCrateNames.Replace(key); {
		case strings.HasPrefix(table, "target."):
			// No build target is established for the scanned sources.
			return
		case strings.Contains(table, "build-dependencies") || strings.Contains(table, "build_dependencies"):
			c.build[name] = true
		case !strings.HasPrefix(table, "workspace"): // a member names what it takes from there
			c.names[name] = true
		}
	}
	for line := range strings.Lines(manifest) {
		line = strings.TrimSpace(line)
		if text != "" { // in a string of more lines
			if strings.Contains(line, text) {
				text = ""
			}
			continue
		}
		for _, quotes := range []string{`"""`, "'''"} {
			if strings.Count(line, quotes)%2 == 1 {
				text = quotes
			}
		}
		if m := cargoTableRE.FindStringSubmatch(line); m != nil {
			table = m[1]
			c.library = c.library || table == "lib"
			if at := strings.LastIndex(table, "dependencies."); at >= 0 {
				add(table, table[at+len("dependencies."):])
			}
			continue
		}
		dependencies := strings.HasSuffix(table, "dependencies")
		if key, _, ok := strings.Cut(line, "="); ok && dependencies {
			key, _, _ = strings.Cut(key, ".") // serde.workspace = true
			add(table, key)
		}
		if dependencies || strings.Contains(table, "dependencies.") {
			for _, m := range cargoRenameRE.FindAllStringSubmatch(line, -1) {
				c.renamed = append(c.renamed, strings.ToLower(m[1]))
			}
		} else if m := cargoNameRE.FindStringSubmatch(line); m != nil && (table == "package" || table == "lib") {
			c.own[rustCrateNames.Replace(strings.ToLower(m[1]))] = true
		}
	}
	return c
}

// rustBuiltin are the names that belong to no dependency: libraries of the language, tools and primitive types.
var rustBuiltin = words(`crate self super std core alloc proc_macro test
	rustfmt clippy rustdoc diagnostic miri rust_analyzer
	bool char str u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f16 f32 f64 f128`)

// rustOwners collects over all files what tells to which package an import belongs.
type rustOwners struct {
	unknown   map[string]map[string]bool // rustNames.unknown by the directory of the file, or by the path of a build.rs
	libraries map[string]bool            // the directories with a src/lib.rs
}

func newRustOwners() *rustOwners {
	return &rustOwners{unknown: map[string]map[string]bool{}, libraries: map[string]bool{}}
}

func (o *rustOwners) add(file string, names rustNames) {
	in := path.Dir(file)
	// Even files in the same package can belong to separate binary targets.
	modules := make(map[string]bool, len(names.modules))
	for _, module := range names.modules {
		modules[module] = true
	}
	if path.Base(file) == "lib.rs" && path.Base(in) == "src" {
		o.libraries[path.Dir(in)] = true
	}
	if path.Base(file) == "build.rs" {
		in = file
	}
	for name, module := range names.unknown {
		if module && modules[name] {
			continue
		}
		if o.unknown[in] == nil {
			o.unknown[in] = map[string]bool{}
		}
		name = strings.ToLower(name)
		o.unknown[in][strings.Clone(name)] = true
	}
}

// packages returns the dependencies that source can use although no import carries their name. A library can have
// another name than its package, and Cargo.lock does not hold it. So an import that no dependency of its crate explains
// can belong to each of them.
func (o *rustOwners) packages(crates map[string]rustCrate) (names []string, all bool) {
	for _, crate := range crates {
		names = append(names, crate.renamed...)
	}
	added := map[string]bool{}
	for in, imports := range o.unknown {
		dir := in
		crate, ok := crates[dir]
		for !ok && dir != "." {
			dir = path.Dir(dir)
			crate, ok = crates[dir]
		}
		if !ok {
			return nil, true
		}
		if added[dir] {
			continue
		}
		declared := crate.names
		if in == path.Join(dir, "build.rs") {
			declared = crate.build
		}
		library := crate.library || o.libraries[dir]
		for name := range imports {
			if !declared[name] && !(library && crate.own[name]) {
				names = append(names, crate.keys...)
				added[dir] = true
				break
			}
		}
	}
	return names, false
}
