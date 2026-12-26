// Package pyimports is a SOURCE-ONLY Python import scanner: it reads a target's first-party .py files and
// extracts the top-level modules they import, plus whether the code uses dynamic imports. It never compiles
// or executes the target (unlike the sandboxed go/ssa call-graph builder), so — like the pure-Go lockfile
// parsers — it runs in-process. It is the evidence source for Tier-1 Python import-reachability
// (dead-dependency detection): a declared PyPI package that first-party code never imports is not reachable.
//
// SAFETY BIAS: a missed import would wrongly conclude "not imported" (which can suppress a real vuln via
// OpenVEX), so the scanner ERRS TOWARD OVER-COUNTING imports — an occasional false import only yields a
// (safe) "reachable". Dynamic imports (importlib/__import__) are reported so the analyzer can refuse a
// not-reachable conclusion entirely. The walk is bounded and skips vendored/virtualenv trees so installed
// third-party source never pollutes the first-party import set.
package pyimports

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Scanner implements ports.PyImportScanner.
type Scanner struct {
	maxFiles   int
	maxFileLen int64
}

var _ ports.PyImportScanner = (*Scanner)(nil)

// New returns a scanner with bounded limits (a hostile/huge tree cannot exhaust memory or time).
func New() *Scanner { return &Scanner{maxFiles: 20000, maxFileLen: 1 << 20} }

// skipDir names directory trees that hold installed packages, caches or version control data wherever they are.
// Scanning them would pollute the first-party import set (masking a dead dependency) and waste the budget.
var skipDir = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "__pycache__": true,
	"site-packages": true, ".tox": true, ".nox": true, ".aws-sam": true, ".cache": true,
	".mypy_cache": true, ".pytest_cache": true, ".hypothesis": true, ".eggs": true,
}

// interpreterLibRE names the directory of an interpreter's standard library: lib/python3.12, or Lib on Windows.
var interpreterLibRE = regexp.MustCompile(`^(?:python\d[\d.]*t?|Lib)$`)

// eggsDirRE matches the directory in which buildout unpacks eggs: eggs, or since version 5 eggs/v5 and eggs/v5/cp313.
var eggsDirRE = regexp.MustCompile(`(?:^|/)eggs(?:/v\d+(?:/[^/]+)?)?$`)

// skippedDir reports whether the directory at rel holds something other than first-party source: an entry of
// skipDir, an egg that buildout unpacked, or the standard library of an interpreter (conda and embedded Python
// install it as ordinary source). An egg elsewhere can be the project's own plugin. Everything else is read. A
// virtual environment is no exception, because an application can live in the directory that `python -m venv` was
// run for; the packages installed there are in site-packages.
//
// The path is relative to the scanned directory, so nothing above that directory affects the answer.
func (t *tree) skippedDir(rel string) bool {
	switch name := filepath.Base(rel); {
	case skipDir[name]:
		return true
	case strings.HasSuffix(name, ".egg"):
		return eggsDirRE.MatchString(filepath.ToSlash(filepath.Dir(rel))) && t.has(rel, "EGG-INFO")
	}
	return t.isInterpreterLib(rel)
}

// isInterpreterLib requires the interpreter itself where an installation has it: bin/python3.12 for
// lib/python3.12, python.exe or Scripts/python.exe for Lib. A project can have a directory with one of these names.
func (t *tree) isInterpreterLib(rel string) bool {
	parent, name := filepath.Dir(rel), filepath.Base(rel)
	if !interpreterLibRE.MatchString(name) || !t.has(rel, "os.py") || !t.has(rel, "site.py") {
		return false
	}
	if name == "Lib" {
		return t.has(parent, "python.exe") || t.has(parent, "Scripts", "python.exe")
	}
	if lib := filepath.Base(parent); lib != "lib" && lib != "lib64" {
		return false
	}
	prefix := filepath.Dir(parent)
	return t.has(prefix, "bin", name) || t.has(prefix, "bin", name+".exe")
}

// has reports whether the path that elements join to exists in the scanned directory.
func (t *tree) has(elements ...string) bool {
	_, err := t.root.Lstat(filepath.Join(elements...))
	return err == nil
}

func exists(dir, name string) bool {
	_, err := os.Lstat(filepath.Join(dir, name))
	return err == nil
}

// unreadSource names files that hold Python this scanner does not parse: notebooks and Cython modules.
var unreadSource = map[string]bool{".ipynb": true, ".pyx": true}

func isPython(name string) bool {
	return strings.HasSuffix(name, ".py") || strings.HasSuffix(name, ".pyw") || strings.HasSuffix(name, ".wsgi")
}

// pythonShebangRE matches the first line of a script that Python runs, directly or through uv or pipx.
var pythonShebangRE = regexp.MustCompile(`(?i)^#!.*(?:\b(?:python|pypy)|\b(?:uv|pipx) run\b)`)

// dirState says what the walk does with a path that should be a directory.
type dirState uint8

const (
	dirAbsent  dirState = iota // no directory, or one below a link, which the walk does not enter
	dirSkipped                 // left out by skippedDir, itself or with a parent
	dirRead
)

// tree answers questions about the scanned directory that the walk asks for many entries.
type tree struct {
	shared bool // the last file lets other distributions add to its package
	dir    string
	root   *os.Root
	dirs   map[string]dirState // per path relative to dir
	probed int                 // script candidates checked for a shebang
}

// versionedScriptRE matches the end of a command with a version in its name, such as pydoc3.12 or pydoc3.13t.
var versionedScriptRE = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)+t?$`)

// scriptCandidate reports whether the file called name can be a script, so that its first line has to be read.
func scriptCandidate(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case "", ".cgi", ".fcgi":
		return true
	}
	return versionedScriptRE.MatchString(filepath.Base(name))
}

func (t *tree) isPythonScript(path string) bool {
	t.probed++
	return t.hasPythonShebang(path)
}

// hasPythonShebang reports whether Python runs the script at path. A file that cannot be read may be one.
func (t *tree) hasPythonShebang(path string) bool {
	f, err := t.openRegular(path)
	if err != nil {
		return true
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 256) // Linux reads no more of the line
	n, _ := io.ReadFull(f, head)
	line, _, _ := strings.Cut(string(head[:n]), "\n")
	return pythonShebangRE.MatchString(line)
}

func (t *tree) openRegular(path string) (*os.File, error) {
	rel, err := filepath.Rel(t.dir, path)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("invalid path")
	}
	f, err := t.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("not a regular file")
	}
	return f, nil
}

// hidesSource reports whether the symlink at path, which the walk does not follow, can lead to Python source that
// the walk does not read under its own path. That is any target that is missing, outside the tree or reached through
// another link, because it is not examined, except where only an interpreter or installed packages belong. The
// target is compared by name, and only its first line is read, so a link costs the same however deep it points.
func (t *tree) hidesSource(path string, maxFiles int) bool {
	if exemptLink(path) {
		return false
	}
	link, err := os.Readlink(path)
	if err != nil || filepath.IsAbs(link) || !plainPath(link) {
		return true
	}
	target := filepath.Join(filepath.Dir(path), link)
	rel, err := filepath.Rel(t.dir, target)
	if err != nil || !filepath.IsLocal(rel) {
		return true
	}
	parent := t.state(filepath.Dir(rel))
	if parent == dirAbsent {
		return true
	}
	info, err := os.Lstat(target)
	if err != nil {
		return true
	}
	name := filepath.Base(path)
	script := scriptCandidate(name)
	switch ext := filepath.Ext(name); {
	case info.IsDir():
		state := t.state(rel)
		return state == dirAbsent || state == dirSkipped && !t.isInterpreterLib(rel) // lib/python3.1 -> python3.11
	case script && parent == dirRead && scriptCandidate(target) &&
		(info.Mode().IsRegular() || info.Mode()&fs.ModeSymlink != 0 && !exemptLink(target)):
		return false // the walk judges script candidates, and links to them, under their own names
	case script && (parent == dirSkipped || !isPython(target)):
		if !info.Mode().IsRegular() || t.probed >= maxFiles {
			return true
		}
		t.probed++
		return t.hasPythonShebang(target)
	case parent == dirSkipped:
		return isPython(name) || unreadSource[ext] || !info.Mode().IsRegular()
	case info.Mode()&fs.ModeSymlink != 0 && exemptLink(target):
		return true // the walk judges any other link itself
	default:
		return (isPython(name) || unreadSource[ext]) && !isPython(target)
	}
}

// interpreterRE matches the names under which a virtual environment links its interpreter.
var interpreterRE = regexp.MustCompile(`^pythonw?\d*(?:\.\d+)*[dmtu]*(?:-intel64|-config)?$`)

// exemptLink reports whether the name of the symlink at path says that it leads to an interpreter or to installed
// packages, wherever that is.
func exemptLink(path string) bool {
	name := filepath.Base(path)
	return skipDir[name] || name == ".venv" || name == "venv" ||
		interpreterRE.MatchString(name) && exists(filepath.Dir(path), "activate") // bin/python in a virtual environment
}

// plainPath reports whether link climbs only at its start. In a/b/../c the directory b can be another link, and then
// the path does not lead to a/c.
func plainPath(link string) bool {
	below := false
	for element := range strings.SplitSeq(filepath.ToSlash(link), "/") {
		switch element {
		case "", ".":
		case "..":
			if below {
				return false
			}
		default:
			below = true
		}
	}
	return true
}

// state reports what the walk does with the directory at rel. It asks the file system once per directory.
func (t *tree) state(rel string) dirState {
	if rel == "." {
		return dirRead
	}
	state, known := t.dirs[rel]
	if !known {
		if state = t.state(filepath.Dir(rel)); state != dirAbsent {
			path := filepath.Join(t.dir, rel)
			switch info, err := os.Lstat(path); {
			case err != nil || !info.IsDir():
				state = dirAbsent
			case t.skippedDir(rel):
				state = dirSkipped
			}
		}
		t.dirs[rel] = state
	}
	return state
}

// importRE matches an `import a.b, c as d` statement, capturing the module list after `import`. Python 3.15 has lazy
// imports.
var importRE = regexp.MustCompile(`^\s*(?:lazy\s+)?import\s+(.+)$`)

// fromRE matches a `from a.b.c import d, e` statement, capturing the (possibly dotted/relative) module and the names.
var fromRE = regexp.MustCompile(`^\s*(?:lazy\s+)?from\b\s*([\w.\s]+?)\s*\bimport\b\s*(.*)$`)

// dotRE matches a dot with the spaces that Python allows around it.
var dotRE = regexp.MustCompile(`\s*\.\s*`)

// inlineImportRE matches where an import follows the head of a compound statement: `try: import a`.
var inlineImportRE = regexp.MustCompile(`:\s*(?:lazy\s+)?(?:import|from)\b`)

// Dynamic calls with a simple literal or constant module name provide affirmative
// evidence for that module only. Every other dynamic loader remains a global
// coverage gap so an unknown target can never produce a negative conclusion.
var (
	pythonStringAssignmentRE  = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:'([A-Za-z_][A-Za-z0-9_.]*)'|"([A-Za-z_][A-Za-z0-9_.]*)")\s*$`)
	pythonAssignmentRE        = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	pythonBindingAssignmentRE = regexp.MustCompile(
		`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*$`,
	)
	pythonCallRE = regexp.MustCompile(
		`\b([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*\(`,
	)
	pythonDynamicSurfaceRE = regexp.MustCompile(`\b(?:importlib|runpy|pkgutil|imp|__import__|exec|eval)\b`)
)

type pythonDynamicBinding uint8

const (
	pythonDynamicModuleImportlib pythonDynamicBinding = iota + 1
	pythonDynamicModuleOpaque
	pythonDynamicCallableImport
	pythonDynamicCallableOpaque
	pythonDynamicPoisoned
)

type pythonDynamicState struct {
	bindings map[string]pythonDynamicBinding
}

func newPythonDynamicState() *pythonDynamicState {
	return &pythonDynamicState{bindings: map[string]pythonDynamicBinding{}}
}

// ScanImports walks dir's first-party .py files and returns the import surface. Returns a no-coverage error
// when the target has no Python source (so a caller never treats a non-Python project as "nothing imported").
func (s *Scanner) ScanImports(ctx context.Context, dir string) (ports.PyImportGraph, error) {
	if strings.TrimSpace(dir) == "" {
		return ports.PyImportGraph{}, fmt.Errorf("%w: scan dir is required", shared.ErrValidation)
	}
	imported := map[string]bool{}
	dynamicModules := map[string]bool{}
	firstParty := map[string]bool{}
	modules := newLocalModules()
	dynamicUnknown := false
	files := 0
	degraded := false // some first-party source could not be fully observed → refuse a not-reachable verdict

	root, err := os.OpenRoot(dir)
	if err != nil {
		return ports.PyImportGraph{}, fmt.Errorf("open scan root: %w", err)
	}
	defer func() { _ = root.Close() }()
	tree := &tree{dir: dir, root: root, dirs: map[string]dirState{}}
	entries := 0
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		entries++
		if entries > s.maxFiles*10 {
			degraded = true
			return fs.SkipAll
		}
		if walkErr != nil {
			degraded = true // an unreadable entry may hide first-party source; do not conclude "not imported"
			return nil      // skip unreadable entries; never abort the whole walk
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if rel, err := filepath.Rel(dir, path); path != dir && err == nil && tree.skippedDir(rel) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if !degraded && tree.hidesSource(path, s.maxFiles) {
				degraded = true // not followed (escape guard), so what it leads to is unseen
			}
			return nil
		}
		if d.Type().IsRegular() && unreadSource[filepath.Ext(d.Name())] {
			degraded = true
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		script := !isPython(d.Name())
		if script {
			if !scriptCandidate(d.Name()) {
				return nil
			}
			if tree.probed >= s.maxFiles {
				degraded = true // a script beyond the cap is unscanned
				return fs.SkipAll
			}
			if !tree.isPythonScript(path) {
				return nil
			}
		}
		if files >= s.maxFiles {
			degraded = true // hit the file-count cap: source beyond it is unscanned
			return fs.SkipAll
		}
		files++
		// The file's own module path (pkg/sub/mod.py → top-level "pkg") marks first-party roots.
		// A script cannot be imported by its name.
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if !script {
			if top := topLevelOfPath(rel); top != "" {
				firstParty[top] = true
			}
		}
		statements, constants := map[string]bool{}, map[string]bool{}
		if !tree.scanFile(ctx, path, s.maxFileLen, imported, statements, constants, &dynamicUnknown) {
			degraded = true // the file was unreadable or byte-truncated: an import past the cut is unseen
		}
		for name := range constants {
			dynamicModules[topLevelOfModule(name)] = true
			statements[name] = true
		}
		modules.add(rel, statements, tree.shared)
		return ctx.Err()
	})
	if err != nil {
		return ports.PyImportGraph{}, fmt.Errorf("scan python imports: %w", err)
	}
	if files == 0 {
		return ports.PyImportGraph{}, fmt.Errorf("%w: no python source under target (no coverage)", shared.ErrNotFound)
	}
	external, err := modules.external(ctx)
	if err != nil {
		return ports.PyImportGraph{}, fmt.Errorf("find the python modules of the project: %w", err)
	}
	return ports.PyImportGraph{
		ImportedModules:   sortedKeys(imported),
		DynamicModules:    sortedKeys(dynamicModules),
		FirstPartyModules: sortedKeys(firstParty),
		ExternalModules:   sortedKeys(external),
		DynamicImports:    dynamicUnknown,
		FilesScanned:      files,
		CoverageDegraded:  degraded,
	}, nil
}

// sharedPackageRE matches the calls with which the __init__.py of a package lets other distributions add to it.
var sharedPackageRE = regexp.MustCompile(`\b(?:extend_path|declare_namespace)\s*\(`)

// activationTextRE matches the text with which the activate_this.py of virtualenv says how to run it: the docstring,
// which only comments can precede, and the message of an error. Neither can hold code.
var activationTextRE = regexp.MustCompile(`\A(?:\s*(?:#.*)?\n)*\s*"""[^"\\]*"""|"You must use (?:import runpy; runpy\.run_path\(this_file\)|exec\(open\(this_file\)\.read\(\), \{'__file__': this_file\}\)\)?)"`)

// scanFile line-scans one .py file, adding top-level imported module names to imported and either recovering
// a constant dynamic target or marking an unknown dynamic target. It JOINS backslash line-continuations and
// SPLITS compound statements on ";" so `import a, \<newline> b` and `import a; import b` are both fully
// counted — a MISSED import is the dangerous direction (it can yield a false "not imported"). It returns
// false when the file could not be FULLY observed (unreadable, or truncated at the per-file byte cap), so the
// caller can mark the whole scan coverage-degraded and refuse a not-reachable verdict. statements gets the dotted names
// that code imports, without those that only a string has. dynamicModules gets dotted names too.
func (t *tree) scanFile(ctx context.Context, path string, maxLen int64, imported, statements, dynamicModules map[string]bool, dynamicUnknown *bool) (fullyRead bool) {
	f, err := t.openRegular(path)
	if err != nil {
		return false // unreadable: its imports are unseen
	}
	defer func() { _ = f.Close() }()
	var source io.Reader = f
	if filepath.Base(path) == "activate_this.py" {
		content, err := io.ReadAll(io.LimitReader(f, maxLen+1))
		if err != nil || int64(len(content)) > maxLen {
			return false
		}
		source = bytes.NewReader(activationTextRE.ReplaceAllLiteral(content, []byte(`""`)))
	}
	sc := bufio.NewScanner(source)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	sc.Split(scanPythonLines)
	var read int64
	checkSecondLine := false
	var joined, joinedCode strings.Builder // the lines before this one that a backslash continues
	var lexer pythonLexer
	constants := map[string]string{}
	dynamicState := newPythonDynamicState()
	use := func(name string) {
		if strings.HasPrefix(name, ".") || topLevelOfModule(name) != "" {
			statements[name] = true
		}
	}
	var list strings.Builder // a from statement whose list of names is still open
	useStatement := func(stmt string) {
		if m := fromRE.FindStringSubmatch(stmt); m != nil && strings.HasPrefix(m[2], "(") && !strings.Contains(m[2], ")") {
			list.Reset()
			list.WriteString(stmt)
			return
		}
		importedNames(stmt, use)
	}
	t.shared = false
	process := func(logical, code string) {
		t.shared = t.shared || sharedPackageRE.MatchString(code)
		if list.Len() > 0 {
			names, _, closed := strings.Cut(code, ")")
			list.WriteString(" " + names)
			if closed {
				importedNames(list.String()+")", use)
				list.Reset()
			}
		}
		start := 0
		for i := 0; i <= len(code); i++ {
			if i == len(code) || code[i] == ';' {
				scanStmt(logical[start:i], imported, dynamicModules, dynamicUnknown, constants, dynamicState)
				useStatement(code[start:i])
				start = i + 1
			}
		}
		scanInlineImports(code, func(stmt string) {
			scanImport(stmt, imported)
			useStatement(stmt)
		})
	}
	for lines := 1; sc.Scan(); lines++ {
		line := sc.Text()
		if lines == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
			first := strings.TrimLeft(line, " \t\f")
			checkSecondLine = first == "" || strings.HasPrefix(first, "#") && !encodingRE.MatchString(line)
		}
		if (lines == 1 || lines == 2 && checkSecondLine) && !readableEncoding(line) {
			return false
		}
		read += int64(len(line)) + 1
		if read > maxLen {
			return false // truncated at the byte cap: an import past the cut would be missed
		}
		if ctx.Err() != nil {
			return false
		}
		line, code := lexer.withoutComment(line)
		if t := strings.TrimRight(line, " \t"); strings.HasSuffix(t, "\\") {
			joined.WriteString(strings.TrimSuffix(t, "\\") + " ")
			joinedCode.WriteString(code[:len(t)-1] + " ")
			continue
		}
		joined.WriteString(line)
		joinedCode.WriteString(code)
		process(joined.String(), joinedCode.String())
		joined.Reset()
		joinedCode.Reset()
	}
	if joined.Len() > 0 {
		process(joined.String(), joinedCode.String()) // a trailing dangling continuation
	}
	if list.Len() > 0 {
		importedNames(list.String(), use)
	}
	if sc.Err() != nil {
		return false // a line longer than the 1 MiB buffer (or a read error) left the rest of the file unseen
	}
	return true
}

// scanStmt extracts the top-level imported modules from ONE statement (already split off a logical line).
// A plain constant dynamic target is an affirmative observation for that module; unrecognized dynamic forms
// are explicitly marked unknown. The comment is already removed, so a `# importlib` note does not affect coverage.
func scanStmt(
	stmt string,
	imported, dynamicModules map[string]bool,
	dynamicUnknown *bool,
	constants map[string]string,
	dynamicState *pythonDynamicState,
) {
	trimmed := strings.TrimSpace(stmt)
	if trimmed == "" {
		return
	}
	updatePythonStringConstant(trimmed, constants)
	bindingHandled := observePythonDynamicBinding(trimmed, dynamicState, dynamicUnknown)
	callHandled := observePythonDynamicImport(trimmed, constants, dynamicState, dynamicModules, dynamicUnknown)
	if pythonDynamicSurfaceRE.MatchString(pythonCodeOnly(trimmed)) && !bindingHandled && !callHandled {
		*dynamicUnknown = true
	}
	scanImport(stmt, imported)
}

// scanInlineImports calls scan for the imports that follow a colon. It takes the whole line, because the head of
// the statement can hold a ";" in a string, or have begun on an earlier line.
func scanInlineImports(line string, scan func(stmt string)) {
	if !inlineImportRE.MatchString(line) {
		return
	}
	matches := inlineImportRE.FindAllStringIndex(line, -1)
	for i, match := range matches {
		end := len(line)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		stmt, _, _ := strings.Cut(line[match[0]+1:end], ";")
		scan(stmt)
	}
}

// scanImport adds the top-level modules of one import statement.
func scanImport(stmt string, imported map[string]bool) {
	importedNames(stmt, func(name string) {
		if top := topLevelOfModule(name); top != "" {
			imported[top] = true
		}
	})
}

// importedNames calls add with each dotted name of one import statement: a.b for both `import a.b` and `from a import b`,
// and a.* when the line does not tell all names. The name of a relative import begins with its dots.
func importedNames(stmt string, add func(name string)) {
	if m := fromRE.FindStringSubmatch(stmt); m != nil {
		module := dotRE.ReplaceAllString(m[1], ".")
		if strings.ContainsAny(module, " \t\f") {
			return
		}
		names, open := strings.CutPrefix(strings.TrimSpace(m[2]), "(")
		if open {
			names, _, open = strings.Cut(names, ")")
			open = !open
		}
		found := false
		for part := range strings.SplitSeq(names, ",") {
			if fields := strings.Fields(part); len(fields) > 0 && isIdent(fields[0]) {
				found = true
				add(strings.TrimSuffix(module, ".") + "." + fields[0])
			}
		}
		if !found || open {
			add(strings.TrimSuffix(module, ".") + ".*")
		}
		return
	}
	if m := importRE.FindStringSubmatch(stmt); m != nil {
		for part := range strings.SplitSeq(dotRE.ReplaceAllString(m[1], "."), ",") {
			if fields := strings.Fields(part); len(fields) == 1 || len(fields) == 3 && fields[1] == "as" {
				add(fields[0])
			}
		}
	}
}

func updatePythonStringConstant(stmt string, constants map[string]string) {
	if match := pythonStringAssignmentRE.FindStringSubmatch(stmt); match != nil {
		name, value := match[1], match[2]
		if value == "" {
			value = match[3]
		}
		// A line scanner does not model branches. Once it has observed a different or nonconstant
		// assignment, it cannot prove which value reaches a later loader; retain an empty poison marker
		// rather than overwriting it and missing a possible import target.
		if prior, seen := constants[name]; !seen {
			constants[name] = value
		} else if prior != value {
			constants[name] = ""
		}
		return
	}
	if match := pythonAssignmentRE.FindStringSubmatch(stmt); match != nil {
		constants[match[1]] = ""
	}
}

func (s *pythonDynamicState) bind(name string, kind pythonDynamicBinding) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	prior, seen := s.bindings[name]
	if !seen {
		s.bindings[name] = kind
		return
	}
	if prior != kind {
		s.bindings[name] = pythonDynamicPoisoned
	}
}

func (s *pythonDynamicState) poison(name string) {
	if _, seen := s.bindings[name]; seen {
		s.bindings[name] = pythonDynamicPoisoned
	}
}

func (s *pythonDynamicState) bindingForReference(reference string) (pythonDynamicBinding, bool) {
	parts := strings.Split(normalizePythonReference(reference), ".")
	if len(parts) == 0 || parts[0] == "" {
		return 0, false
	}
	kind, known := s.bindings[parts[0]]
	if !known {
		switch parts[0] {
		case "importlib":
			kind, known = pythonDynamicModuleImportlib, true
		case "runpy", "pkgutil", "imp", "builtins":
			kind, known = pythonDynamicModuleOpaque, true
		case "__import__", "import_module":
			kind, known = pythonDynamicCallableImport, true
		case "exec", "eval":
			kind, known = pythonDynamicCallableOpaque, true
		}
		if parts[len(parts)-1] == "importorskip" { // of pytest
			return pythonDynamicCallableImport, true
		}
	}
	if !known || len(parts) == 1 {
		return kind, known
	}
	if kind == pythonDynamicModuleImportlib && len(parts) == 2 && parts[1] == "import_module" {
		return pythonDynamicCallableImport, true
	}
	return pythonDynamicCallableOpaque, true
}

func observePythonDynamicBinding(
	stmt string,
	state *pythonDynamicState,
	dynamicUnknown *bool,
) bool {
	if strings.HasPrefix(stmt, "import ") {
		handled := false
		for _, item := range strings.Split(strings.TrimSpace(strings.TrimPrefix(stmt, "import ")), ",") {
			module, alias, ok := pythonImportAlias(item)
			if !ok {
				continue
			}
			kind, dynamic := pythonDynamicModuleBinding(module)
			if !dynamic {
				continue
			}
			if alias == "" {
				alias = strings.Split(module, ".")[0]
			}
			state.bind(alias, kind)
			handled = true
		}
		return handled
	}
	if strings.HasPrefix(stmt, "from ") {
		rest := strings.TrimSpace(strings.TrimPrefix(stmt, "from "))
		separator := strings.Index(rest, " import ")
		if separator < 0 {
			return false
		}
		module := strings.TrimSpace(rest[:separator])
		if _, dynamic := pythonDynamicModuleBinding(module); !dynamic {
			return false
		}
		imports := strings.TrimSpace(rest[separator+len(" import "):])
		if strings.HasPrefix(imports, "(") != strings.HasSuffix(imports, ")") {
			*dynamicUnknown = true
		}
		imports = strings.TrimSpace(strings.Trim(imports, "()"))
		for _, item := range strings.Split(imports, ",") {
			name, alias, ok := pythonImportAlias(item)
			if !ok || name == "*" {
				*dynamicUnknown = true
				continue
			}
			if alias == "" {
				alias = name
			}
			state.bind(alias, pythonDynamicImportedBinding(module, name))
		}
		return true
	}
	if match := pythonBindingAssignmentRE.FindStringSubmatch(stmt); match != nil {
		kind, dynamic := state.bindingForReference(match[2])
		if dynamic {
			state.bind(match[1], kind)
			return true
		}
		state.poison(match[1])
		return false
	}
	if match := pythonAssignmentRE.FindStringSubmatch(stmt); match != nil {
		state.poison(match[1])
	}
	return false
}

func pythonDynamicModuleBinding(module string) (pythonDynamicBinding, bool) {
	module = strings.TrimLeft(normalizePythonReference(module), ".")
	root := strings.Split(module, ".")[0]
	switch root {
	case "importlib":
		if module == "importlib" {
			return pythonDynamicModuleImportlib, true
		}
		return pythonDynamicModuleOpaque, true
	case "runpy", "pkgutil", "imp", "builtins":
		return pythonDynamicModuleOpaque, true
	default:
		return 0, false
	}
}

func pythonDynamicImportedBinding(module, name string) pythonDynamicBinding {
	module = strings.TrimLeft(normalizePythonReference(module), ".")
	name = normalizePythonReference(name)
	if (module == "importlib" && name == "import_module") ||
		(module == "builtins" && name == "__import__") {
		return pythonDynamicCallableImport
	}
	return pythonDynamicCallableOpaque
}

func pythonImportAlias(value string) (name, alias string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(value))
	switch {
	case len(fields) == 1:
		return fields[0], "", fields[0] != ""
	case len(fields) == 3 && fields[1] == "as":
		return fields[0], fields[2], fields[0] != "" && fields[2] != ""
	default:
		return "", "", false
	}
}

func normalizePythonReference(value string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, value)
}

// maxCallArgument limits what is read of the argument of a loader. The name of a module is far shorter.
const maxCallArgument = 4096

// pythonFirstCallArgument returns the first argument of the call that value starts in, or "" when it is too long.
func pythonFirstCallArgument(value string) string {
	long := len(value) > maxCallArgument
	if long {
		value = value[:maxCallArgument]
	}
	var quote byte
	escaped := false
	depth := 0
	for i := 0; i < len(value); i++ {
		char := value[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == quote {
				quote = 0
			}
			continue
		}
		switch char {
		case '\'', '"':
			quote = char
		case '(', '[', '{':
			depth++
		case ')':
			if depth == 0 {
				return value[:i]
			}
			depth--
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				return value[:i]
			}
		}
	}
	if long {
		return ""
	}
	return value
}

func pythonCodeOnly(value string) string {
	var out strings.Builder
	out.Grow(len(value))
	var quote byte
	escaped := false
	for i := 0; i < len(value); i++ {
		char := value[i]
		if quote != 0 {
			out.WriteByte(' ')
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == quote {
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
			out.WriteByte(' ')
			continue
		}
		out.WriteByte(char)
	}
	return out.String()
}

func observePythonDynamicImport(
	stmt string,
	constants map[string]string,
	state *pythonDynamicState,
	dynamicModules map[string]bool,
	dynamicUnknown *bool,
) bool {
	handled := false
	for _, match := range pythonCallRE.FindAllStringSubmatchIndex(stmt, -1) {
		kind, dynamic := state.bindingForReference(stmt[match[2]:match[3]])
		if !dynamic {
			continue
		}
		handled = true
		if kind != pythonDynamicCallableImport {
			*dynamicUnknown = true
			continue
		}
		argument := pythonFirstCallArgument(stmt[match[1]:])
		if module, ok := pythonDynamicModule(argument, constants); ok {
			dynamicModules[module] = true
			continue
		}
		*dynamicUnknown = true
	}
	return handled
}

// pythonDynamicModule returns the dotted name of the module that a loader gets.
func pythonDynamicModule(argument string, constants map[string]string) (string, bool) {
	argument = strings.TrimSpace(argument)
	if constant, ok := constants[argument]; ok {
		return constant, topLevelOfModule(constant) != ""
	}
	if len(argument) < 3 || (argument[0] != '\'' && argument[0] != '"') || argument[len(argument)-1] != argument[0] {
		return "", false
	}
	value := argument[1 : len(argument)-1]
	if strings.ContainsAny(value, "\\\r\n") {
		return "", false
	}
	return value, topLevelOfModule(value) != ""
}

// topLevelOfModule returns the top-level package of a (possibly dotted) module name, or "" for a relative
// import (leading dot — first-party, not a distribution) or an empty/invalid token.
func topLevelOfModule(mod string) string {
	mod = strings.TrimSpace(mod)
	if mod == "" || strings.HasPrefix(mod, ".") {
		return "" // relative import → first-party, never a third-party distribution
	}
	top := mod
	if i := strings.IndexByte(top, '.'); i >= 0 {
		top = top[:i]
	}
	if !isIdent(top) {
		return ""
	}
	return top
}

// topLevelOfPath returns the top-level package/module name a first-party .py file's relative path implies.
func topLevelOfPath(rel string) string {
	rel = filepath.ToSlash(rel)
	first := rel
	if i := strings.IndexByte(first, '/'); i >= 0 {
		first = first[:i] // package dir
	} else {
		first = strings.TrimSuffix(first, ".py") // top-level module file
	}
	if !isIdent(first) {
		return ""
	}
	return first
}

// isIdent reports whether s is a plausible Python identifier (defensive against parse noise).
func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
