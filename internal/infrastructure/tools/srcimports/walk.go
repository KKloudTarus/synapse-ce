package srcimports

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Bounds cap worst-case work on a hostile or simply enormous repository. Exceeding one is recorded as a
// coverage reason, so a truncated scan can never look like a complete observation. The 64 MiB aggregate
// admits 32 maximum-sized files while keeping two-pass provenance scans bounded independently of file count.
const (
	defaultMaxFiles       = 50000
	defaultMaxFileBytes   = 2 << 20
	defaultMaxSourceBytes = 64 << 20
	defaultMaxEntries     = 500000
)

type scanLimits struct {
	maxFiles       int
	maxFileBytes   int64
	maxSourceBytes int64
	maxEntries     int
}

func defaultScanLimits() scanLimits {
	return scanLimits{
		maxFiles:       defaultMaxFiles,
		maxFileBytes:   defaultMaxFileBytes,
		maxSourceBytes: defaultMaxSourceBytes,
		maxEntries:     defaultMaxEntries,
	}
}

// sourceFile is the metadata retained to rescan an accepted file. Its bytes are the verified first-pass
// size, so the second pass can enforce the same aggregate source budget without retaining its body.
type sourceFile struct {
	path  string
	bytes int64
}

// dynamicConstruct is a textual marker for a construct under which a dependency can be referenced
// without a visible import statement.
type dynamicConstruct struct {
	marker string
	reason string
}

// scanAccumulator collects one scan's observations.
type scanAccumulator struct {
	packages            map[string]bool
	conditionalPackages map[string]bool
	entrypoints         []string
	reasons             map[string]bool
	files               int
	sourceBytes         int64
	excluded            map[string]bool // paths of the directories that were left out as build output
	cargoTargets        map[string]bool // paths and patterns that Cargo manifests list, from the scan root
	cargoTargetBytes    int
	crates              map[string]rustCrate // by the directory of the manifest
	locks               []string             // paths of the composer.lock files
	possiblePackages    []string
	anyPackage          bool
	assemblies          map[string]bool // lowercased names that XAML has
	xmlNamespaces       map[string]bool // of XAML, without a slash at the end
}

func newScanAccumulator() *scanAccumulator {
	return &scanAccumulator{
		packages:            map[string]bool{},
		conditionalPackages: map[string]bool{},
		reasons:             map[string]bool{},
		excluded:            map[string]bool{},
		cargoTargets:        map[string]bool{},
		crates:              map[string]rustCrate{},
		assemblies:          map[string]bool{},
		xmlNamespaces:       map[string]bool{},
	}
}

func (a *scanAccumulator) addPackage(name string) {
	if trimmed := strings.ToLower(strings.TrimSpace(name)); trimmed != "" {
		a.packages[trimmed] = true
	}
}

func (a *scanAccumulator) addAssembly(name string) {
	if trimmed := strings.ToLower(strings.TrimSpace(name)); trimmed != "" {
		a.assemblies[trimmed] = true
	}
}

func (a *scanAccumulator) addConditionalPackage(name string) {
	if trimmed := strings.ToLower(strings.TrimSpace(name)); trimmed != "" {
		a.packages[trimmed] = true
		a.conditionalPackages[trimmed] = true
	}
}

func (a *scanAccumulator) addReason(reason string) {
	if trimmed := strings.TrimSpace(reason); trimmed != "" {
		a.reasons[trimmed] = true
	}
}

// noteDynamic records every dynamic construct present in a file body. The recorded reason names the
// CONSTRUCT and the file, never the surrounding source, because these strings are sealed into evidence.
func (a *scanAccumulator) noteDynamic(body string, constructs []dynamicConstruct, path string) {
	for _, construct := range constructs {
		if strings.Contains(body, construct.marker) {
			a.addReason(construct.reason + " (" + path + ")")
		}
	}
}

// graph renders the accumulator as the port's observation type, deterministically ordered.
func (a *scanAccumulator) graph() ports.SourceImportGraph {
	packages := make([]string, 0, len(a.packages))
	for name := range a.packages {
		packages = append(packages, name)
	}
	sort.Strings(packages)

	conditionalPackages := make([]string, 0, len(a.conditionalPackages))
	for name := range a.conditionalPackages {
		conditionalPackages = append(conditionalPackages, name)
	}
	sort.Strings(conditionalPackages)

	reasons := make([]string, 0, len(a.reasons))
	for reason := range a.reasons {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)

	// A scan that read source but observed NO import at all is the shape of a parser that did not
	// understand the language, not of a project with no dependencies. Accepting it as authoritative
	// would answer every subject "not referenced" off an empty observation, so it refuses instead.
	if len(packages) == 0 && a.files > 0 {
		reasons = append(reasons, "no import, require or use statement was observed in any scanned source file")
		sort.Strings(reasons)
	}

	entrypoints := normalizeNames(a.entrypoints)
	return ports.SourceImportGraph{
		ImportedPackages:    packages,
		ConditionalPackages: conditionalPackages,
		PossiblePackages:    normalizeNames(a.possiblePackages),
		AnyPackage:          a.anyPackage,
		Assemblies:          slices.Sorted(maps.Keys(a.assemblies)),
		XMLNamespaces:       slices.Sorted(maps.Keys(a.xmlNamespaces)),
		Entrypoints:         entrypoints,
		CoverageReasons:     reasons,
		FilesScanned:        a.files,
	}
}

// sourceWalker performs a bounded, confined traversal collecting one language's source files.
type sourceWalker struct {
	limits     scanLimits
	extensions []string
	skip       skipRules
	// extraFiles are extension-less files that are nonetheless source (Rakefile, config.ru).
	extraFiles []string
}

// skipRules says which directories a language leaves out of its source walk.
type skipRules struct {
	cargoPaths bool
	// dirs are left out wherever they are. One that holds source makes the scan partial, unless
	// exemptFromCoverage names it.
	dirs map[string]bool
	// unread are the extensions of source that the language can hold and the scan cannot read. One in a directory
	// that is left out makes the scan partial. The scanner itself reports the others.
	unread []string
	// output are the names of build output, caches and installed dependencies. The name alone proves nothing:
	// src/target is an ordinary Rust module. Such a directory is left out, without a coverage reason, only beside
	// a file that manifest accepts. Anywhere else it is read like any other directory.
	output   map[string]bool
	manifest func(name string) bool
	lock     string // name of the lock files whose paths the scan needs, or ""
	// markup reports whether a file can only add a reference. One that cannot be read rules out the negative verdicts,
	// and leaves the scan complete.
	markup func(name string) bool
	// installed reports whether the directory dir with these entries is one unpacked dependency. It is asked for the
	// directories below a directory named installedUnder, unless a project there holds them.
	installedUnder string
	installed      func(dir string, entries []fs.DirEntry) bool
}

// outputFinder applies skipRules to one tree. It lists each parent directory at most once.
type outputFinder struct {
	rules   skipRules
	fsys    fs.FS
	project map[string]bool
}

func newOutputFinder(rules skipRules, fsys fs.FS) *outputFinder {
	return &outputFinder{rules: rules, fsys: fsys, project: map[string]bool{}}
}

// isOutput reports whether the directory at p holds build output or an installed dependency. A directory that
// cannot be listed is not output, so the walk reports it.
func (f *outputFinder) isOutput(p string) bool {
	parent, name := path.Split(p)
	parent = path.Clean(parent)
	if f.rules.output[name] && f.holdsManifest(parent) {
		return true
	}
	if f.rules.installed == nil || !slices.Contains(strings.Split(parent, "/"), f.rules.installedUnder) {
		return false
	}
	for dir := parent; ; dir = path.Dir(dir) {
		if f.holdsManifest(dir) {
			return false
		}
		if path.Base(dir) == f.rules.installedUnder {
			break
		}
	}
	if !strings.ContainsAny(name, "0123456789") {
		// NuGet can leave the version out of the name, but `nuget pack` can do so too, beside the source of a project.
		return false
	}
	entries, err := fs.ReadDir(f.fsys, p)
	return err == nil && f.rules.installed(p, entries)
}

// holdsManifest reports whether dir directly holds a file that manifest accepts.
func (f *outputFinder) holdsManifest(dir string) bool {
	holds, known := f.project[dir]
	if !known {
		entries, err := fs.ReadDir(f.fsys, dir)
		holds = err == nil && slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return !e.IsDir() && f.rules.manifest(e.Name()) })
		f.project[dir] = holds
	}
	return holds
}

func newSourceWalker(limits scanLimits, extensions []string, skip skipRules) *sourceWalker {
	return &sourceWalker{limits: limits, extensions: extensions, skip: skip}
}

// walk visits every supported source file under dir, calling visit with its content.
//
// Symlinks are never followed and every skipped or unreadable file becomes a coverage reason, because a
// file this scan did not read could reference a dependency.
func (w *sourceWalker) walk(ctx context.Context, dir string, visit func(path string, content []byte, out *scanAccumulator)) (*scanAccumulator, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: source scan requires a context", shared.ErrValidation)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("source scan cancelled: %w", ctxErr)
	}
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: source scan requires a target directory", shared.ErrValidation)
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: source scan root does not exist", shared.ErrNotFound)
		}
		return nil, fmt.Errorf("%w: source scan root is not readable", shared.ErrValidation)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: source scan root must be a real directory", shared.ErrValidation)
	}

	rootDir, err := os.OpenRoot(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: source scan root could not be opened", shared.ErrValidation)
	}
	defer func() { _ = rootDir.Close() }()

	out := newScanAccumulator()
	entries := 0
	// A member manifest may name a source in a sibling or parent project's output.
	// Accumulate by output name so manifest order does not affect coverage.
	excluded, referenced := map[string]bool{}, map[string]bool{}
	output := newOutputFinder(w.skip, rootDir.FS())
	walkErr := fs.WalkDir(rootDir.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			out.addReason("a directory entry could not be read")
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		entries++
		if entries > w.limits.maxEntries {
			out.addReason("directory entry budget exceeded; traversal stopped")
			return fs.SkipAll
		}
		if d.IsDir() {
			if p == "." {
				return nil
			}
			if output.isOutput(p) {
				if w.skip.cargoPaths {
					excluded[path.Base(p)] = true
					out.excluded[p] = true
				}
				return fs.SkipDir
			}
			name := d.Name()
			if w.skip.dirs[name] || strings.HasPrefix(name, ".") {
				// Excluding a directory is a policy choice, but source inside it is UNOBSERVED. Only
				// dependency and VCS directories are exempt; anything else that actually holds source
				// degrades coverage so its references are never read as absent.
				if !exemptFromCoverage[name] {
					source, markup := w.directoryHasSource(rootDir, p)
					if source {
						out.addReason("an excluded directory contains unscanned source or could not be read (" + p + ")")
					}
					out.anyPackage = out.anyPackage || markup
				}
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			out.addReason("a symlink was not followed (" + p + ")")
			return nil
		}
		if w.skip.cargoPaths && d.Name() == "Cargo.toml" {
			remaining := w.limits.maxSourceBytes - out.sourceBytes
			if remaining <= 0 {
				out.addReason("aggregate source byte budget exceeded; traversal stopped")
				return fs.SkipAll
			}
			limit := min(w.limits.maxFileBytes, remaining)
			manifest, ok := readThroughRoot(rootDir, p, limit)
			if !ok {
				if limit < w.limits.maxFileBytes {
					out.addReason("aggregate source byte budget exceeded; traversal stopped")
					return fs.SkipAll
				}
				out.sourceBytes += limit
				out.addReason("a Cargo manifest could not be read (" + p + ")")
				return nil
			}
			out.sourceBytes += int64(len(manifest))
			text := stripTomlComments(string(manifest))
			for name := range w.skip.output {
				if !referenced[name] && cargoMayReferenceOutput(text, name) {
					referenced[name] = true
				}
			}
			out.addCargoTargets(path.Dir(p), cargoListEntries(text))
			out.crates[path.Dir(p)] = readRustCrate(text)
			return nil
		}
		if w.skip.lock != "" && d.Name() == w.skip.lock {
			out.locks = append(out.locks, p)
		}
		if !d.Type().IsRegular() || !w.supported(p) {
			return nil
		}
		if out.files >= w.limits.maxFiles {
			out.addReason("source file budget exceeded; some files were not scanned")
			return nil
		}
		content, ok := readThroughRoot(rootDir, p, w.limits.maxFileBytes)
		if w.skip.markup != nil && w.skip.markup(p) && (!ok || !utf8.Valid(content)) {
			out.anyPackage = true
			return nil
		}
		if !ok {
			out.addReason("a source file could not be read (" + p + ")")
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if !utf8.Valid(content) {
			out.addReason("a source file is not valid UTF-8 (" + p + ")")
			return nil
		}
		if int64(len(content)) > w.limits.maxSourceBytes-out.sourceBytes {
			out.addReason("aggregate source byte budget exceeded; traversal stopped")
			return fs.SkipAll
		}
		out.files++
		out.sourceBytes += int64(len(content))
		visit(p, content, out)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return nil
	})
	if walkErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("source scan cancelled: %w", ctxErr)
		}
		return nil, fmt.Errorf("%w: source scan could not walk the target", shared.ErrValidation)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("source scan cancelled: %w", ctxErr)
	}
	named := false
	for name := range excluded {
		named = named || referenced[name]
	}
	// Bound the product of excluded directories and workspace patterns.
	comparisons, patternBytes := w.limits.maxEntries, w.limits.maxSourceBytes
	for dir := range out.excluded {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("source scan cancelled: %w", ctxErr)
		}
		if named {
			break
		}
		_, statErr := rootDir.Lstat(path.Join(dir, "Cargo.toml"))
		for target := range out.cargoTargets {
			comparisons--
			patternBytes -= int64(len(target) + len(dir))
			if comparisons < 0 || patternBytes < 0 || cargoTargetIn(target, dir, !os.IsNotExist(statErr)) {
				named = true
				break
			}
		}
	}
	if named {
		out.addReason("a Cargo path may name source in an excluded directory")
	}
	if out.files == 0 {
		return nil, fmt.Errorf("%w: no supported source under the target (no coverage)", shared.ErrNotFound)
	}
	return out, nil
}

// rescan reads only the accepted first-pass files. It retains no source body between passes and rejects an
// incomplete second pass rather than deriving provenance from a different source set.
func (w *sourceWalker) rescan(ctx context.Context, dir string, files []sourceFile, visit func(path string, content []byte) error) error {
	if ctx == nil {
		return fmt.Errorf("%w: source scan requires a context", shared.ErrValidation)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("source scan cancelled: %w", ctxErr)
	}
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return fmt.Errorf("%w: source scan requires a target directory", shared.ErrValidation)
	}
	rootDir, err := os.OpenRoot(trimmed)
	if err != nil {
		return fmt.Errorf("%w: source scan root could not be opened", shared.ErrValidation)
	}
	defer func() { _ = rootDir.Close() }()

	var sourceBytes int64
	for _, file := range files {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("source scan cancelled: %w", ctxErr)
		}
		if file.path == "" || file.bytes < 0 || file.bytes > w.limits.maxSourceBytes-sourceBytes {
			return fmt.Errorf("%w: source scan exceeded the aggregate source byte budget", shared.ErrValidation)
		}
		info, err := rootDir.Lstat(file.path)
		if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() != file.bytes {
			return fmt.Errorf("%w: source changed between scan passes", shared.ErrValidation)
		}
		content, ok := readThroughRoot(rootDir, file.path, w.limits.maxFileBytes)
		if !ok || int64(len(content)) != file.bytes {
			return fmt.Errorf("%w: source changed between scan passes", shared.ErrValidation)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("source scan cancelled: %w", ctxErr)
		}
		sourceBytes += int64(len(content))
		if err := visit(file.path, content); err != nil {
			return err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("source scan cancelled: %w", ctxErr)
		}
	}
	return nil
}

func (w *sourceWalker) supported(p string) bool {
	lower := strings.ToLower(p)
	for _, ext := range w.extensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	base := p
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	for _, name := range w.extraFiles {
		if base == name {
			return true
		}
	}
	return false
}

// exemptFromCoverage names excluded directories whose contents are legitimately outside first-party
// source, so excluding them is not a coverage limitation.
var exemptFromCoverage = map[string]bool{
	"vendor": true, "node_modules": true, ".git": true, ".hg": true, ".svn": true,
}

// tomlOtherLineRE matches a comment, or a line that sets a plain key to a string or to a list of strings. A table on
// the line could have an escaped key of its own.
var tomlOtherLineRE = regexp.MustCompile(`^\s*(?:#|[A-Za-z0-9_-]+\s*=\s*(?:"[^"]*"|\[[^{}=]*\])\s*(?:#.*)?$)`)

// tomlFilesRE matches a list of files to package, which declares no source.
var tomlFilesRE = regexp.MustCompile(`^\s*(?:include|exclude)\s*=\s*\[[^\]]*\]\s*$`)

const tomlStringPattern = `"(?:[^"\\\n]|\\.)*"|'[^'\n]*'`

// cargoListRE matches a list of workspace members or build scripts, which can take several lines. It is anchored: a
// search would follow an open string to the end of its line again for every list.
var cargoListRE = regexp.MustCompile(`^(?:members|build)["']?\s*=\s*\[((?:[^\]"']|` + tomlStringPattern + `)*)\]`)

// cargoListStartRE matches where such a list starts.
var cargoListStartRE = regexp.MustCompile(`\b(?:members|build)["']?\s*=\s*\[`)

// tomlStringRE matches a string on one line.
var tomlStringRE = regexp.MustCompile(tomlStringPattern)

// stripTomlComments removes the comments, and knows the strings that can hold a #.
func stripTomlComments(manifest string) string {
	var out strings.Builder
	out.Grow(len(manifest))
	for i := 0; i < len(manifest); {
		end := i + 1
		switch c := manifest[i]; c {
		case '#':
			next := strings.IndexByte(manifest[i:], '\n')
			if next < 0 {
				return out.String()
			}
			i += next
			continue
		case '"', '\'':
			delimiter := manifest[i:end]
			if long := strings.Repeat(delimiter, 3); strings.HasPrefix(manifest[i:], long) {
				delimiter = long
			}
			for end = i + len(delimiter); end < len(manifest) && !strings.HasPrefix(manifest[end:], delimiter); end++ {
				if c == '"' && manifest[end] == '\\' {
					end++
				} else if len(delimiter) == 1 && manifest[end] == '\n' {
					break
				}
			}
			end = min(end+len(delimiter), len(manifest))
			for extra := 0; len(delimiter) == 3 && extra < 2 && end < len(manifest) && manifest[end] == c; extra++ {
				end++ // the string can end in two quotes of its own
			}
		}
		out.WriteString(manifest[i:end])
		i = end
	}
	return out.String()
}

// anyCargoTarget is a pattern that leads into every directory.
const anyCargoTarget = "**"

// maxCargoTargetBytes bounds the comparison with the excluded directories. A workspace of 1000 members fits.
const maxCargoTargetBytes = 64 << 10

// cargoListEntries returns the entries of the lists of workspace members and build scripts. An entry or a list that
// cannot be read may lead anywhere.
func cargoListEntries(manifest string) []string {
	var lists []string
	end := 0
	for _, start := range cargoListStartRE.FindAllStringIndex(manifest, -1) {
		list := cargoListRE.FindStringSubmatch(manifest[start[0]:])
		// A triple-quoted member can contain a quote followed by a closing bracket.
		if start[0] < end || list == nil || strings.Contains(list[1], `"""`) || strings.Contains(list[1], "'''") {
			return []string{anyCargoTarget}
		}
		lists, end = append(lists, list[1]), start[0]+len(list[0])
	}
	var entries []string
	for _, list := range lists {
		for _, entry := range tomlStringRE.FindAllString(list, -1) {
			if entry[0] == '"' && hasUnicodeEscape(entry) {
				return []string{anyCargoTarget}
			}
			entries = append(entries, strings.ReplaceAll(entry[1:len(entry)-1], `\`, "/"))
		}
	}
	return entries
}

func (a *scanAccumulator) addCargoTargets(dir string, entries []string) {
	for _, entry := range entries {
		target := path.Join(dir, entry)
		if path.IsAbs(entry) || strings.HasPrefix(target, "../") || strings.Contains(entry, "**") && strings.Contains(entry, "..") {
			target = anyCargoTarget
		}
		if a.cargoTargets[target] {
			continue
		}
		if a.cargoTargetBytes += len(target); a.cargoTargetBytes > maxCargoTargetBytes {
			target = anyCargoTarget
		}
		a.cargoTargets[target] = true
	}
}

// cargoTargetIn reports whether target can lie in the excluded directory dir. A pattern takes dir itself only when dir
// is a crate.
func cargoTargetIn(target, dir string, crate bool) bool {
	exact := false
	for more := true; more; {
		if target == "" {
			return false // the target is above dir
		}
		var pattern, element string
		pattern, target, _ = strings.Cut(target, "/")
		element, dir, more = strings.Cut(dir, "/")
		if pattern == "**" {
			return true
		}
		exact = pattern == element
		if exact || strings.Contains(pattern, "[^") { // Cargo takes this ^ for an ordinary character
			continue
		}
		// Cargo negates a class with !, and path.Match with ^.
		if match, err := path.Match(strings.ReplaceAll(pattern, "[!", "[^"), element); err == nil && !match {
			return false
		}
	}
	return target != "" || exact || crate
}

// hasUnicodeEscape reports whether text holds an escape that can stand for any character. The \x form is TOML 1.1.
func hasUnicodeEscape(text string) bool {
	return strings.Contains(text, `\u`) || strings.Contains(text, `\U`) || strings.Contains(text, `\x`)
}

// cargoMayReferenceOutput conservatively identifies source path declarations in excluded output. The name counts only
// as a whole path component, so src/target.rs does not name target.
func cargoMayReferenceOutput(manifest, output string) bool {
	for line := range strings.Lines(manifest) {
		line = strings.TrimSuffix(line, "\n")
		declares := strings.Contains(line, "path") || strings.Contains(line, "build")
		if hasUnicodeEscape(line) && (declares || !tomlOtherLineRE.MatchString(line)) {
			return true // the escape can stand for a part of the path, or of a quoted key
		}
		if declares && strings.Contains(line, "=") && !tomlFilesRE.MatchString(line) {
			if namesPathComponent(line, output) || strings.Contains(line, `"""`) || strings.Contains(line, "'''") {
				return true
			}
		}
	}
	return false
}

// namesPathComponent reports whether name occurs in line between path separators or quotes. It allocates nothing,
// because a hostile manifest can be one line of maxFileBytes.
func namesPathComponent(line, name string) bool {
	const separators = `/\"'`
	for start := 0; ; {
		i := strings.Index(line[start:], name)
		if i < 0 {
			return false
		}
		i += start
		end := i + len(name)
		if (i == 0 || strings.IndexByte(separators, line[i-1]) >= 0) &&
			(end == len(line) || strings.IndexByte(separators, line[end]) >= 0) {
			return true
		}
		start = i + 1
	}
}

// directoryHasSource reports whether an excluded directory holds at least one supported or unread file, or a
// symlink, which the walk would report. The probe is bounded. Exhausting the budget, or a directory that cannot be read, assumes
// source is present rather than claiming none. markup is true when it saw a file that can only add a reference.
func (w *sourceWalker) directoryHasSource(rootDir *os.Root, dir string) (found, markup bool) {
	const probeBudget = 512
	seen := 0
	_ = fs.WalkDir(rootDir.FS(), dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			found = true
			return fs.SkipAll
		}
		seen++
		if seen > probeBudget {
			found = true
			return fs.SkipAll
		}
		if d != nil && d.IsDir() {
			return nil
		}
		if w.skip.markup != nil && w.skip.markup(p) && d != nil && d.Type().IsRegular() {
			markup = true
			return nil
		}
		if w.supported(p) || slices.Contains(w.skip.unread, strings.ToLower(path.Ext(p))) || d != nil && d.Type()&fs.ModeSymlink != 0 {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found, markup
}

// readThroughRoot reads a file through the confined root handle, bounded by the per-file budget.
func readThroughRoot(rootDir *os.Root, rel string, maxBytes int64) ([]byte, bool) {
	f, err := rootDir.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	// Read one byte past the budget so growth during the read is detectable rather than silently
	// truncating the tail of a file.
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false
	}
	return data, true
}

// readBoundedFile reads one named file directly under dir, used for manifests.
func readBoundedFile(ctx context.Context, dir, name string, maxBytes int64) ([]byte, bool) {
	if ctx == nil || ctx.Err() != nil {
		return nil, false
	}
	rootDir, err := os.OpenRoot(strings.TrimSpace(dir))
	if err != nil {
		return nil, false
	}
	defer func() { _ = rootDir.Close() }()
	info, err := rootDir.Lstat(name)
	if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false
	}
	return readThroughRoot(rootDir, name, maxBytes)
}

// stripLineComments removes single-line comments so a commented-out import cannot become a false
// reference. Block comments are left alone: including one would risk removing real code on a mismatch,
// and an extra reference is the safe direction.
func stripLineComments(body, marker string) string {
	var sb strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if i := strings.Index(line, marker); i >= 0 {
			// Only strip when the marker is not inside a quoted string on that line.
			if strings.Count(line[:i], "\"")%2 == 0 && strings.Count(line[:i], "'")%2 == 0 {
				line = line[:i]
			}
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// commentDialect selects the literal and block-comment rules of one C-family language.
type commentDialect struct {
	nestedBlock    bool // Rust block comments nest
	multilineStr   bool // Rust "..." literals may span lines
	cppRawStrings  bool // C/C++ R"delim(...)delim" literals
	rustRawStrings bool // Rust r#"..."#, br#"..."#, cr#"..."# literals
	csharpStrings  bool // C# verbatim @"..." and interpolated @$"..." forms
}

var (
	cppCommentDialect    = commentDialect{cppRawStrings: true}
	rustCommentDialect   = commentDialect{nestedBlock: true, multilineStr: true, rustRawStrings: true}
	dotNetCommentDialect = commentDialect{csharpStrings: true}
)

// stripComments removes `//` line comments and `/* ... */` block comments in one forward pass that knows
// the language's string and character literals, so a comment marker inside a literal is not a comment and a
// marker inside a comment does not start another comment. Comments are replaced with spaces and every
// newline is kept, so offsets and line numbers are unchanged.
func stripComments(body string, dialect commentDialect) string {
	b := []byte(body)
	n := len(b)
	for i := 0; i < n; {
		switch c := b[i]; {
		case c == '/' && i+1 < n && b[i+1] == '/':
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		case c == '/' && i+1 < n && b[i+1] == '*':
			b[i], b[i+1] = ' ', ' '
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if dialect.nestedBlock && b[i] == '/' && i+1 < n && b[i+1] == '*' {
					depth++
					b[i], b[i+1] = ' ', ' '
					i += 2
					continue
				}
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					depth--
					b[i], b[i+1] = ' ', ' '
					i += 2
					continue
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
		case dialect.rustRawStrings && rustRawStringStart(b, i):
			i = rustRawStringEnd(b, i)
		case dialect.cppRawStrings && c == '"':
			if end, ok := cppRawStringEnd(b, i); ok {
				if end >= n {
					i = n
				} else {
					i = end + 1
				}
				continue
			}
			i = skipQuotedLiteral(b, i, '"', dialect.multilineStr)
		case dialect.csharpStrings && c == '@' && i+1 < n && b[i+1] == '"':
			i = skipCSharpVerbatim(b, i+1)
		case dialect.csharpStrings && c == '@' && i+2 < n && b[i+1] == '$' && b[i+2] == '"':
			i = skipCSharpVerbatim(b, i+2)
		case dialect.csharpStrings && c == '"' && i+2 < n && b[i+1] == '"' && b[i+2] == '"':
			// A C# raw string closes with the same number of quotes that opened it.
			start := i
			i += 3
			for i < n && b[i] == '"' {
				i++
			}
			if offset := bytes.Index(b[i:], b[start:i]); offset >= 0 {
				i += offset + (i - start)
			} else {
				i = n
			}
		case c == '"':
			i = skipQuotedLiteral(b, i, '"', dialect.multilineStr)
		case c == '\'':
			if end, ok := quotedCharEnd(b, i); ok {
				i = end + 1
				continue
			}
			i++
		default:
			i++
		}
	}
	return string(b)
}

// skipQuotedLiteral returns the index just after the closing quote of a "..." literal at quote, or at the
// newline/EOF of an unterminated one (EOF only when multiline). Backslash escapes the next byte, including a
// line continuation.
func skipQuotedLiteral(b []byte, quote int, q byte, multiline bool) int {
	for j := quote + 1; j < len(b); j++ {
		switch b[j] {
		case '\\':
			if j+1 < len(b) {
				j++
			}
		case q:
			return j + 1
		case '\n':
			if !multiline {
				return j + 1
			}
		}
	}
	return len(b)
}

// skipCSharpVerbatim returns the index just after the closing quote of an @"..." string at quote. A doubled
// quote is an escaped quote and the literal may span lines.
func skipCSharpVerbatim(b []byte, quote int) int {
	for j := quote + 1; j < len(b); j++ {
		if b[j] != '"' {
			continue
		}
		if j+1 < len(b) && b[j+1] == '"' {
			j++
			continue
		}
		return j + 1
	}
	return len(b)
}

// rustRawStringStart reports whether i begins a Rust raw string literal: r"...", r#"..."#, br#"..."#, or
// cr#"..."#. A raw identifier r#name does not open one.
func rustRawStringStart(b []byte, i int) bool {
	if i > 0 && isRustIdentByte(b[i-1]) {
		return false
	}
	p := i
	switch b[p] {
	case 'r':
		p++
	case 'b', 'c':
		p++
		if p >= len(b) || b[p] != 'r' {
			return false
		}
		p++
	default:
		return false
	}
	for p < len(b) && b[p] == '#' {
		p++
	}
	return p < len(b) && b[p] == '"'
}

// rustRawStringEnd returns the index just after the closing quote and matching hash count of a Rust raw
// string at i, or len(b) when it is unterminated.
func rustRawStringEnd(b []byte, i int) int {
	p := i
	if b[p] == 'b' || b[p] == 'c' {
		p++
	}
	p++ // the r
	hashes := 0
	for p < len(b) && b[p] == '#' {
		hashes++
		p++
	}
	p++ // the opening quote
	for p < len(b) {
		if b[p] != '"' {
			p++
			continue
		}
		if p+hashes < len(b) {
			match := true
			for k := 1; k <= hashes; k++ {
				if b[p+k] != '#' {
					match = false
					break
				}
			}
			if match {
				return p + hashes + 1
			}
		}
		p++
	}
	return len(b)
}

// quotedCharEnd returns the closing quote index of a single-character literal at i, or ok=false when the
// apostrophe is a C++ digit separator, a Rust lifetime, or an unterminated literal.
func quotedCharEnd(b []byte, i int) (int, bool) {
	j := i + 1
	if j >= len(b) || b[j] == '\n' {
		return 0, false
	}
	if b[j] == '\\' {
		j++
		if j >= len(b) || b[j] == '\n' {
			return 0, false
		}
		switch b[j] {
		case 'x', 'u', 'U':
			if b[j] == 'u' && j+1 < len(b) && b[j+1] == '{' {
				j += 2
				start := j
				for j < len(b) && j-start < 8 && commentHexByte(b[j]) {
					j++
				}
				if j >= len(b) || j == start || b[j] != '}' {
					return 0, false
				}
				j++
			} else {
				j++
				for j < len(b) && commentHexByte(b[j]) {
					j++
				}
			}
		default:
			if b[j] >= '0' && b[j] <= '7' {
				for digits := 0; digits < 3 && j < len(b) && b[j] >= '0' && b[j] <= '7'; digits++ {
					j++
				}
			} else {
				_, size := utf8.DecodeRune(b[j:])
				if size < 1 {
					size = 1
				}
				j += size
			}
		}
	} else {
		_, size := utf8.DecodeRune(b[j:])
		if size < 1 {
			size = 1
		}
		j += size
	}
	if j < len(b) && b[j] == '\'' {
		return j, true
	}
	return 0, false
}

func commentHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// normalizeNames lowercases, trims, sorts and deduplicates a name list.
func normalizeNames(in []string) []string {
	out := make([]string, 0, len(in))
	for _, name := range in {
		if trimmed := strings.ToLower(strings.TrimSpace(name)); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	result := out[:1]
	for _, name := range out[1:] {
		if name != result[len(result)-1] {
			result = append(result, name)
		}
	}
	return result
}

// DirectDependencies returns the dependency names a first-party manifest declares, and whether a
// manifest was found at all.
//
// This is the guard that keeps a TRANSITIVE package out of a Tier-1 answer. A lockfile-derived SBOM is a
// fully resolved graph, so most components are transitive — and first-party source never writes an
// import for a package it receives through a parent. Reporting those as unreferenced would suppress the
// majority of real findings, so a subject that is not a declared direct dependency must not be answered.
func DirectDependencies(ctx context.Context, dir, purlType string) (map[string]bool, bool) {
	limits := defaultScanLimits()
	switch purlType {
	case "cargo":
		content, ok := readBoundedFile(ctx, dir, "Cargo.toml", limits.maxFileBytes)
		if !ok {
			return nil, false
		}
		return cargoDirectDependencies(string(content)), true
	case "composer":
		content, ok := readBoundedFile(ctx, dir, "composer.json", limits.maxFileBytes)
		if !ok {
			return nil, false
		}
		return composerDirectDependencies(content), true
	case "gem":
		content, ok := readBoundedFile(ctx, dir, "Gemfile", limits.maxFileBytes)
		if !ok {
			return nil, false
		}
		return gemfileDirectDependencies(string(content)), true
	case "pypi":
		return pypiDirectDependencies(ctx, dir)
	case "nuget":
		return nugetDirectDependencies(ctx, dir, limits)
	}
	return nil, false
}

// nugetPackageRefRe matches a direct NuGet dependency in an MSBuild project or props file: a
// <PackageReference Include="Name" .../> or a <PackageVersion Include="Name" .../> (central package
// management). The Include attribute may precede or follow other attributes, so it is matched independently.
var nugetPackageRefRe = regexp.MustCompile(`(?is)<Package(?:Reference|Version)\b[^>]*\bInclude\s*=\s*"([^"]+)"`)

// nugetDirectDependencies walks dir for MSBuild project files (*.csproj / *.vbproj / *.fsproj) and central
// package-management props (Directory.Packages.props / Directory.Build.props) and returns the DIRECT NuGet
// package names they declare, lowercased. found=false when no project file is present (no coverage, so the
// analyzer refuses a negative conclusion rather than treating a subject as un-referenced).
func nugetDirectDependencies(ctx context.Context, dir string, limits scanLimits) (map[string]bool, bool) {
	if ctx == nil || ctx.Err() != nil {
		return nil, false
	}
	rootDir, err := os.OpenRoot(strings.TrimSpace(dir))
	if err != nil {
		return nil, false
	}
	defer func() { _ = rootDir.Close() }()
	deps := map[string]bool{}
	anyProject := false
	walkNuGetManifests(ctx, rootDir, limits, isNuGetManifest, func(p string) {
		anyProject = true
		content, ok := readThroughRoot(rootDir, p, limits.maxFileBytes)
		if !ok {
			return
		}
		for _, m := range nugetPackageRefRe.FindAllStringSubmatch(string(content), -1) {
			if name := strings.ToLower(strings.TrimSpace(m[1])); name != "" {
				deps[name] = true
			}
		}
	})
	if !anyProject {
		return nil, false // no project file: the manifest is absent, so no direct-dependency coverage
	}
	return deps, true
}

// walkNuGetManifests calls visit for the files with a wanted name in the directories that the import scan reads. It returns false
// when it could not see all of them.
func walkNuGetManifests(ctx context.Context, rootDir *os.Root, limits scanLimits, wanted func(name string) bool, visit func(p string)) (complete bool) {
	complete = true
	files, entries := 0, 0
	output := newOutputFinder(dotnetSkip, rootDir.FS())
	_ = fs.WalkDir(rootDir.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			complete = false
			return fs.SkipDir
		}
		entries++
		if entries > limits.maxEntries || ctx.Err() != nil {
			complete = false
			return fs.SkipAll
		}
		if d != nil && d.IsDir() {
			// The import scan leaves out hidden directories, so what a project there declares cannot be checked.
			if p != "." && (dotnetSkip.dirs[d.Name()] || strings.HasPrefix(d.Name(), ".") || output.isOutput(p)) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !wanted(d.Name()) {
			return nil
		}
		if files >= limits.maxFiles {
			complete = false
			return fs.SkipAll
		}
		files++
		visit(p)
		return nil
	})
	return complete
}

// isNuGetManifest reports whether a file name is an MSBuild project or a central-package-management props
// file that declares direct NuGet references.
func isNuGetManifest(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".csproj"), strings.HasSuffix(lower, ".vbproj"), strings.HasSuffix(lower, ".fsproj"):
		return true
	case lower == "directory.packages.props", lower == "directory.build.props", lower == "packages.props":
		return true
	}
	return false
}

// cargoDirectDependencies reads the [dependencies] style tables of a Cargo manifest.
func cargoDirectDependencies(body string) map[string]bool {
	out := map[string]bool{}
	section := ""
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			section = strings.Trim(trimmed, "[]")
			continue
		}
		if !strings.HasSuffix(section, "dependencies") {
			continue
		}
		name, _, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		if key := strings.TrimSpace(name); key != "" {
			out[strings.ToLower(key)] = true
		}
	}
	return out
}

// composerDirectDependencies reads require and require-dev.
func composerDirectDependencies(content []byte) map[string]bool {
	var manifest struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	out := map[string]bool{}
	if jsonUnmarshal(content, &manifest) != nil {
		return out
	}
	for _, group := range []map[string]string{manifest.Require, manifest.RequireDev} {
		for name := range group {
			out[strings.ToLower(name)] = true
		}
	}
	return out
}

// gemfileDirectDependencies reads the `gem "name"` declarations of a Gemfile.
func gemfileDirectDependencies(body string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(stripLineComments(body, "#"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "gem ") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "gem"))
		if rest == "" {
			continue
		}
		quote := rest[0]
		if quote != '\'' && quote != '"' {
			continue
		}
		rest = rest[1:]
		if end := strings.IndexByte(rest, quote); end > 0 {
			out[strings.ToLower(rest[:end])] = true
		}
	}
	return out
}

// jsonUnmarshal is a thin alias so the manifest readers above stay easy to read.
func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }
