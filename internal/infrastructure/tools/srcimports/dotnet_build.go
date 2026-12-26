package srcimports

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	maxMSBuildItems     = 1_000_000 // references kept from all files
	maxMSBuildWork      = 5_000_000 // references compared, because each project reads the shared files again
	maxMSBuildValue     = 4_096     // length of a path or property
	maxMSBuildCondition = 1_000     // length of a condition that is evaluated
	maxConditionDepth   = 64        // nested conditions that are evaluated
)

// DotNetProject is a C#, VB or F# project that the import scan covers.
type DotNetProject struct {
	Path           string          // of the project file, relative to the scan root and with slashes
	ReferencesNone bool            // no package, project or file. False when that is unclear.
	Packages       map[string]bool // packages referenced by this project
}

// DotNetBuild is what the MSBuild files below a directory say about the code that the projects use.
type DotNetBuild struct {
	Projects []DotNetProject
	// Packages has the lowercased ids of the packages that the projects reference, without those under a condition that
	// is known to be false.
	Packages map[string]bool
	// OtherCode is true when a project can use code that neither the source nor a restore graph shows: a binary, a
	// project outside the scan, or what an unread file or an MSBuild expression names.
	OtherCode bool
}

// ReadDotNetBuild reads the projects below dir, without those in directories that the import scan leaves out, and the
// files that MSBuild imports into them.
func ReadDotNetBuild(ctx context.Context, dir string) DotNetBuild {
	limits := defaultScanLimits()
	own := newOwnPackages(dir, limits)
	defer own.close()
	build := DotNetBuild{Packages: map[string]bool{}, OtherCode: true}
	if own.root == nil {
		return build
	}
	b := msbuildReader{
		own: own, limits: limits, build: &build, cancelled: func() bool { return ctx.Err() != nil },
		paths: map[string]string{}, byName: map[string][]string{}, files: map[string]*msbuildFile{},
	}
	var binaries []string
	complete := walkNuGetManifests(ctx, own.root, limits, isMSBuildInput, func(p string) {
		if strings.HasSuffix(strings.ToLower(p), ".dll") {
			binaries = append(binaries, strings.ToLower(p))
			return
		}
		lower := strings.ToLower(p)
		b.paths[lower] = p
		b.byName[path.Base(lower)] = append(b.byName[path.Base(lower)], lower)
		if dotnetSkip.manifest(path.Base(p)) {
			build.Projects = append(build.Projects, DotNetProject{Path: p, ReferencesNone: own.project(path.Dir(p)).referencesNone})
		}
	})
	b.binaries = binaries
	for i := range build.Projects {
		if b.unclear || ctx.Err() != nil {
			break
		}
		b.readProject(&build.Projects[i])
	}
	build.OtherCode = b.unclear || !complete || ctx.Err() != nil
	return build
}

func isMSBuildInput(name string) bool {
	switch lower := strings.ToLower(name); path.Ext(lower) {
	case ".props", ".targets", ".projitems", ".dll":
		return true
	default:
		return isNuGetManifest(name)
	}
}

// msbuildReader follows each project through the files that it imports. Paths are compared in lower case, because on
// Windows a reference can differ in case.
type msbuildReader struct {
	own         *ownPackages
	limits      scanLimits
	build       *DotNetBuild
	cancelled   func() bool
	paths       map[string]string       // the MSBuild files of the tree, by lowercased path
	byName      map[string][]string     // their lowercased paths, by base name
	binaries    []string                // lowercased paths
	files       map[string]*msbuildFile // what was read, by path
	items       int
	work        int
	sourceBytes int64
	unclear     bool // a project can use code that is out of sight
}

// msbuildProject is one project with everything it imports.
type msbuildProject struct {
	dir, name   string // of the project file
	packages    map[string]bool
	lateImports bool
	files       map[string]bool
	read        []*msbuildFile
	removed     map[string]*msbuildFile // the file that takes a package away again
	frameworks  []string                // lowercased
	unknown     bool                    // whether an expression can name another framework
	falsehoods  map[*msbuildCondition]bool
}

// readProject adds what the project at p references to the build.
func (b *msbuildReader) readProject(result *DotNetProject) {
	p := result.Path
	result.Packages = map[string]bool{}
	project := msbuildProject{packages: result.Packages, dir: path.Dir(p), name: path.Base(p), files: map[string]bool{p: true}, removed: map[string]*msbuildFile{}, falsehoods: map[*msbuildCondition]bool{}}
	open := []string{p}
	add := func(file string) {
		if !project.files[file] {
			project.files[file] = true
			open = append(open, file)
		}
	}
	// MSBuild imports these on its own, and of the shared files the nearest one.
	if _, err := b.own.root.Lstat(p + ".user"); err == nil {
		add(p + ".user")
	}
	for _, name := range []string{"directory.build.props", "directory.build.targets", "directory.packages.props", "packages.props"} {
		if file := b.above(name, project.dir); file != "" {
			add(file)
		}
	}
	// An import can wait for a property that another file sets, and one that nothing sets comes last.
	type pendingImport struct {
		reference msbuildItem
		file      *msbuildFile
	}
	// Import conditions see the framework at the import site, not the final project settings.
	discovery := msbuildProject{unknown: true, falsehoods: map[*msbuildCondition]bool{}}
	var waiting, resolved []pendingImport
	last := false
	for !b.unclear && len(open)+len(waiting) > 0 {
		if len(open) == 0 {
			var still []pendingImport
			for _, pending := range waiting {
				if _, known := b.resolve(pending.reference.value, pending.file, &project, pending.file.dir); known == pathUnset && !last {
					still = append(still, pending)
					continue
				}
				for _, imported := range b.imported(pending.reference, pending.file, &project) {
					add(imported)
				}
				resolved = append(resolved, pending)
			}
			last = len(still) == len(waiting)
			waiting = still
			continue
		}
		last = false
		p := open[0]
		open = open[1:]
		file := b.file(p)
		if file == nil {
			return
		}
		project.read = append(project.read, file)
		for id := range file.removed {
			project.removed[id] = file
		}
		for _, framework := range file.frameworks {
			if project.unknown {
				break
			}
			if slices.Contains(project.frameworks, framework) {
				continue
			}
			project.frameworks = append(project.frameworks, framework)
			project.unknown = project.unknown || len(project.frameworks) > maxConditionDepth
		}
		project.unknown = project.unknown || file.unknownFramework
		for _, reference := range file.imports {
			if discovery.never(reference.condition) {
				continue
			}
			waiting = append(waiting, pendingImport{reference, file})
		}
	}
	if len(project.read) == 0 {
		b.unclear = true
		return
	}
	// A file that was read later can have set a property once more.
	for _, pending := range resolved {
		for _, imported := range b.imported(pending.reference, pending.file, &project) {
			b.unclear = b.unclear || !project.files[imported]
		}
	}
	for _, file := range project.read[1:] {
		lower := strings.ToLower(file.name)
		if lower == "directory.build.targets" || strings.HasSuffix(lower, ".user") {
			project.lateImports = true
			break
		}
	}
	project.unknown = project.unknown || len(project.frameworks) == 0
	for _, file := range project.read {
		for _, item := range file.items {
			if !b.spend(1 + len(project.dir)/32) {
				return
			}
			b.apply(item, file, &project)
		}
	}
}

func (b *msbuildReader) spend(n int) bool {
	b.work += n
	b.unclear = b.unclear || b.work > maxMSBuildWork || b.cancelled()
	return !b.unclear
}

func (b *msbuildReader) apply(item msbuildItem, file *msbuildFile, project *msbuildProject) {
	if item.kind == msbuildPackage && project.packages[item.value] || project.never(item.condition) {
		return
	}
	switch item.kind {
	case msbuildPackage:
		if by := project.removed[item.value]; by == project.read[0] && by != file && !project.lateImports {
			return
		}
		b.build.Packages[item.value] = true
		project.packages[item.value] = true
	case msbuildProjectFile:
		b.unclear = b.unclear || !b.scanned(item.value, file, project)
	case msbuildSource:
		// A property that nothing sets is the output of the build in most cases.
		p, known := b.resolve(item.value, file, project, project.dir)
		b.unclear = b.unclear || known == pathUnclear || known == pathKnown && (outside(p) || skippedDotNetSource(p))
	case msbuildGlob:
		b.unclear = b.unclear || b.findsBinary(item.value, file, project)
	default:
		b.unclear = true
	}
}

func skippedDotNetSource(p string) bool {
	for _, part := range strings.Split(strings.ToLower(p), "/") {
		if len(part) > 1 && part[0] == '.' || dotnetSkip.output[part] || part == dotnetSkip.installedUnder {
			return true
		}
	}
	return false
}

// findsBinary reports whether the pattern can match a binary.
func (b *msbuildReader) findsBinary(pattern string, file *msbuildFile, project *msbuildProject) bool {
	p, known := b.resolve(pattern, file, project, project.dir)
	switch {
	case known == pathUnclear:
		return true
	case known == pathUnset:
		p = "**/" + strings.TrimLeft(afterProperties(pattern), "/")
	}
	// The walk does not see what lies in these directories, except in those of the project itself.
	around := strings.Split(strings.ToLower(project.dir), "/")
	for i, segment := range strings.Split(strings.ToLower(p), "/") {
		if i < len(around) && around[i] == segment {
			continue
		}
		around = nil
		if len(segment) > 1 && segment[0] == '.' || dotnetSkip.output[segment] || segment == dotnetSkip.installedUnder {
			return true
		}
	}
	expression := globRE(p)
	return slices.ContainsFunc(b.binaries, func(binary string) bool {
		return !b.spend(1+len(p)*len(binary)/128) || expression.MatchString(binary)
	})
}

// file returns the content of the file at p, or nil when it cannot be read.
func (b *msbuildReader) file(p string) *msbuildFile {
	if file, known := b.files[p]; known {
		return file
	}
	var file *msbuildFile
	remaining := b.limits.maxSourceBytes - b.sourceBytes
	if remaining >= 0 && len(b.files) < b.limits.maxFiles {
		if content, ok := readThroughRoot(b.own.root, p, min(b.limits.maxFileBytes, remaining)); ok {
			b.sourceBytes += int64(len(content))
			file = readMSBuildFile(content, p, maxMSBuildItems-b.items)
		}
	}
	if file == nil {
		b.unclear = true
	} else {
		b.items = maxMSBuildItems - file.limit
	}
	b.files[p] = file
	return file
}

// above returns the path of the nearest file called name in dir or a directory above it.
func (b *msbuildReader) above(name, dir string) string {
	name = strings.ToLower(name)
	if len(b.byName[name]) == 0 && isMSBuildInput(name) {
		return ""
	}
	for ; !outside(dir) && b.spend(1+len(dir)/32); dir = path.Dir(dir) {
		p := path.Join(dir, name)
		if file, ok := b.paths[strings.ToLower(p)]; ok {
			return file
		}
		if !isMSBuildInput(name) { // a file that marks a directory, such as global.json
			if !b.spend(100) {
				return ""
			}
			if _, err := b.own.root.Lstat(p); err == nil {
				return p
			}
		}
		if dir == "." {
			break
		}
	}
	return ""
}

// endingWith returns the lowercased paths that end with what stands after the last property of value.
func (b *msbuildReader) endingWith(value string) []string {
	tail := "/" + strings.ToLower(strings.TrimLeft(afterProperties(value), "/"))
	if strings.Contains(tail, "/..") {
		return nil
	}
	tail = path.Clean(tail)
	var out []string
	candidates := b.byName[path.Base(tail)]
	if !b.spend(len(candidates)) {
		return nil
	}
	for _, p := range candidates {
		if strings.HasSuffix("/"+p, tail) {
			out = append(out, p)
		}
	}
	return out
}

func afterProperties(value string) string { return value[strings.LastIndex(value, ")")+1:] }

// scanned reports whether the import scan covers the projects that value names.
func (b *msbuildReader) scanned(value string, file *msbuildFile, project *msbuildProject) bool {
	switch path.Ext(strings.ToLower(value)) {
	case ".esproj", ".njsproj", ".dcproj", ".sqlproj", ".wixproj", ".shproj":
		return true // they have no .NET code
	}
	p, known := b.resolve(value, file, project, project.dir)
	if known == pathUnset {
		return len(b.endingWith(value)) > 0
	}
	if known != pathKnown || outside(p) {
		return false
	}
	if strings.ContainsAny(p, "*?") {
		return !strings.Contains("/"+p, "/.") // the scan leaves out hidden directories
	}
	return b.paths[strings.ToLower(p)] != "" && dotnetSkip.manifest(path.Base(p))
}

// toolchainImportRE matches the imports of what comes with MSBuild, Visual Studio and NuGet.
var toolchainImportRE = regexp.MustCompile(`(?i)^\$\((?:MSBuild\w*(?:Extensions|Tools|Bin|SDKs)Path\w*|MSBuildFrameworkToolsPath|VSToolsPath|VCTargetsPath|UserRootDir)\)`)

// imported returns the files that an import names. What it cannot find makes the build unclear.
func (b *msbuildReader) imported(reference msbuildItem, file *msbuildFile, project *msbuildProject) []string {
	value := reference.value
	if toolchainImportRE.MatchString(value) || !b.spend(1+len(project.dir)/32) {
		return nil
	}
	// Such a condition is there for the case that the file does not exist.
	optional := reference.condition != nil && reference.condition.exists
	p, known := b.resolve(value, file, project, file.dir)
	var found []string
	switch {
	case known == pathUnset:
		for _, lower := range b.endingWith(value) {
			found = append(found, b.paths[lower])
		}
		if len(found) == 0 && optional {
			return nil
		}
	case known == pathUnclear || outside(p):
	case strings.ContainsAny(p, "*?"):
		// The walk leaves out hidden directories, and knows only these extensions.
		switch path.Ext(strings.ToLower(p)) {
		case ".props", ".targets", ".projitems":
		default:
			b.unclear = true
		}
		if strings.Contains("/"+p, "/.") {
			break
		}
		pattern := globRE(p)
		for lower, file := range b.paths {
			if !b.spend(1 + len(p)*len(lower)/128) {
				break
			}
			if pattern.MatchString(lower) {
				found = append(found, file)
			}
		}
	case b.paths[strings.ToLower(p)] != "":
		found = append(found, b.paths[strings.ToLower(p)])
	default:
		_, err := b.own.root.Lstat(p)
		if err == nil {
			found = append(found, p)
		} else if errors.Is(err, fs.ErrNotExist) && optional {
			return nil
		}
	}
	b.unclear = b.unclear || len(found) == 0
	return found
}

type pathState int

const (
	pathUnclear pathState = iota
	pathUnset             // it starts with a property that no file sets
	pathKnown
)

var (
	// These functions search a file in a start directory and the ones above it.
	directoryOfAboveRE = regexp.MustCompile(`(?i)^\$\(\[MSBuild\]::GetDirectoryNameOfFileAbove\(\s*['"` + "`" + `]?([^'"` + "`" + `,\[\]]*)['"` + "`" + `]?\s*,\s*['"` + "`" + `]?([\w.\-]+)['"` + "`" + `]?\s*\)\s*\)`)
	pathOfAboveRE      = regexp.MustCompile(`(?i)^\$\(\[MSBuild\]::GetPathOfFileAbove\(\s*['"` + "`" + `]?([\w.\-]+)['"` + "`" + `]?\s*(?:,\s*['"` + "`" + `]?([^'"` + "`" + `,\[\]]*?)['"` + "`" + `]?\s*)?\)\s*\)$`)
	// These properties have the name of a file, and FullPath its directory as well.
	fileNameRE = regexp.MustCompile(`(?i)\$\(MSBuild(Project|ThisFile)(Name|File|FullPath|)\)`)
	propertyRE = regexp.MustCompile(`^\$\(([A-Za-z_][\w\-]*)\)`)
)

// resolve returns the path from the scan root that value names. A relative one starts at base.
func (b *msbuildReader) resolve(value string, file *msbuildFile, project *msbuildProject, base string) (string, pathState) {
	value = withFileNames(value, file, project)
	for range 8 { // properties that name others
		if !strings.HasPrefix(value, "$(") {
			break
		}
		if m := pathOfAboveRE.FindStringSubmatch(value); m != nil {
			return b.searchAbove(m[1], m[2], file, project)
		}
		if m := directoryOfAboveRE.FindStringSubmatch(value); m != nil {
			p, known := b.searchAbove(m[2], m[1], file, project)
			if known != pathKnown {
				return "", known
			}
			value, base = strings.TrimLeft(value[len(m[0]):], "/"), path.Dir(p)
			break
		}
		m := propertyRE.FindStringSubmatch(value)
		if m == nil {
			return "", pathUnclear
		}
		rest := value[len(m[0]):]
		switch name := strings.ToLower(m[1]); name {
		case "msbuildthisfiledirectory":
			value, base = strings.TrimLeft(rest, "/"), file.dir
		case "msbuildprojectdirectory", "projectdir":
			value, base = strings.TrimLeft(rest, "/"), project.dir
		default:
			if !b.spend(len(project.read)) {
				return "", pathUnclear
			}
			var set *msbuildFile
			var text string
			for _, candidate := range project.read {
				for _, definition := range candidate.properties[name] {
					if !b.spend(1) {
						return "", pathUnclear
					}
					if set != nil && (definition != text || candidate != set) {
						return "", pathUnclear
					}
					set, text = candidate, definition
				}
			}
			if set == nil {
				if strings.HasPrefix(name, "msbuild") {
					return "", pathUnclear // MSBuild itself sets it
				}
				return "", pathUnset
			}
			value, file = withFileNames(text, set, project)+rest, set
			if len(value) > maxMSBuildValue {
				return "", pathUnclear
			}
		}
	}
	if strings.ContainsAny(value, "$@:") || strings.HasPrefix(value, "/") {
		return "", pathUnclear
	}
	return path.Join(base, value), pathKnown
}

// withFileNames puts the names of the project and the file in place of the properties that MSBuild sets to them.
func withFileNames(value string, file *msbuildFile, project *msbuildProject) string {
	return fileNameRE.ReplaceAllStringFunc(value, func(property string) string {
		m := fileNameRE.FindStringSubmatch(property)
		name, directory := project.name, "$(MSBuildProjectDirectory)/"
		if strings.EqualFold(m[1], "ThisFile") {
			name, directory = file.name, "$(MSBuildThisFileDirectory)"
		}
		switch strings.ToLower(m[2]) {
		case "name":
			return strings.TrimSuffix(name, path.Ext(name))
		case "fullpath":
			return directory + name
		case "file":
			return name
		}
		if strings.EqualFold(m[1], "ThisFile") {
			return name
		}
		return property
	})
}

func (b *msbuildReader) searchAbove(name, start string, file *msbuildFile, project *msbuildProject) (string, pathState) {
	dir, known := file.dir, pathKnown
	if start != "" && !strings.Contains(strings.ToLower(start), "fileabove") {
		dir, known = b.resolve(start, file, project, file.dir)
	}
	if known != pathKnown {
		return "", pathUnclear
	}
	if p := b.above(name, dir); p != "" {
		return p, pathKnown
	}
	return "", pathUnset // it can lie above the scan root
}

func outside(p string) bool { return p == ".." || strings.HasPrefix(p, "../") }

// globRE matches the lowercased paths that the MSBuild pattern p names.
func globRE(p string) *regexp.Regexp {
	expression := regexp.QuoteMeta(strings.ToLower(p))
	expression = strings.NewReplacer(`\*\*/`, `(?:.*/)?`, `\*\*`, `.*`, `\*\.\*`, `[^/]*`, `\*`, `[^/]*`, `\?`, `[^/]`).Replace(expression)
	return regexp.MustCompile(`^` + expression + `$`)
}

type msbuildKind int

const (
	msbuildBinary      msbuildKind = iota
	msbuildPackage                 // value is the lowercased id
	msbuildProjectFile             // value is a path, as in all others
	msbuildSource                  // source, when it can lie outside the scan
	msbuildGlob                    // files that can be binaries
	msbuildImport
)

type msbuildItem struct {
	kind      msbuildKind
	value     string
	condition *msbuildCondition // nil when there is none
}

// msbuildCondition is a condition within another one.
type msbuildCondition struct {
	text   string
	parent *msbuildCondition
	depth  int
	exists bool // it or one around it tests whether a file exists
	early  bool // MSBuild evaluates Choose before the project can set the framework
}

// never reports whether the condition is false for each framework of the project.
func (p *msbuildProject) never(condition *msbuildCondition) bool {
	if condition == nil || condition.depth > maxConditionDepth {
		return false
	}
	never, known := p.falsehoods[condition]
	if !known {
		never = p.never(condition.parent) || len(condition.text) <= maxMSBuildCondition && p.isFalse(condition.text, condition.early)
		p.falsehoods[condition] = never
	}
	return never
}

var (
	frameworkEqualsRE   = regexp.MustCompile(`(?i)^\s*'?\$\(TargetFramework(Identifier)?\)'?\s*(==|!=)\s*'?(\.?[a-z][\w.\-]*)'?\s*$`)
	frameworkStartRE    = regexp.MustCompile(`(?i)^\s*'?\$\(TargetFramework\.StartsWith\(\s*['"` + "`" + `]([\w.\-]+)['"` + "`" + `]\s*\)\)'?\s*(?:==\s*'?true'?\s*)?$`)
	desktopFrameworkRE  = regexp.MustCompile(`^net[1-4]\d{0,2}$`)
	modernFrameworkRE   = regexp.MustCompile(`^(?:netcoreapp\d|net\d+\.\d)`)
	standardFrameworkRE = regexp.MustCompile(`^netstandard\d`)
)

// isFalse reports whether text is known to be false. It knows the literal and the comparisons with the framework.
func (p *msbuildProject) isFalse(text string, early bool) bool {
	alternatives, ok := splitCondition(text)
	if !ok {
		return false
	}
	for _, terms := range alternatives {
		if !slices.ContainsFunc(terms, func(term string) bool {
			if strings.HasPrefix(term, "(") && strings.HasSuffix(term, ")") {
				return p.isFalse(term[1:len(term)-1], early)
			}
			return p.isFalseTerm(term, early)
		}) {
			return false
		}
	}
	return true
}

// splitCondition returns the terms of a condition that "and" connects, for each part that "or" connects. It returns
// false when the parentheses do not match.
func splitCondition(text string) (alternatives [][]string, ok bool) {
	word := func(i int) bool {
		return i >= 0 && i < len(text) && (text[i] == '_' || text[i] == '.' || text[i] >= '0' && text[i] <= '9' || text[i]|0x20 >= 'a' && text[i]|0x20 <= 'z')
	}
	var terms []string
	start, depth, quoted := 0, 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth < 0 {
				return nil, false
			}
		case depth == 0 && !word(i-1):
			for _, operator := range []string{"and", "or"} {
				end := i + len(operator)
				if end > len(text) || !strings.EqualFold(text[i:end], operator) || word(end) {
					continue
				}
				terms = append(terms, strings.TrimSpace(text[start:i]))
				start, i = end, end-1
				if operator == "or" {
					alternatives, terms = append(alternatives, terms), nil
				}
				break
			}
		}
	}
	terms = append(terms, strings.TrimSpace(text[start:]))
	return append(alternatives, terms), depth == 0 && !quoted
}

func (p *msbuildProject) isFalseTerm(term string, early bool) bool {
	if strings.EqualFold(strings.Trim(term, "'"), "false") {
		return true
	}
	if p.unknown {
		return false
	}
	if m := frameworkStartRE.FindStringSubmatch(term); m != nil {
		return !slices.ContainsFunc(p.frameworks, func(f string) bool { return strings.HasPrefix(f, strings.ToLower(m[1])) })
	}
	m := frameworkEqualsRE.FindStringSubmatch(term)
	if m == nil {
		return false
	}
	want, equal := strings.ToLower(m[3]), m[2] == "=="
	if early && !equal {
		return false
	}
	return !slices.ContainsFunc(p.frameworks, func(framework string) bool {
		if m[1] != "" {
			switch {
			case desktopFrameworkRE.MatchString(framework):
				framework = ".netframework"
			case modernFrameworkRE.MatchString(framework):
				framework = ".netcoreapp"
			case standardFrameworkRE.MatchString(framework):
				framework = ".netstandard"
			default:
				return true
			}
		}
		return (framework == want) == equal
	})
}

// msbuildFile has the references of one MSBuild file.
type msbuildFile struct {
	dir, name        string
	items            []msbuildItem
	imports          []msbuildItem
	frameworks       []string // lowercased
	unknownFramework bool
	properties       map[string][]string // by lowercased name, with slashes
	removed          map[string]bool     // lowercased ids of packages that another file includes
	limit            int
}

// importPropertyRE matches the properties that name a file to import.
var importPropertyRE = regexp.MustCompile(`^(?:directory(?:buildprops|buildtargets|packagesprops)path|custom(?:before|after)\w+|(?:before|after)microsoftnetsdktargets)$`)

// readMSBuildFile returns nil when content is no well-formed XML, or has more references than limit.
func readMSBuildFile(content []byte, p string, limit int) *msbuildFile {
	// The names that matter are ASCII, so other characters need no decoding.
	content = bytes.ToValidUTF8(bytes.TrimPrefix(content, []byte("\ufeff")), []byte("?"))
	decoder := xml.NewDecoder(bytes.NewReader(content))
	decoder.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
	file := &msbuildFile{dir: path.Dir(p), name: path.Base(p), limit: limit, properties: map[string][]string{}, removed: map[string]bool{}}
	type openElement struct {
		name      string
		condition *msbuildCondition
		inTarget  bool // it runs after the restore
	}
	var open []openElement
	var text []byte  // of the open property
	property := 0    // depth of that property, or 0
	inReference := 0 // depth of the open Reference, or 0
	for file.limit >= 0 {
		token, err := decoder.Token()
		if err == io.EOF && len(open) == 0 {
			for _, item := range file.items {
				if item.kind == msbuildPackage {
					delete(file.removed, item.value) // the file can include the package again
				}
			}
			return file
		}
		if err != nil {
			return nil
		}
		switch token := token.(type) {
		case xml.StartElement:
			element := openElement{name: strings.ToLower(token.Name.Local)}
			if len(open) > 0 {
				element.condition, element.inTarget = open[len(open)-1].condition, open[len(open)-1].inTarget
			}
			element.inTarget = element.inTarget || element.name == "target"
			if condition := strings.TrimSpace(attribute(token, "Condition")); condition != "" || element.name == "otherwise" {
				inner := &msbuildCondition{text: condition, parent: element.condition, depth: 1}
				inner.exists = strings.Contains(strings.ToLower(condition), "exists")
				inner.early = element.name == "when"
				if outer := element.condition; outer != nil {
					inner.depth, inner.exists = outer.depth+1, inner.exists || outer.exists
				}
				element.condition = inner
			}
			open = append(open, element)
			if element.name == "reference" && inReference == 0 {
				inReference = len(open)
			}
			if inReference > 0 && (element.name == "hintpath" || attribute(token, "HintPath") != "") {
				file.add(msbuildBinary, "", element.condition)
			}
			if property == 0 && len(open) > 1 && open[len(open)-2].name == "propertygroup" {
				property, text = len(open), nil
			}
			if element.name == "import" && attribute(token, "Sdk") == "" {
				clear(file.removed)
				for value := range strings.SplitSeq(attribute(token, "Project"), ";") {
					file.add(msbuildImport, value, element.condition)
				}
			}
			if element.name == "packagereference" && element.condition == nil && !element.inTarget {
				for id := range strings.SplitSeq(strings.ToLower(attribute(token, "Remove")), ";") {
					file.limit--
					file.removed[strings.TrimSpace(id)] = true
				}
			}
			file.item(element.name, attribute(token, "Include"), element.condition, element.inTarget)
		case xml.CharData:
			if property > 0 {
				text = append(text, token...)
			}
		case xml.EndElement:
			if property == len(open) {
				file.property(open[property-1].name, string(text), open[property-1].condition)
				property = 0
			}
			if inReference == len(open) {
				inReference = 0
			}
			open = open[:len(open)-1]
		}
	}
	return nil
}

func (f *msbuildFile) add(kind msbuildKind, value string, condition *msbuildCondition) {
	f.limit--
	if f.limit < 0 {
		return
	}
	if len(value) > maxMSBuildValue {
		kind, value = msbuildBinary, ""
	}
	if kind != msbuildPackage {
		value = msbuildText(value)
	}
	item := msbuildItem{kind: kind, value: value, condition: condition}
	if kind == msbuildImport {
		f.imports = append(f.imports, item)
	} else {
		f.items = append(f.items, item)
	}
}

// msbuildText returns value without escapes, and with slashes.
func msbuildText(value string) string {
	if decoded, err := url.PathUnescape(value); err == nil {
		value = decoded
	}
	return strings.ReplaceAll(strings.TrimSpace(value), `\`, "/")
}

func (f *msbuildFile) property(name, value string, condition *msbuildCondition) {
	switch name {
	case "targetframework", "targetframeworks":
		if len(value) > maxMSBuildValue {
			f.unknownFramework = true
			return
		}
		for framework := range strings.SplitSeq(strings.ToLower(value), ";") {
			switch framework = strings.TrimSpace(framework); {
			case framework == "" || framework == "$(targetframework)" || framework == "$(targetframeworks)":
			case strings.Contains(framework, "$") || len(f.frameworks) >= maxConditionDepth:
				f.unknownFramework = true
			default:
				f.frameworks = append(f.frameworks, framework)
			}
		}
	default:
		if importPropertyRE.MatchString(name) && strings.TrimSpace(value) != "" {
			clear(f.removed)
			f.add(msbuildImport, value, condition)
		}
		if f.limit--; len(value) > maxMSBuildValue {
			value = "$(...)" // unclear
		}
		f.properties[name] = append(f.properties[name], msbuildText(value))
	}
}

var (
	// frameworkAssemblyRE matches the assemblies of .NET and Visual Studio, which use no package.
	frameworkAssemblyRE = regexp.MustCompile(`(?i)^(?:mscorlib|netstandard|system|microsoft\.(?:csharp|visualbasic|visualc|visualstudio|win32|jscript|build|activities|transactions|aspnetcore|extensions|office)|windowsbase|windowsformsintegration|windows|presentation\w*|uiautomation\w*|reachframework|accessibility|sysglobl|cscompmgd|stdole|envdte\w*)(?:[.,]|\s*$)[^*/\\]*$`)
	// buildOutputRE matches what the build itself writes, from the source and packages that are known.
	buildOutputRE = regexp.MustCompile(`(?i)^\$\((?:OutputPath|OutDir|TargetDir|TargetPath|BaseOutputPath|PublishDir|IntermediateOutputPath|BaseIntermediateOutputPath)\)`)
)

func (f *msbuildFile) item(name, include string, condition *msbuildCondition, inTarget bool) {
	if include == "" {
		return
	}
	for value := range strings.SplitSeq(include, ";") {
		value = strings.TrimSpace(value)
		if value == "" || f.limit < 0 {
			continue
		}
		lower := strings.ToLower(value)
		switch name {
		case "packagereference", "globalpackagereference":
			if inTarget {
				continue
			}
			if isUnresolvedMSBuild(value) {
				f.add(msbuildBinary, "", condition)
			} else {
				f.add(msbuildPackage, lower, condition)
			}
		case "projectreference":
			if !inTarget {
				f.add(msbuildProjectFile, value, condition)
			}
		case "reference":
			if !frameworkAssemblyRE.MatchString(value) {
				f.add(msbuildBinary, "", condition)
			}
		case "compile", "page", "applicationdefinition", "avaloniaresource", "avaloniaxaml", "mauixaml":
			if strings.Contains(value, "..") || strings.Contains(value, "$(") || skippedDotNetSource(strings.ReplaceAll(value, `\`, "/")) {
				f.add(msbuildSource, value, condition)
			}
		case "analyzer", "packageversion", "embeddedresource": // no code that the application runs
		default:
			if buildOutputRE.MatchString(value) {
				continue
			}
			if strings.HasSuffix(lower, ".dll") || strings.HasSuffix(lower, "%2edll") {
				f.add(msbuildBinary, "", condition)
			} else if ext := path.Ext(strings.ReplaceAll(value, `\`, "/")); strings.ContainsAny(value, "*?") && (ext == "" || strings.ContainsAny(ext, "*?$)")) {
				f.add(msbuildGlob, value, condition)
			}
		}
	}
}

func attribute(element xml.StartElement, name string) string {
	for _, a := range element.Attr {
		if strings.EqualFold(a.Name.Local, name) {
			return a.Value
		}
	}
	return ""
}
