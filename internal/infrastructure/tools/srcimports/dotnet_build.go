package srcimports

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"maps"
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
	maxVersionLength    = 256       // length of a package version
	maxTagLength        = 20        // length of a tag that is kept, longer than ItemDefinitionGroup
	maxVersionTexts     = 4         // versions kept from one element
)

// DotNetProject is a C#, VB or F# project that the import scan covers.
type DotNetProject struct {
	Path           string          // of the project file, relative to the scan root and with slashes
	ReferencesNone bool            // no package, project or file. False when that is unclear.
	Packages       map[string]bool // packages referenced by this project
	// Asked has what the project asks for, by lowercased target framework. It is under "" when the frameworks are not
	// certain.
	Asked map[string]AskedPackages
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

// AskedPackages are the packages and projects that a project asks for when it builds for one framework.
type AskedPackages struct {
	Packages map[string]AskedVersion // by lowercased id
	Projects []AskedProject          // the scanned projects that take part in the restore
	// Changed has sets with the lowercased ids of packages whose PrivateAssets something other than a reference sets, or
	// "" when that can be each package. The SDK also adds packages, which are not in Packages.
	Changed []map[string]bool
}

// AskedProject is a reference to a project.
type AskedProject struct {
	// Paths has the lowercased paths that the reference can name. They are several when a property is not known, and none
	// when it is not certain what the project references.
	Paths   []string
	Privacy Privacy
}

// AskedVersion is the version that a project asks for of a package.
type AskedVersion struct {
	Version string // or a range, and "" when it is not certain
	Privacy Privacy
}

// ReadDotNetBuild reads the projects below dir, without those in directories that the import scan leaves out, and the
// files that MSBuild imports into them.
func ReadDotNetBuild(ctx context.Context, dir string) DotNetBuild {
	build, _ := readDotNetBuild(ctx, dir)
	return build
}

// readDotNetBuild also returns the work that it took, see spend.
func readDotNetBuild(ctx context.Context, dir string) (DotNetBuild, int) {
	limits := defaultScanLimits()
	own := newOwnPackages(dir, limits)
	defer own.close()
	build := DotNetBuild{Packages: map[string]bool{}, OtherCode: true}
	if own.root == nil {
		return build, 0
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
		b.unclear = b.unclear || b.paths[lower] != "" // the file system decides which of the two MSBuild reads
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
	return build, b.work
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
	evaluated   int  // characters of long conditions that spend has not charged yet
}

// msbuildProject is one project with everything it imports.
type msbuildProject struct {
	dir, name     string // of the project file
	packages      map[string]bool
	asked         map[string]AskedPackages
	references    []projectReference
	changes       []projectChange
	expanded      map[string]string // the versions that expressions stand for
	lateImports   bool
	files         map[string]bool
	unsure        map[string]bool // those that MSBuild may leave out
	read          []*msbuildFile
	excluded      map[*msbuildReference]map[string]bool
	phases        map[*msbuildFile]int    // when MSBuild reads a file, see readPhases
	usual         bool                    // whether MSBuild reads the files in the usual order
	hidesProjects bool                    // whether a file does
	defaults      []*msbuildFile          // those with projectDefaults
	importers     map[string][]string     // the files that import a file, by path
	removed       map[string]*msbuildFile // the file that takes a package away again
	frameworks    []string                // lowercased
	unknown       bool                    // whether an expression can name another framework
	identifierSet bool                    // a project or import can override the identifier inferred from the framework
	noCentral     bool                    // whether the central versions can be off
	early         *msbuildProject         // the project with all of its frameworks, when this one has a single one
	falsehoods    map[*msbuildCondition]bool
	evaluated     *int // of the reader
}

type projectReference struct {
	paths     []string // lowercased: the scanned projects of which it names one
	condition *msbuildCondition
	file      *msbuildFile
	settings  msbuildReference
	phase     int
}

// projectChange is an element that removes or updates the references to projects.
type projectChange struct {
	paths     map[string]bool // lowercased
	all       bool
	certain   bool // whether it names exactly these
	condition *msbuildCondition
	file      *msbuildFile
	following int // the index of the first reference after it, when that is in the same file
	settings  *msbuildReference
	phase     int
}

// readProject adds what the project at p references to the build.
func (b *msbuildReader) readProject(result *DotNetProject) {
	p := result.Path
	result.Packages, result.Asked = map[string]bool{}, map[string]AskedPackages{}
	project := msbuildProject{packages: result.Packages, asked: result.Asked, expanded: map[string]string{}, dir: path.Dir(p), name: path.Base(p), files: map[string]bool{p: true}, unsure: map[string]bool{}, excluded: map[*msbuildReference]map[string]bool{}, importers: map[string][]string{}, removed: map[string]*msbuildFile{}, falsehoods: map[*msbuildCondition]bool{}, evaluated: &b.evaluated}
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
	for _, name := range []string{"Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "Packages.props"} {
		if file := b.above(name, project.dir); file != "" {
			project.unsure[file] = path.Base(file) != name && name != "Packages.props" // it depends on the file system
			add(file)
		}
	}
	// An import can wait for a property that another file sets, and one that nothing sets comes last.
	type pendingImport struct {
		reference msbuildItem
		file      *msbuildFile
	}
	// Import conditions see the framework at the import site, not the final project settings.
	discovery := msbuildProject{name: project.name, unknown: true, falsehoods: map[*msbuildCondition]bool{}, evaluated: &b.evaluated}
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
				unsure := !b.surelyImported(pending.reference, pending.file, &project)
				found, folded := b.imported(pending.reference, pending.file, &project)
				unsure = unsure || folded
				for _, imported := range found {
					project.unsure[imported] = unsure && (!project.files[imported] || project.unsure[imported])
					project.importers[imported] = append(project.importers[imported], pending.file.path())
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
		project.identifierSet = project.identifierSet || len(file.properties["targetframeworkidentifier"]) != 0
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
			skip := discovery.never(reference.condition)
			if !b.spend(0) {
				return
			}
			if skip {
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
		found, _ := b.imported(pending.reference, pending.file, &project)
		for _, imported := range found {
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
	b.addAsked(&project)
}

// frameworks returns the possible frameworks of the project, or nil when they are not certain.
func (b *msbuildReader) frameworks(project *msbuildProject) map[string]struct{} {
	files := project.read
	if project.replacesFrameworks() {
		files = files[:1]
	}
	frameworks := map[string]struct{}{}
	independent := msbuildProject{name: project.name, unknown: true, falsehoods: map[*msbuildCondition]bool{}, evaluated: &b.evaluated}
	for _, file := range files {
		for _, set := range file.frameworkSets {
			skip := independent.never(set.condition)
			if !b.spend(0) {
				return nil
			}
			if skip {
				continue
			}
			for part := range strings.SplitSeq(set.text, ";") {
				if part = strings.TrimSpace(part); part == "" || ownFrameworksRE.MatchString(part) {
					continue
				}
				value := b.expand(part, project)
				if value == "" {
					return nil
				}
				for name := range strings.SplitSeq(strings.ToLower(value), ";") {
					if name = strings.TrimSpace(name); name == "" {
						continue
					}
					frameworks[name] = struct{}{}
					if len(frameworks) > maxConditionDepth {
						return nil
					}
				}
			}
		}
	}
	if len(frameworks) > 0 {
		return frameworks
	}
	// Projects without an SDK have only this.
	version, sure := b.sureProperty("targetframeworkversion", project)
	if version = strings.TrimSpace(version); !sure || !desktopVersionRE.MatchString(version) {
		return nil
	}
	return map[string]struct{}{"net" + strings.ReplaceAll(version[1:], ".", ""): {}}
}

var (
	ownFrameworksRE  = regexp.MustCompile(`(?i)^\$\(TargetFrameworks?\)$`)
	desktopVersionRE = regexp.MustCompile(`^[vV][1-4](?:\.\d){1,2}$`)
)

// replacesFrameworks reports whether the project file sets its frameworks anew after the files that come before it.
func (p *msbuildProject) replacesFrameworks() bool {
	own := p.read[0].setsFramework
	if own != "targetframework" && own != "targetframeworks" {
		return false
	}
	return !slices.ContainsFunc(p.read[1:], func(file *msbuildFile) bool {
		if len(file.frameworkSets) == 0 {
			return false
		}
		name := strings.ToLower(file.name)
		early := name == "directory.build.props" || name == "directory.packages.props"
		return !early || own == "targetframework" && file.setsFramework != own
	})
}

// surelyImported reports whether MSBuild imports the file, and that file, in any case.
func (b *msbuildReader) surelyImported(reference msbuildItem, file *msbuildFile, project *msbuildProject) bool {
	if reference.condition != nil || project.unsure[file.path()] {
		return false
	}
	value := reference.value
	for range 8 { // as in resolve
		if surePathRE.MatchString(value) {
			return true
		}
		m := propertyRE.FindStringSubmatch(value)
		if m == nil {
			return false
		}
		text, sure := b.sureProperty(strings.ToLower(m[1]), project)
		if value = text + value[len(m[0]):]; !sure || len(value) > maxMSBuildValue {
			return false
		}
	}
	return false
}

// sureProperty returns the value that the property has in any case.
func (b *msbuildReader) sureProperty(name string, project *msbuildProject) (string, bool) {
	text, set, state := b.property(name, project)
	return text, state == pathKnown && !set.conditional[name] && !project.unsure[set.path()]
}

// addAsked adds what the project asks for, for each framework.
func (b *msbuildReader) addAsked(project *msbuildProject) {
	defer func() {
		if !b.spend(0) {
			clear(project.asked)
		}
	}()
	if !b.spend(0) {
		return
	}
	var files []*msbuildFile
	pins := false
	only := func(file *msbuildFile, name, usual string) bool {
		return !slices.ContainsFunc(file.properties[name], func(value string) bool { return !strings.EqualFold(strings.TrimSpace(value), usual) })
	}
	ids := maps.Clone(project.packages)
	for _, file := range project.read {
		if len(file.versions) > 0 || file.hidesPackages {
			files = append(files, file)
		}
		for _, id := range file.addedByTargets {
			ids[id] = true
		}
		// A central version then counts for packages that no project references.
		pins = pins || !only(file, "centralpackagetransitivepinningenabled", "false")
		project.noCentral = project.noCentral || !only(file, "managepackageversionscentrally", "true")
	}
	project.phases = b.readPhases(project)
	project.usual = !slices.ContainsFunc(project.read, func(file *msbuildFile) bool { return !file.usual })
	for _, file := range project.read {
		project.hidesProjects = project.hidesProjects || file.hidesProjects
		if len(file.projectDefaults) > 0 {
			project.defaults = append(project.defaults, file)
		}
	}
	b.orderChanges(project)
	frameworks := b.frameworks(project)
	if b.unclear {
		return
	}
	if frameworks == nil {
		frameworks = map[string]struct{}{"": {}}
	}
	for framework := range frameworks {
		if !b.spend(0) {
			return
		}
		one := *project
		one.frameworks, one.early = []string{framework}, project
		one.falsehoods = map[*msbuildCondition]bool{}
		one.unknown = framework == "" || len(project.frameworks) == 0 && !slices.ContainsFunc(project.read, func(file *msbuildFile) bool { return len(file.frameworkSets) > 0 })
		packages := map[string]AskedVersion{}
		for id := range ids {
			cost := 0
			if len(files) == 0 {
				cost = 1
			}
			if !b.spend(cost) {
				return
			}
			version, asked := b.version(id, files, &one)
			if b.unclear {
				return
			}
			if pins || framework == "" {
				version.Version = ""
			}
			if asked {
				packages[id] = version
			}
		}
		asked := AskedPackages{Packages: packages}
		for _, file := range files {
			for condition, ids := range file.changed {
				never := one.never(condition)
				if !b.spend(1) {
					return
				}
				if !never {
					asked.Changed = append(asked.Changed, ids)
				}
			}
		}
		references := b.changedReferences(project, &one)
		if b.unclear {
			return
		}
		defaults := b.defaults(project, &one)
		for i := range references {
			reference := &references[i]
			cost := 1
			if reference.condition != nil {
				cost += len(reference.condition.text) / 16
			}
			if !b.spend(cost) {
				return
			}
			if !one.never(reference.condition) {
				asked.Projects = append(asked.Projects, AskedProject{reference.paths, project.projectPrivacy(reference, &one, defaults)})
			}
		}
		project.asked[framework] = asked
	}
}

// version returns the version that a project with one framework asks for, and whether it asks for the package. A version
// that stands on the only reference counts. Otherwise all versions that can apply have to agree, because nothing here
// tells which of them MSBuild evaluates last. It is "" when they do not.
func (b *msbuildReader) version(id string, files []*msbuildFile, project *msbuildProject) (version AskedVersion, asked bool) {
	var all []string
	var reference *msbuildVersion
	var statements []assetsStatement
	hidden := false
	references := 0
	for _, file := range files {
		hidden = hidden || file.hidesPackages
		for _, id := range []string{id, anyPackage} {
			for _, element := range file.versions[id] {
				if !b.spend(1 + len(element.texts)) {
					return AskedVersion{}, true
				}
				if project.never(element.condition) {
					continue
				}
				if !element.central {
					references, reference = references+1, element
					asked = asked || element.includes
					if element.includes || element.assets.value != privacyUnset {
						statements = append(statements, assetsStatement{&element.assets, file, element.includes})
					}
				}
				for _, text := range element.texts {
					all = append(all, b.expand(text, project))
				}
				// Such a version can be missing, or belong to another package.
				if len(element.texts) > 0 && (id == anyPackage || element.central && project.noCentral || !element.central && !element.includes && (element.condition != nil || project.unsure[file.path()])) {
					all = append(all, "")
				}
			}
		}
		if !b.spend(1) {
			return AskedVersion{}, true
		}
	}
	if references == 1 && len(reference.texts) == 1 && !strings.Contains(reference.texts[0], "$(") {
		all = reference.texts
	}
	if slices.Sort(all); len(slices.Compact(all)) == 1 {
		version.Version = all[0]
	}
	if version.Privacy = PrivacyUnknown; !hidden && !(asked && project.changedBySDK(id, statements)) {
		version.Privacy = project.privacy(statements)
	}
	return version, asked
}

// expand returns the version that text stands for, or "" when that is not certain. A property that names another one is
// not, because it has the value from the place where it is set.
func (b *msbuildReader) expand(text string, project *msbuildProject) string {
	if !strings.Contains(text, "$(") {
		return text
	}
	if value, done := project.expanded[text]; done {
		return value
	}
	known := true
	value := versionPropertyRE.ReplaceAllStringFunc(text, func(property string) string {
		text, sure := "", false
		if known {
			text, sure = b.sureProperty(strings.ToLower(property[2:len(property)-1]), project)
		}
		known = known && sure && len(text) <= maxVersionLength
		return text
	})
	if value = strings.TrimSpace(value); !known || strings.ContainsAny(value, "$@%") {
		value = ""
	}
	project.expanded[text] = value
	return value
}

var (
	versionPropertyRE = regexp.MustCompile(`\$\([A-Za-z_][\w\-]*\)`)
	defaultValueRE    = regexp.MustCompile(`^\s*'?\$\(([\w\-]+)\)'?\s*==\s*''\s*$`)
	// These paths depend on no property that a file sets.
	surePathRE = regexp.MustCompile(`(?i)^(?:\$\(MSBuild(?:ThisFile|Project)Directory\)|\$\(\[MSBuild\]::GetPathOfFileAbove\([^$]*(?:\$\(MSBuildThisFileDirectory\)[^$]*)?\))?[^$]*$`)
)

func (b *msbuildReader) spend(n int) bool {
	b.work += n + b.evaluated/charactersPerStep
	b.evaluated %= charactersPerStep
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
		if !b.unclear {
			b.addReference(item, file, project)
		}
	case msbuildProjectChange:
		change := projectChange{file: file, following: len(project.references), settings: item.reference}
		change.all = strings.EqualFold(item.value, "@(ProjectReference)")
		change.certain = change.all
		if !change.all {
			var paths []string
			paths, change.certain = b.referencedProjects(item.value, file, project)
			change.all = !change.certain && len(paths) == 0
			change.paths = make(map[string]bool, len(paths))
			for _, p := range paths {
				change.paths[p] = true
			}
		}
		change.condition = item.condition
		project.changes = append(project.changes, change)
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
	expression := b.glob(strings.ToLower(p))
	if expression == nil {
		return true
	}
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
	written, folded := name, ""
	name = strings.ToLower(name)
	if len(b.byName[name]) == 0 && isMSBuildInput(name) {
		return ""
	}
	for ; !outside(dir) && b.spend(1+len(dir)/32); dir = path.Dir(dir) {
		p := path.Join(dir, name)
		if file, ok := b.paths[strings.ToLower(p)]; ok {
			exact := path.Base(file) == written
			if folded != "" && exact {
				b.unclear = true // the file system decides which of the two MSBuild reads
			}
			if folded = cmp.Or(folded, file); exact {
				return folded
			}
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
	return folded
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

// excludedProjects returns the projects that the element surely excludes.
func (b *msbuildReader) excludedProjects(reference *msbuildReference, file *msbuildFile, project *msbuildProject) map[string]bool {
	excluded, known := project.excluded[reference]
	if known {
		return excluded
	}
	excluded = map[string]bool{}
	project.excluded[reference] = excluded
	for value := range strings.SplitSeq(reference.exclude, ";") {
		if !b.spend(1 + len(value)/32) {
			break
		}
		if len(value) > maxMSBuildValue {
			continue
		}
		if value = msbuildText(value); value == "" {
			continue
		}
		if paths, certain := b.referencedProjects(value, file, project); certain {
			for _, p := range paths {
				excluded[p] = true
			}
		}
	}
	return excluded
}

// addReference adds the scanned projects that item references. Those outside the scan have no restore graph to compare.
func (b *msbuildReader) addReference(item msbuildItem, file *msbuildFile, project *msbuildProject) {
	paths, certain := b.referencedProjects(item.value, file, project)
	if certain && item.reference.exclude != "" {
		excluded := b.excludedProjects(item.reference, file, project)
		paths = slices.DeleteFunc(paths, func(p string) bool { return excluded[p] })
	}
	if !b.spend(4 * len(paths)) {
		return
	}
	reference := projectReference{paths: paths, condition: item.condition, file: file, settings: *item.reference}
	if !certain && len(paths) > 0 {
		project.references = append(project.references, reference)
		return
	}
	for i := range paths {
		reference.paths = paths[i : i+1]
		project.references = append(project.references, reference)
	}
}

const unknownPhase = 3

// readPhases returns when MSBuild reads the files of the project: 0 for those before the project file, 1 for the
// project file, and 2 for those after it. The order of the other files is not known.
func (b *msbuildReader) readPhases(project *msbuildProject) map[*msbuildFile]int {
	root := project.read[0].path()
	phases := map[string]int{root: 1}
	ownSDK := slices.ContainsFunc(project.read, func(file *msbuildFile) bool { return file.ownSDK })
	for name, phase := range map[string]int{"Directory.Build.props": 0, "Directory.Build.targets": 2} {
		off := slices.ContainsFunc(project.read, func(file *msbuildFile) bool {
			return len(file.properties["import"+strings.ToLower(strings.ReplaceAll(name, ".", ""))]) > 0
		})
		if p := b.above(name, project.dir); p != "" && !off && !ownSDK {
			phases[p] = phase
		}
	}
	for _, file := range project.read[1:] {
		p := file.path()
		phase, known := phases[p]
		for _, importer := range project.importers[p] {
			by, read := phases[importer]
			if !read || by == 1 || known && by != phase {
				by = unknownPhase
			}
			phase, known = by, true
		}
		if known {
			phases[p] = phase
		}
	}
	byFile := make(map[*msbuildFile]int, len(project.read))
	for _, file := range project.read {
		phase, known := phases[file.path()]
		if !known {
			phase = unknownPhase
		}
		byFile[file] = phase
	}
	return byFile
}

// always reports whether the condition surely holds. It knows conditions with one comparison.
func (p *msbuildProject) always(condition *msbuildCondition) bool {
	if condition != nil && condition.depth > 8 {
		return false
	}
	for ; condition != nil; condition = condition.parent {
		if condition.early || len(condition.text) > maxMSBuildCondition {
			return false
		}
		if holds, known := p.nameTerm(condition.text); known && holds {
			continue
		}
		negated := strings.Replace(condition.text, "==", "!=", 1)
		if negated == condition.text {
			negated = strings.Replace(condition.text, "!=", "==", 1)
		}
		scan := conditionScan{text: negated}
		if negated == condition.text || !scan.evaluate(p, false, true) {
			return false
		}
	}
	return true
}

// orderChanges sorts the changes by the time at which MSBuild reads them.
func (b *msbuildReader) orderChanges(project *msbuildProject) {
	if len(project.changes) == 0 {
		return
	}
	for i := range project.references {
		project.references[i].phase = project.phases[project.references[i].file]
	}
	for i := range project.changes {
		project.changes[i].phase = project.phases[project.changes[i].file]
	}
	slices.SortStableFunc(project.changes, func(x, y projectChange) int { return cmp.Compare(x.phase, y.phase) })
}

// changedReferences applies the elements that remove or update references for one framework, and drops the references
// that NuGet leaves out because the build does not use their output. A reference that a change can concern, but not
// surely, has no paths.
func (b *msbuildReader) changedReferences(project, one *msbuildProject) []projectReference {
	// The SDK for the host of an Aspire application leaves the output of the projects out that it starts.
	aspire := slices.ContainsFunc(project.read, func(file *msbuildFile) bool { return file.aspire && !project.unsure[file.path()] })
	if len(project.changes) == 0 && !aspire && !slices.ContainsFunc(project.references, func(r projectReference) bool { return r.settings.output != "" }) {
		return project.references
	}
	leftOut := func(settings msbuildReference) bool {
		started := aspire && settings.output == "" && (settings.resource == "" || strings.EqualFold(settings.resource, "true"))
		return started || strings.EqualFold(settings.output, "false")
	}
	references := slices.Clone(project.references)
	names := 1
	for _, reference := range references {
		names += len(reference.paths)
	}
	dropped, unsure := make([]bool, len(references)), make([]bool, len(references))
	var added []projectReference
	for _, change := range project.changes {
		cost := names
		for condition, depth := change.condition, 0; condition != nil && depth < 9; condition, depth = condition.parent, depth+1 {
			cost += len(condition.text) / 16
		}
		if !b.spend(cost) {
			return nil
		}
		settings := change.settings
		if one.never(change.condition) || !settings.removes && !settings.adds && settings.output == "" && settings.resource == "" {
			continue
		}
		if settings.adds {
			if change.all || len(change.paths) > 0 {
				added = append(added, projectReference{condition: change.condition})
			}
			continue
		}
		sure := change.certain && one.always(change.condition)
		for i := range references {
			reference := &references[i]
			known := reference.phase != unknownPhase && change.phase != unknownPhase
			before, after := known && reference.phase < change.phase, known && reference.phase > change.phase
			if reference.file == change.file {
				before, after = i < change.following, i >= change.following
			}
			if after || !change.all && !slices.ContainsFunc(reference.paths, func(p string) bool { return change.paths[p] }) {
				continue
			}
			sure := sure && before && (change.all || len(reference.paths) == 1)
			if settings.removes {
				dropped[i], unsure[i] = dropped[i] || sure, unsure[i] || !sure
				continue
			}
			changed := reference.settings
			changed.output, changed.resource = cmp.Or(settings.output, changed.output), cmp.Or(settings.resource, changed.resource)
			if !sure {
				unsure[i] = unsure[i] || leftOut(changed) != leftOut(reference.settings)
				continue
			}
			reference.settings = changed
		}
	}
	kept := references[:0]
	for i, reference := range references {
		if unsure[i] && !dropped[i] {
			reference.paths = nil
		} else if dropped[i] || leftOut(reference.settings) {
			continue
		}
		kept = append(kept, reference)
	}
	return append(kept, added...)
}

// referencedProjects returns the lowercased paths of the scanned projects that value names. When it is not certain, value
// names one of them, but not which.
func (b *msbuildReader) referencedProjects(value string, file *msbuildFile, project *msbuildProject) (paths []string, certain bool) {
	p, known := b.resolve(value, file, project, project.dir)
	switch {
	case known == pathUnset:
		for _, lower := range b.endingWith(value) {
			if dotnetSkip.manifest(path.Base(lower)) {
				paths = append(paths, lower)
			}
		}
		return paths, false
	case known != pathKnown:
		return nil, false
	case strings.ContainsAny(p, "*?"):
		pattern := b.glob(strings.ToLower(p))
		if pattern == nil {
			return nil, false
		}
		for lower := range b.paths {
			if !b.spend(1 + len(p)*len(lower)/128) {
				break
			}
			if dotnetSkip.manifest(path.Base(lower)) && pattern.MatchString(lower) {
				paths = append(paths, lower)
			}
		}
	case b.paths[strings.ToLower(p)] != "":
		paths = append(paths, strings.ToLower(p))
	}
	return paths, true
}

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
var toolchainImportRE = regexp.MustCompile(`(?i)^\$\((?:MSBuild\w*(?:Extensions|Tools|Bin|SDKs)Path\w*|MSBuildFrameworkToolsPath|VSToolsPath|VCTargetsPath|UserRootDir|RoslynTargetsPath)\)`)

// imported returns the files that an import names, and whether a pattern matches one of them only where the file system
// ignores the case. What it cannot find makes the build unclear.
func (b *msbuildReader) imported(reference msbuildItem, file *msbuildFile, project *msbuildProject) (found []string, folded bool) {
	value := reference.value
	if toolchainImportRE.MatchString(value) || !b.spend(1+len(project.dir)/32) {
		return nil, false
	}
	// Such a condition is there for the case that the file does not exist.
	optional := reference.condition != nil && reference.condition.exists
	p, known := b.resolve(value, file, project, file.dir)
	switch {
	case known == pathUnset:
		for _, lower := range b.endingWith(value) {
			found = append(found, b.paths[lower])
		}
		if len(found) == 0 && optional {
			return nil, false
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
		pattern := b.glob(strings.ToLower(p))
		if pattern == nil {
			return nil, false
		}
		for lower, file := range b.paths {
			if !b.spend(1 + len(p)*len(lower)/128) {
				break
			}
			if pattern.MatchString(lower) {
				found = append(found, file)
			}
		}
		if len(found) > 0 {
			exact := b.glob(p)
			folded = exact == nil || slices.ContainsFunc(found, func(file string) bool { return !exact.MatchString(file) })
		}
	case b.paths[strings.ToLower(p)] != "":
		found = append(found, b.paths[strings.ToLower(p)])
	default:
		_, err := b.own.root.Lstat(p)
		if err == nil {
			found = append(found, p)
		} else if errors.Is(err, fs.ErrNotExist) && optional {
			return nil, false
		}
	}
	b.unclear = b.unclear || len(found) == 0
	return found, folded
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
			text, set, known := b.property(name, project)
			if known != pathKnown {
				return "", known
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

// property returns the value of the property with that lowercased name, and the file that sets it. Two definitions are
// unclear.
func (b *msbuildReader) property(name string, project *msbuildProject) (text string, set *msbuildFile, known pathState) {
	if !b.spend(1 + len(project.read)/8) {
		return "", nil, pathUnclear
	}
	for _, candidate := range project.read {
		for _, definition := range candidate.properties[name] {
			if !b.spend(1) {
				return "", nil, pathUnclear
			}
			if set != nil && (definition != text || candidate != set) {
				return "", nil, pathUnclear
			}
			set, text = candidate, definition
		}
	}
	switch {
	case set != nil:
		return text, set, pathKnown
	case strings.HasPrefix(name, "msbuild"):
		return "", nil, pathUnclear // MSBuild itself sets it
	default:
		return "", nil, pathUnset
	}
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

// glob matches the lowercased paths that the MSBuild pattern p names. It is nil, and the build unclear, for a pattern that
// is too large.
func (b *msbuildReader) glob(p string) *regexp.Regexp {
	if len(p) > 2*maxMSBuildValue {
		b.unclear = true
	}
	if !b.spend(1 + len(p)/2) {
		return nil
	}
	// Adjacent recursive directory wildcards name the same paths as one. Keeping
	// each optional directory group makes matching long paths needlessly costly.
	if strings.Contains(p, "**/**") {
		parts := strings.Split(p, "/")
		kept := parts[:0]
		for _, part := range parts {
			if part == "**" && len(kept) > 0 && kept[len(kept)-1] == "**" {
				continue
			}
			kept = append(kept, part)
		}
		p = strings.Join(kept, "/")
	}
	expression := regexp.QuoteMeta(p)
	expression = strings.NewReplacer(`\*\*/`, `(?:.*/)?`, `\*\*`, `.*`, `\*\.\*`, `[^/]*`, `\*`, `[^/]*`, `\?`, `[^/]`).Replace(expression)
	pattern, err := regexp.Compile(`^` + expression + `$`)
	if err != nil {
		b.unclear = true
		return nil
	}
	return pattern
}

type msbuildKind int

const (
	msbuildBinary        msbuildKind = iota
	msbuildPackage                   // value is the lowercased id
	msbuildProjectFile               // value is a path, as in all others
	msbuildSource                    // source, when it can lie outside the scan
	msbuildGlob                      // files that can be binaries
	msbuildProjectChange             // value is what a reference to a project removes or updates
	msbuildImport
)

type msbuildItem struct {
	kind      msbuildKind
	value     string
	condition *msbuildCondition // nil when there is none
	reference *msbuildReference // of a project, or of a change to one
}

// msbuildReference has the metadata of a ProjectReference element.
type msbuildReference struct {
	assets   privateAssets
	removes  bool
	adds     bool // in a target, which can run before the restore
	exclude  string
	output   string // ReferenceOutputAssembly, or "?" when a condition decides
	resource string // IsAspireProjectResource, likewise
}

// projectDefault is the metadata that all project references have unless they set it.
type projectDefault struct {
	*msbuildReference
	condition *msbuildCondition
}

// msbuildCondition is a condition within another one.
type msbuildCondition struct {
	text   string
	parent *msbuildCondition
	depth  int
	exists bool   // it or one around it tests whether a file exists
	early  bool   // MSBuild evaluates Choose before the project can set the framework
	unset  string // the lowercased property that has to be empty, when it says nothing else
}

// never reports whether the condition is false for each framework of the project.
func (p *msbuildProject) never(condition *msbuildCondition) bool {
	if condition == nil || condition.depth > maxConditionDepth {
		return false
	}
	never, known := p.falsehoods[condition]
	if !known {
		never = p.never(condition.parent) || len(condition.text) <= maxMSBuildCondition && p.evaluate(condition.text, condition.early)
		p.falsehoods[condition] = never
	}
	return never
}

var (
	frameworkEqualsRE   = regexp.MustCompile(`(?i)^\s*'?\$\(TargetFramework(Identifier)?\)'?\s*(==|!=)\s*'?(\.?[a-z][\w.\-]*)'?\s*$`)
	frameworkStartRE    = regexp.MustCompile(`(?i)^\s*'?\$\(TargetFramework\.StartsWith\(\s*['"` + "`" + `]([\w.\-]+)['"` + "`" + `]\s*\)\)'?\s*(?:==\s*'?true'?\s*)?$`)
	desktopFrameworkRE  = regexp.MustCompile(`^net[1-4]\d{0,2}$`)
	modernFrameworkRE   = regexp.MustCompile(`^(?:netcoreapp\d|net(?:[5-9]|\d\d+)\.\d)`)
	standardFrameworkRE = regexp.MustCompile(`^netstandard\d`)
)

// Charge long conditions and comparisons beyond the cost of a usual condition.
const (
	usualCondition         = 512 // characters
	charactersPerStep      = 128
	charactersPerTerm      = 32
	charactersPerFramework = 64
)

// Index each quoted string and group once so that looking for an operator
// skips nested terms without rescanning their contents. Offsets fit in int16
// because a condition is limited to 1,000 bytes.
type conditionScan struct {
	text  string
	close [maxMSBuildCondition]int16
}

func (c *conditionScan) index() bool {
	if len(c.text) > len(c.close) {
		return false
	}
	var stack [maxMSBuildCondition / 2]int16
	depth, quote := 0, -1
	for i := 0; i < len(c.text); i++ {
		if quote >= 0 {
			if c.text[i] == '\'' {
				c.close[quote] = int16(i)
				quote = -1
			}
			continue
		}
		switch c.text[i] {
		case '\'':
			quote = i
		case '(':
			if depth == len(stack) {
				return false
			}
			stack[depth] = int16(i)
			depth++
		case ')':
			if depth == 0 {
				return false
			}
			depth--
			c.close[stack[depth]] = int16(i) //nolint:gosec // depth is below len(stack), see the case above
		}
	}
	return depth == 0 && quote < 0
}

// next returns the position and name of the next top-level operator.
func (c *conditionScan) next(start, end int) (int, string) {
	text := c.text[:end]
	word := func(i int) bool {
		return i >= start && i < len(text) && (text[i] == '_' || text[i] == '.' || text[i] >= '0' && text[i] <= '9' || text[i]|0x20 >= 'a' && text[i]|0x20 <= 'z')
	}
	for i := start; i < end; i++ {
		if text[i] == '(' || text[i] == '\'' {
			i = int(c.close[i])
			continue
		}
		if !word(i - 1) {
			for _, op := range []string{"and", "or"} {
				if j := i + len(op); j <= end && strings.EqualFold(text[i:j], op) && !word(j) {
					return i, op
				}
			}
		}
	}
	return end, ""
}

func (p *msbuildProject) evaluate(text string, early bool) bool {
	c := conditionScan{text: text}
	return c.evaluate(p, early, false)
}

func (c *conditionScan) evaluate(p *msbuildProject, early, single bool) bool {
	if p.evaluated == nil {
		p.evaluated = new(int)
	}
	before := *p.evaluated
	// One pass to pair delimiters and one to visit the terms.
	*p.evaluated += 2 * len(c.text)
	holdsNot := false
	if c.index() {
		if single {
			_, op := c.next(0, len(c.text))
			term := strings.TrimSpace(c.text)
			if op == "" && !strings.HasPrefix(strings.TrimLeft(term, "! "), "(") {
				*p.evaluated += charactersPerTerm
				holdsNot = p.isFalseTerm(term, early)
			}
		} else {
			holdsNot = c.isFalse(p, 0, len(c.text), early)
		}
	}
	*p.evaluated = max(before, *p.evaluated-usualCondition)
	return holdsNot
}

// Each alternative separated by "or" needs at least one known false term.
func (c *conditionScan) isFalse(p *msbuildProject, start, end int, early bool) bool {
	for start < end && c.text[start] == '(' && int(c.close[start]) == end-1 {
		start++
		end--
	}
	found := false
	for {
		at, op := c.next(start, end)
		if !found {
			raw := c.text[start:at]
			term := strings.TrimSpace(raw)
			if strings.HasPrefix(term, "(") && strings.HasSuffix(term, ")") {
				left := start + strings.IndexByte(raw, '(')
				right := left + len(term) - 1
				found = int(c.close[left]) == right && c.isFalse(p, left+1, right, early)
			} else {
				*p.evaluated += charactersPerTerm
				found = p.isFalseTerm(term, early)
			}
		}
		switch op {
		case "":
			return found
		case "or":
			if !found {
				return false
			}
			found = false
		}
		start = at + len(op)
	}
}

func (p *msbuildProject) isFalseTerm(term string, early bool) bool {
	if strings.EqualFold(strings.Trim(term, "'"), "false") {
		return true
	}
	if holds, known := p.nameTerm(term); known {
		return !holds
	}
	evaluated := p.evaluated
	if early && p.early != nil {
		p = p.early
	}
	if p.unknown {
		return false
	}
	if m := frameworkStartRE.FindStringSubmatch(term); m != nil {
		*evaluated += charactersPerFramework * len(p.frameworks)
		prefix := strings.ToLower(m[1])
		return !slices.ContainsFunc(p.frameworks, func(f string) bool { return strings.HasPrefix(f, prefix) })
	}
	m := frameworkEqualsRE.FindStringSubmatch(term)
	if m == nil || m[1] != "" && p.identifierSet {
		return false
	}
	*evaluated += charactersPerFramework * len(p.frameworks)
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

var (
	projectNameRE   = regexp.MustCompile(`(?i)^\s*'?\$\(MSBuildProjectName\)'?\s*(==|!=)\s*'([^'$%@]*)'\s*$`)
	projectNameIsRE = regexp.MustCompile(`(?i)^\s*(!?)\s*'?\$\(MSBuildProjectName\.(Contains|StartsWith|EndsWith|Equals)\(\s*['"` + "`" + `]([^'"` + "`" + `$%@]+)['"` + "`" + `]\s*\)\)'?\s*(?:==\s*'?(true|false)'?\s*)?$`)
)

// looseValueRE matches what MSBuild can compare as a number or a boolean, such as 7 and 07.
var looseValueRE = regexp.MustCompile(`(?i)^(?:[+\-.]?\d.*|true|false|on|off|yes|no|!.*)$`)

// nameTerm evaluates a comparison with the name of the project.
func (p *msbuildProject) nameTerm(term string) (holds, known bool) {
	name := strings.TrimSuffix(p.name, path.Ext(p.name))
	if name == "" {
		return false, false
	}
	if m := projectNameRE.FindStringSubmatch(term); m != nil {
		if looseValueRE.MatchString(name) && looseValueRE.MatchString(m[2]) {
			return false, false
		}
		return strings.EqualFold(name, m[2]) == (m[1] == "=="), true
	}
	m := projectNameIsRE.FindStringSubmatch(term)
	if m == nil {
		return false, false
	}
	switch strings.ToLower(m[2]) {
	case "equals":
		holds = name == m[3]
	case "contains":
		holds = strings.Contains(name, m[3])
	case "startswith":
		holds = strings.HasPrefix(name, m[3])
	default:
		holds = strings.HasSuffix(name, m[3])
	}
	return holds != (m[1] == "!") != strings.EqualFold(m[4], "false"), true
}

// msbuildVersion is an element that can set the version of a package.
type msbuildVersion struct {
	assets    privateAssets
	central   bool     // it names no reference
	includes  bool     // it adds the reference, and does not only change another one
	texts     []string // each version on it
	condition *msbuildCondition
}

// anyPackage is the id for the versions of packages that an expression names.
const anyPackage = ""

// unclearVersion is an expression that stands for no version.
const unclearVersion = "$()"

// frameworkSet is a property that sets frameworks.
type frameworkSet struct {
	text      string
	condition *msbuildCondition
}

// msbuildFile has the references of one MSBuild file.
type msbuildFile struct {
	dir, name        string
	items            []msbuildItem
	imports          []msbuildItem
	frameworks       []string // lowercased
	unknownFramework bool
	frameworkSets    []frameworkSet
	elements         int                                   // how many can set PrivateAssets
	usual            bool                                  // see usualLayout
	changed          map[*msbuildCondition]map[string]bool // see changedPackages
	hidesPackages    bool                                  // whether PrivateAssets of packages can change in a way that is not read
	hidesProjects    bool                                  // the same for projects
	projectDefaults  []projectDefault                      // of all project references
	ownSDK           bool                                  // whether it says when the files of the SDK are read
	aspire           bool                                  // whether it is for the host of an Aspire application
	addedByTargets   []string                              // lowercased package ids
	setsFramework    string                                // the lowercased name of the property that sets them, or anything else when that is not certain
	properties       map[string][]string                   // by lowercased name, with slashes
	conditional      map[string]bool                       // the names of those that have a value only at times
	removed          map[string]bool                       // lowercased ids of packages that another file includes
	versions         map[string][]*msbuildVersion          // by lowercased package id
	limit            int
}

// importPropertyRE matches the properties that name a file to import. They stand in the files of MSBuild and the SDKs.
var importPropertyRE = regexp.MustCompile(`^(?:directory(?:buildprops|buildtargets|packagesprops)path|custom(?:before|after)\w+|(?:before|after)(?:microsoftnetsdk|targetframeworkinference)targets|` +
	`alternatecommonprops|(?:codeanalysis|language|nugetrestore|nugetbuildtaskspack|vstest|msappxpackage|mstesttools|reportingservices|microsoftnetbuildextensions)targets|` +
	`(?:csharp|visualbasic|fsharp)\w*(?:targetspath|shim)|(?:common|illink|ilcompiler)targetspath|netframework(?:props|targets)path|netcoresdkbundled\w+props|webpublishprofilefile)$`)

// readMSBuildFile returns nil when content is no well-formed XML, or has more references than limit.
func readMSBuildFile(content []byte, p string, limit int) *msbuildFile {
	// The names that matter are ASCII, so other characters need no decoding.
	content = bytes.ToValidUTF8(bytes.TrimPrefix(content, []byte("\ufeff")), []byte("?"))
	decoder := xml.NewDecoder(bytes.NewReader(content))
	decoder.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
	file := &msbuildFile{dir: path.Dir(p), name: path.Base(p), limit: limit, properties: map[string][]string{}, conditional: map[string]bool{}, versions: map[string][]*msbuildVersion{}, removed: map[string]bool{}}
	type openElement struct {
		name      string
		condition *msbuildCondition
		tag       string          // the name as written
		place     string          // the tags around it, from the root
		inTarget  bool            // it runs after the restore
		version   *msbuildVersion // when it can set one
		reference *msbuildReference
	}
	var open []openElement
	var text []byte  // of the open property
	property := 0    // depth of that property, or 0
	var start int64  // of its content
	inReference := 0 // depth of the open Reference, or 0
	for file.limit >= 0 {
		token, err := decoder.Token()
		if err == io.EOF && len(open) == 0 {
			for _, item := range file.items {
				if item.kind == msbuildPackage {
					delete(file.removed, item.value) // the file can include the package again
				}
			}
			if file.hidesImports() {
				file.hidesPackages, file.hidesProjects = true, true
			}
			file.changed, file.usual = file.changedPackages(), file.usualLayout()
			return file
		}
		if err != nil {
			return nil
		}
		switch token := token.(type) {
		case xml.StartElement:
			element := openElement{name: strings.ToLower(token.Name.Local), tag: token.Name.Local[:min(len(token.Name.Local), maxTagLength)]}
			if len(open) > 0 {
				element.condition, element.inTarget = open[len(open)-1].condition, open[len(open)-1].inTarget
				if element.place = open[len(open)-1].place; len(open) < 16 {
					element.place += "/" + open[len(open)-1].tag
				}
			}
			element.inTarget = element.inTarget || element.name == "target"
			if condition := strings.TrimSpace(attribute(token, "Condition")); condition != "" || element.name == "otherwise" {
				inner := &msbuildCondition{text: condition, parent: element.condition, depth: 1}
				inner.exists = strings.Contains(strings.ToLower(condition), "exists")
				inner.early = element.name == "when"
				if m := defaultValueRE.FindStringSubmatch(condition); m != nil && element.condition == nil {
					inner.unset = strings.ToLower(m[1])
				}
				if outer := element.condition; outer != nil {
					inner.depth, inner.exists = outer.depth+1, inner.exists || outer.exists
				}
				element.condition = inner
			}
			open = append(open, element)
			var assets privateAssets
			definition := strings.HasSuffix(element.place, "/ItemDefinitionGroup")
			switch element.name {
			case "packagereference", "globalpackagereference", "projectreference":
				assets = file.newPrivateAssets(token, element.name, element.condition, definition)
				if !placeRE.MatchString(element.place) && slices.ContainsFunc(token.Attr, func(a xml.Attr) bool { return assetsAttributeRE.MatchString(a.Name.Local) }) {
					file.hidesAssets(element.name)
				}
			case "privateassets":
				if parent := open[max(len(open)-2, 0)]; !placeRE.MatchString(parent.place) {
					file.hidesAssets(parent.name)
				}
			case "_restoregraphentry": // what NuGet reads after the references
				file.hidesPackages, file.hidesProjects = true, true
			case "output":
				if name := strings.TrimSpace(attribute(token, "ItemName")); strings.ContainsAny(name, "$%@") {
					file.hidesPackages, file.hidesProjects = true, true
				} else {
					file.hidesAssets(name)
				}
			}
			if element.name == "reference" && inReference == 0 {
				inReference = len(open)
			}
			if inReference > 0 && (element.name == "hintpath" || attribute(token, "HintPath") != "") {
				file.add(msbuildBinary, "", element.condition)
			}
			if !(len(open) > 1 && open[len(open)-2].name == "propertygroup") && (strings.HasSuffix(element.name, "packagereference") || element.name == "packageversion") {
				open[len(open)-1].version = file.version(element.name, token, element.condition, element.inTarget)
				open[len(open)-1].version.assets = assets
			}
			if property == 0 && len(open) > 1 {
				parent := open[len(open)-2]
				if parent.name == "propertygroup" || parent.reference != nil && (element.name == "referenceoutputassembly" || element.name == "isaspireprojectresource" || element.name == "privateassets") || parent.version != nil && (element.name == "version" || element.name == "versionoverride" || element.name == "privateassets") {
					property, text, start = len(open), nil, decoder.InputOffset()
				}
			}
			if sdk := strings.ToLower(attribute(token, "Sdk")); element.name == "import" && sdk != "" && !strings.HasPrefix(sdk, "aspire.") {
				file.ownSDK = true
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
			first := len(file.items)
			file.item(element.name, attribute(token, "Include"), element.condition, element.inTarget)
			if element.name == "projectreference" && element.inTarget {
				for value := range strings.SplitSeq(attribute(token, "Include"), ";") {
					if value = strings.TrimSpace(value); value != "" && !strings.EqualFold(value, "@(ProjectReference)") {
						file.add(msbuildProjectChange, value, element.condition)
					}
				}
				for i := first; i < len(file.items); i++ {
					file.items[i].reference = &msbuildReference{adds: true}
				}
			}
			if element.name == "projectreference" && !element.inTarget {
				removed := attribute(token, "Remove")
				for value := range strings.SplitSeq(cmp.Or(removed, attribute(token, "Update")), ";") {
					if strings.TrimSpace(value) != "" {
						file.add(msbuildProjectChange, value, element.condition)
					}
				}
				reference := &msbuildReference{
					assets:   assets,
					removes:  removed != "",
					exclude:  attribute(token, "Exclude"),
					output:   metadata(token, "ReferenceOutputAssembly"),
					resource: metadata(token, "IsAspireProjectResource"),
				}
				for i := first; i < len(file.items); i++ {
					file.items[i].reference = reference
				}
				open[len(open)-1].reference = reference
				if definition {
					file.projectDefaults = append(file.projectDefaults, projectDefault{reference, element.condition})
				}
			}
			if element.condition == nil && !element.inTarget {
				file.aspire = file.aspire || strings.Contains(strings.ToLower(attribute(token, "Sdk")), "aspire.apphost.sdk") || element.name == "sdk" && strings.EqualFold(attribute(token, "Name"), "Aspire.AppHost.Sdk")
			}
		case xml.CharData:
			if property > 0 {
				text = append(text, token...)
			}
		case xml.EndElement:
			if property == len(open) {
				element, parent := open[property-1], open[property-2]
				if element.name == "privateassets" && parent.name != "propertygroup" {
					var assets *privateAssets
					switch parent.name {
					case "projectreference":
						assets = &parent.reference.assets
					case "packagereference":
						assets = &parent.version.assets
					}
					if assets != nil {
						if assets.value = PrivacyUnknown; element.condition == parent.condition {
							assets.value = privacyOfElement(content[start:decoder.InputOffset()])
						}
					}
				} else if parent.reference != nil {
					value := cmp.Or(strings.TrimSpace(string(text)), "?")
					if element.condition != parent.condition {
						value = "?"
					}
					if element.name == "referenceoutputassembly" {
						parent.reference.output = value
					} else {
						parent.reference.resource = value
					}
				} else if parent.version == nil {
					file.property(element.name, string(text), element.condition, element.inTarget)
				} else {
					parent.version.add(string(text))
					if element.condition != parent.condition {
						parent.version.add(unclearVersion)
					}
				}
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

// path returns the path of the file from the scan root.
func (f *msbuildFile) path() string { return path.Join(f.dir, f.name) }

// version adds the element for each package that it names.
func (f *msbuildFile) version(name string, element xml.StartElement, condition *msbuildCondition, inTarget bool) *msbuildVersion {
	include, update := attribute(element, "Include"), attribute(element, "Update")
	version := &msbuildVersion{central: name == "packageversion", condition: condition}
	version.includes = include != "" && (name == "packagereference" || name == "globalpackagereference")
	version.add(attribute(element, "Version"))
	version.add(attribute(element, "VersionOverride"))
	if inTarget || cmp.Or(include, update) == "" && attribute(element, "Remove") != "" {
		version.add(unclearVersion) // a target can run before the restore
	}
	ids := cmp.Or(include, update, attribute(element, "Remove"), "*")
	if include == "" && strings.ContainsAny(ids, `%/\`) {
		ids = "*" // MSBuild compares paths that it completes, and splits before it unescapes
	}
	for id := range strings.SplitSeq(strings.ToLower(msbuildText(ids)), ";") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if f.limit--; f.limit < 0 {
			break
		}
		if isUnresolvedMSBuild(id) || strings.ContainsAny(id, "*?") {
			id = anyPackage
		}
		f.versions[id] = append(f.versions[id], version)
		if inTarget && version.includes {
			f.addedByTargets = append(f.addedByTargets, id)
		}
	}
	return version
}

func (v *msbuildVersion) add(text string) {
	text = strings.TrimSpace(text)
	if text == "" || slices.Contains(v.texts, text) {
		return
	}
	if len(text) > maxVersionLength || len(v.texts) == maxVersionTexts {
		text, v.texts = unclearVersion, nil
	}
	v.texts = append(v.texts, text)
}

// msbuildText returns value without escapes, and with slashes.
func msbuildText(value string) string {
	if decoded, err := url.PathUnescape(value); err == nil {
		value = decoded
	}
	return strings.ReplaceAll(strings.TrimSpace(value), `\`, "/")
}

func (f *msbuildFile) property(name, value string, condition *msbuildCondition, inTarget bool) {
	switch name {
	case "targetframework", "targetframeworks":
		switch {
		case condition != nil || inTarget || strings.Contains(strings.ToLower(value), "$(targetframework") || strings.Trim(value, "; \t\r\n") == "" || f.setsFramework != "" && f.setsFramework != name:
			f.setsFramework = "unclear"
		default:
			f.setsFramework = name
		}
		if len(value) > maxMSBuildValue {
			value = "$(...)" // unclear
		}
		if name == "targetframework" && value != strings.TrimSpace(value) {
			value = "$(...)" // MSBuild keeps the space, so conditions on the framework do not hold
		}
		if f.limit--; strings.Trim(value, "; \t\r\n") != "" {
			f.frameworkSets = append(f.frameworkSets, frameworkSet{value, condition})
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
		// A default for what a command line can set is a value like any other.
		f.conditional[name] = f.conditional[name] || inTarget || condition != nil && condition.unset != name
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

// metadata returns the value of an attribute that sets metadata, and "?" for an empty one, which clears it.
func metadata(element xml.StartElement, name string) string {
	for _, a := range element.Attr {
		if strings.EqualFold(a.Name.Local, name) {
			return cmp.Or(strings.TrimSpace(a.Value), "?")
		}
	}
	return ""
}

func attribute(element xml.StartElement, name string) string {
	for _, a := range element.Attr {
		if strings.EqualFold(a.Name.Local, name) {
			return a.Value
		}
	}
	return ""
}
