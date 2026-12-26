package srcimports

import (
	"context"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// DotNetScanner observes namespace references in first-party C#/VB.NET source. A NuGet package is reached
// through a `using`/`Imports` of one (or a sub-namespace) of the namespaces it ships, so the scanner preserves
// each complete imported namespace. Keeping sibling namespaces distinct avoids treating Reachbench.Direct as
// evidence for Reachbench.Unused; the build-aware analyzer still matches parent and child namespaces in the
// conservative direction. It is source-only: it lexes text and never runs dotnet, msbuild or a runtime.
//
// A package can also be reached WITHOUT any visible per-file `using`, which observeProjectImports handles on
// a second pass over the project/props files and the obj/ build output (both skipped by the source walk):
//   - a GLOBAL using imports a namespace project-wide, so source references its types unqualified. These
//     come from a project `<Using Include="X"/>` (C#) or `<Import Include="X"/>` (VB), or the generated
//     `*GlobalUsings.g.cs` (SDK- and package-contributed usings). The declared ones are parsed; the
//     generated set is read from obj/.
//   - generated source under obj/ (a source generator, a compiled Razor view) can name a package the
//     hand-written source never does, so every `.cs`/`.vb` under obj/ is scanned for references too.
//   - a file declared IN a package's own namespace (`namespace NServiceBus;`) reaches that package's types
//     unqualified, so `namespace` declarations and `<RootNamespace>` are emitted.
//
// When a project enables `<ImplicitUsings>` but its generated global-using set is absent (an unbuilt tree),
// a package contributed as a global using by its own build props would be reachable unqualified yet
// unobservable, so a per-project coverage reason blocks any negative conclusion for that project.
type DotNetScanner struct{ limits scanLimits }

var _ ports.SourceImportScanner = (*DotNetScanner)(nil)

// NewDotNetScanner returns a scanner with production bounds.
func NewDotNetScanner() *DotNetScanner { return &DotNetScanner{limits: defaultScanLimits()} }

// Lang reports the package-URL type this scanner observes.
func (DotNetScanner) Lang() string { return "nuget" }

// Reflection can make a package reachable without a visible using. A statically
// recoverable assembly or type name is still affirmative subject-local evidence;
// only a target the scanner cannot recover makes negative conclusions unsafe.
var (
	dotnetStringAssignmentRE   = regexp.MustCompile(`(?m)\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*")\s*;`)
	dotnetConcatAssignmentRE   = regexp.MustCompile(`(?m)\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*string\.Concat\(\s*([^,()]+)\s*,\s*([^()]+)\s*\)\s*;`)
	dotnetVariableAssignmentRE = regexp.MustCompile(`(?m)\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^=]`)
	dotnetAssemblyLoadRE       = regexp.MustCompile(`\bAssembly\s*\.\s*Load\s*\(\s*([^)]*?)\s*\)`)
	dotnetLoadAssignmentRE     = regexp.MustCompile(`\b(?:var|[A-Za-z_][A-Za-z0-9_<>?,.\[\]]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*Assembly\s*\.\s*Load\s*\(\s*([^)]*?)\s*\)`)
	dotnetTypeGetCallRE        = regexp.MustCompile(`\bType\s*\.\s*GetType\s*\(`)
	dotnetTypeGetTypeRE        = regexp.MustCompile(`\bType\s*\.\s*GetType\s*\(\s*("(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*)`)
	dotnetTypeGetAssignmentRE  = regexp.MustCompile(`\b(?:var|[A-Za-z_][A-Za-z0-9_<>?,.\[\]]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*Type\s*\.\s*GetType\s*\(\s*("(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*)`)
	dotnetGetMethodRE          = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*GetMethod\s*\(`)
	dotnetInvokeRE             = regexp.MustCompile(`\.\s*Invoke\s*\(`)
	dotnetDynamicBindingRE     = regexp.MustCompile(`\bdynamic\s+[A-Za-z_]`)
)

const unresolvedDotNetReflection = "reflection resolves a type or member from an unrecognized runtime value"

// csharpUsingRe matches a C# `using`/Razor `@using` directive and a VB `Imports` (plain, `static`, aliased,
// or `global`). It captures the trailing namespace, which may be a SINGLE segment (`@using MudBlazor`), so it
// is not covered by the dotted-reference regex below. The C# form's trailing `;` is optional so Razor
// (`@using X`, no semicolon) is included. An optional `<qualifier>::` prefix (a `global::` or an extern-alias
// `UI::`) on the target is consumed so the captured namespace starts at the real name, not the qualifier,
// which matters for an alias to a single-segment namespace (`using MB = global::MudBlazor;`).
var csharpUsingRe = regexp.MustCompile(`(?im)^\s*(?:@)?(?:global\s+)?(?:using|imports)\s+(?:static\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?(?:[A-Za-z_][A-Za-z0-9_]*::)?([A-Za-z_][A-Za-z0-9_.]*)`)

// csharpDottedRe matches ANY dotted identifier (any case), which is how a package is referenced by its
// fully-qualified name with no `using` (`new Newtonsoft.Json.Foo()`, `foo.bar.Widget.Do()`). It deliberately
// over-matches a `list.Where` chain because that only ADDS reachability (the safe direction) and never hides a
// real reference; the point is that a package's namespace never fails to be observed. A `global::` C#
// qualifier is split by the `::` (not in the character class), so `global::Newtonsoft.Json` yields the token
// `Newtonsoft.Json`; a VB `Global.` prefix is stripped when the token is emitted.
var csharpDottedRe = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\b`)

// csharpNamespaceRe matches a C# `namespace X.Y` (block or file-scoped) or a VB `Namespace X` declaration.
// A file declared in a package's own namespace can reference that package's types with no qualifier, so the
// declared namespace is emitted. `(?i)` covers VB's capitalised keyword; over-matching a first-party
// namespace only adds reachability (the safe direction).
var csharpNamespaceRe = regexp.MustCompile(`(?im)^\s*namespace\s+([A-Za-z_][A-Za-z0-9_.]*)`)

// dotnetSkip leaves out build output beside a project, and each unpacked package below packages/. A packages/
// directory itself is read, because a repository can keep its own projects there.
var dotnetSkip = skipRules{
	dirs:   map[string]bool{".git": true, "node_modules": true},
	unread: []string{".fsproj"},
	output: map[string]bool{"bin": true, "obj": true},
	manifest: func(name string) bool {
		lower := strings.ToLower(name)
		return strings.HasSuffix(lower, ".csproj") || strings.HasSuffix(lower, ".vbproj") || strings.HasSuffix(lower, ".fsproj")
	},
	installedUnder: "packages",
	// NuGet names an unpacked package Dapper.2.0/ or dapper/2.0/, and keeps the package file there. `nuget pack`
	// writes one beside a project too, but not into a directory of that name.
	installed: func(dir string, entries []fs.DirEntry) bool {
		name := path.Base(dir)
		return holdsFile(entries, name+".nupkg", path.Base(path.Dir(dir))+"."+name+".nupkg") && !slices.ContainsFunc(entries, isDotNetProject)
	},
}

// ScanImports walks dir and returns the namespace references it can observe.
func (s *DotNetScanner) ScanImports(ctx context.Context, dir string) (ports.SourceImportGraph, error) {
	walker := newSourceWalker(s.limits, []string{".cs", ".vb", ".cshtml", ".razor"}, dotnetSkip)
	own := newOwnPackages(dir, s.limits)
	defer own.close()
	scan, err := walker.walk(ctx, dir, func(p string, content []byte, out *scanAccumulator) {
		raw := stripDotNetSourceComments(p, string(content))
		emitDotNetReferences(out, raw, own.packageOf(p))
		emitDotNetReflection(out, raw, p)
	})
	if err != nil {
		return ports.SourceImportGraph{}, err
	}
	// Second pass over what the source walk cannot see: project/props declarations, the generated
	// global-using set, and generated source under obj/. Runs on the same accumulator so its observations
	// join the source ones.
	s.observeProjectImports(ctx, dir, scan, own)
	if err := ctx.Err(); err != nil {
		return ports.SourceImportGraph{}, err
	}
	return scan.graph(), nil
}

// ownPackages finds the source of packages that a repository builds itself, below packages/, and also consumes by
// name. There `namespace X` in the project of package X is X, and no use of it. The rule holds only for a project
// that references nothing: with a reference, X can also be a namespace of another package or lie inside one, and
// the declaration is then the only sign of its use.
type ownPackages struct {
	root     *os.Root // nil when the tree cannot be opened, and then nothing is known to be a package's own source
	limits   scanLimits
	projects map[string]ownProject // per directory
	inherits map[string]bool       // per directory, whether MSBuild applies another file there on its own
}

func newOwnPackages(dir string, limits scanLimits) *ownPackages {
	root, err := os.OpenRoot(strings.TrimSpace(dir))
	if err != nil {
		root = nil
	}
	return &ownPackages{root: root, limits: limits, projects: map[string]ownProject{}, inherits: map[string]bool{}}
}

func (o *ownPackages) close() {
	if o.root != nil {
		_ = o.root.Close()
	}
}

// ownProject says whether a directory holds a project, and which package it builds, or "" when that is unclear.
type ownProject struct {
	found          bool
	referencesNone bool // no package, project or file, as far as the project file and MSBuild's rules show
	packageID      string
}

// packageOf returns the ID of the package that the project around the source file p builds, or "".
func (o *ownPackages) packageOf(p string) string {
	segments := strings.Split(path.Dir(p), "/")
	first := slices.Index(segments, dotnetSkip.installedUnder)
	if first < 0 || o.root == nil {
		return ""
	}
	for end := len(segments); end > first+1; end-- {
		dir := strings.Join(segments[:end], "/")
		project := o.project(dir)
		if project.found {
			return project.packageID
		}
	}
	return ""
}

func (o *ownPackages) project(dir string) ownProject {
	project, known := o.projects[dir]
	if !known {
		project = o.readProject(dir)
		o.projects[dir] = project
	}
	return project
}

// readProject reads the <PackageId> of the only project file in dir.
func (o *ownPackages) readProject(dir string) ownProject {
	entries, err := fs.ReadDir(o.root.FS(), dir)
	if err != nil {
		return ownProject{}
	}
	files := slices.DeleteFunc(slices.Clone(entries), func(e fs.DirEntry) bool { return !isDotNetProject(e) })
	if len(files) == 0 {
		return ownProject{}
	}
	if len(files) > 1 || holdsFile(entries, "packages.config") || o.inheritsMSBuild(dir) {
		return ownProject{found: true}
	}
	content, ok := readThroughRoot(o.root, path.Join(dir, files[0].Name()), o.limits.maxFileBytes)
	body := xmlCommentRe.ReplaceAllString(string(content), "")
	ids := dotnetPackageIDRe.FindAllStringSubmatch(body, -1)
	if !ok || dotnetReferenceRe.MatchString(body) {
		return ownProject{found: true}
	}
	for _, sdk := range dotnetSdkRe.FindAllStringSubmatch(body, -1) {
		for name := range strings.SplitSeq(sdk[1], ";") {
			if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "microsoft.net.sdk") {
				return ownProject{found: true}
			}
		}
	}
	project := ownProject{found: true, referencesNone: true}
	if len(ids) == 1 {
		project.packageID = strings.TrimSpace(ids[0][1])
	}
	return project
}

// inheritsMSBuild reports whether a Directory.* file that MSBuild applies on its own can add references to a
// project in dir. Each directory is listed once.
func (o *ownPackages) inheritsMSBuild(dir string) bool {
	inherits, known := o.inherits[dir]
	if !known {
		entries, err := fs.ReadDir(o.root.FS(), dir)
		inherits = err != nil || holdsFile(entries, "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props") ||
			dir != "." && o.inheritsMSBuild(path.Dir(dir))
		o.inherits[dir] = inherits
	}
	return inherits
}

// DotNetProject is a C#, VB or F# project that the import scan covers.
type DotNetProject struct {
	Path           string // of the project file, relative to the scan root and with slashes
	ReferencesNone bool   // no package, project or file. False when that is unclear.
}

// DotNetProjects lists the projects below dir, without those in directories that the import scan leaves out. complete is
// false when some may be missing.
func DotNetProjects(ctx context.Context, dir string) (projects []DotNetProject, complete bool) {
	limits := defaultScanLimits()
	own := newOwnPackages(dir, limits)
	defer own.close()
	if own.root == nil {
		return nil, false
	}
	complete = walkNuGetManifests(ctx, own.root, limits, func(p string) {
		if dotnetSkip.manifest(path.Base(p)) {
			projects = append(projects, DotNetProject{Path: p, ReferencesNone: own.project(path.Dir(p)).referencesNone})
		}
	})
	return projects, complete
}

// holdsFile reports whether entries has one of the names, in any case, as MSBuild finds them on Windows.
func holdsFile(entries []fs.DirEntry, names ...string) bool {
	return slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
		return slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(name, e.Name()) })
	})
}

// isDotNetProject reports whether e is an MSBuild project file.
func isDotNetProject(e fs.DirEntry) bool {
	return e.Type().IsRegular() && strings.HasSuffix(strings.ToLower(e.Name()), "proj")
}

// emitDotNetReflection records a known assembly or type name as an affirmative
// reference. Other reflective forms retain an explicit coverage gap: a resolved
// reflection in one statement must never bless a separate unknown reflection.
func emitDotNetReflection(out *scanAccumulator, body, path string) {
	constants := dotnetStringConstants(body)
	resolvedValues := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, match := range dotnetAssemblyLoadRE.FindAllStringSubmatch(line, -1) {
			candidate, ok := dotnetStringValue(match[1], constants)
			if !ok {
				out.addReason(unresolvedDotNetReflection + " (" + path + ")")
				continue
			}
			emitDotNetConditionalName(out, candidate)
		}
		knownReflectionAssignments := map[string]bool{}
		for _, match := range dotnetLoadAssignmentRE.FindAllStringSubmatch(line, -1) {
			if _, ok := dotnetStringValue(match[2], constants); ok {
				knownReflectionAssignments[match[1]] = true
			}
		}
		typeGetCalls := len(dotnetTypeGetCallRE.FindAllStringIndex(line, -1))
		knownTypeGets := 0
		for _, match := range dotnetTypeGetTypeRE.FindAllStringSubmatch(line, -1) {
			candidate, ok := dotnetStringValue(match[1], constants)
			if !ok {
				continue
			}
			emitDotNetConditionalName(out, candidate)
			knownTypeGets++
		}
		if knownTypeGets != typeGetCalls {
			out.addReason(unresolvedDotNetReflection + " (" + path + ")")
		}
		for _, match := range dotnetTypeGetAssignmentRE.FindAllStringSubmatch(line, -1) {
			if _, ok := dotnetStringValue(match[2], constants); ok {
				knownReflectionAssignments[match[1]] = true
			}
		}
		assignments := map[string]int{}
		for _, match := range dotnetVariableAssignmentRE.FindAllStringSubmatch(line, -1) {
			assignments[match[1]]++
		}
		for name, count := range assignments {
			if resolvedValues[name] && (!knownReflectionAssignments[name] || count != 1) {
				// A later or competing assignment means the name may no longer hold the statically
				// recovered reflection result. Forget it so any later GetMethod/Invoke stays fail-closed.
				delete(resolvedValues, name)
			}
		}
		for name := range knownReflectionAssignments {
			if assignments[name] == 1 {
				resolvedValues[name] = true
			}
		}
		methodOnResolvedValue := false
		for _, match := range dotnetGetMethodRE.FindAllStringSubmatch(line, -1) {
			if !resolvedValues[match[1]] {
				out.addReason(unresolvedDotNetReflection + " (" + path + ")")
				continue
			}
			methodOnResolvedValue = true
		}
		if dotnetInvokeRE.MatchString(line) && !methodOnResolvedValue {
			out.addReason(unresolvedDotNetReflection + " (" + path + ")")
		}
		if strings.Contains(line, "Activator.CreateInstance") || strings.Contains(line, "AppDomain") || dotnetDynamicBindingRE.MatchString(line) {
			out.addReason(unresolvedDotNetReflection + " (" + path + ")")
		}
	}
}

func dotnetStringConstants(body string) map[string]string {
	constants := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		assignedOnLine := map[string]bool{}
		for _, assignment := range dotnetVariableAssignmentRE.FindAllStringSubmatch(line, -1) {
			name := assignment[1]
			if assignedOnLine[name] {
				// The lightweight assignment matcher is intentionally line-oriented. More than one
				// assignment to the same name on one line could select a different final value; poison
				// it rather than accidentally recover the first textual constant twice.
				constants[name] = ""
				continue
			}
			assignedOnLine[name] = true
			value, known := dotnetStringAssignmentValue(line, name, constants)
			if prior, seen := constants[name]; !seen {
				if known {
					constants[name] = value
				} else {
					constants[name] = ""
				}
			} else if !known || prior != value {
				// The scanner does not model conditional control flow. A second different or unknown
				// assignment could reach a reflective load, so poison this variable rather than replace
				// it with the last textual constant.
				constants[name] = ""
			}
		}
	}
	return constants
}

func dotnetStringAssignmentValue(line, name string, constants map[string]string) (string, bool) {
	for _, match := range dotnetStringAssignmentRE.FindAllStringSubmatch(line, -1) {
		if match[1] == name {
			return dotnetStringValue(match[2], constants)
		}
	}
	for _, match := range dotnetConcatAssignmentRE.FindAllStringSubmatch(line, -1) {
		if match[1] != name {
			continue
		}
		left, leftOK := dotnetStringValue(match[2], constants)
		right, rightOK := dotnetStringValue(match[3], constants)
		if leftOK && rightOK {
			return left + right, true
		}
	}
	return "", false
}

func dotnetStringValue(value string, constants map[string]string) (string, bool) {
	value = strings.TrimSpace(value)
	if constant, ok := constants[value]; ok && constant != "" {
		return constant, true
	}
	if len(value) < 2 || value[0] != '"' {
		return "", false
	}
	decoded, err := strconv.Unquote(value)
	if err != nil || strings.TrimSpace(decoded) == "" || strings.ContainsAny(decoded, "\x00\r\n") {
		return "", false
	}
	return decoded, true
}

// emitDotNetReferences records every namespace a body references: a per-file/global `using`, a dotted
// fully-qualified reference, and the file's own `namespace` declaration (a file declared in a package's
// namespace reaches that package's types unqualified). It is emit-only; dynamic-construct detection is the
// caller's job, so generated code (whose AssemblyInfo names System.Reflection) never falsely marks a scan
// incomplete.
func emitDotNetReferences(out *scanAccumulator, body, own string) {
	if own != "" {
		body = csharpNamespaceRe.ReplaceAllStringFunc(body, func(declaration string) string {
			if name := csharpNamespaceRe.FindStringSubmatch(declaration)[1]; strings.EqualFold(name, own) {
				return ""
			}
			return declaration
		})
	}
	for _, m := range csharpUsingRe.FindAllStringSubmatch(body, -1) {
		emitDotNetName(out, m[1])
	}
	for _, m := range csharpDottedRe.FindAllStringSubmatch(body, -1) {
		emitDotNetName(out, m[1])
	}
	for _, m := range csharpNamespaceRe.FindAllStringSubmatch(body, -1) {
		emitDotNetName(out, m[1])
	}
	// VB `Imports A, B` names several namespaces on one line; emit every comma clause (an XML-namespace
	// import clause starts with `<` and is skipped, an alias clause keeps its right side).
	for _, m := range vbImportsRe.FindAllStringSubmatch(body, -1) {
		for _, clause := range strings.Split(m[1], ",") {
			clause = strings.TrimSpace(clause)
			if clause == "" || strings.HasPrefix(clause, "<") {
				continue
			}
			if _, alias, ok := strings.Cut(clause, "="); ok {
				clause = strings.TrimSpace(alias)
			}
			emitDotNetName(out, clause)
		}
	}
}

// emitDotNetName records one complete namespace token. A `Global.` root qualifier is not part of any
// package's namespace, so it is dropped first; VB is case-insensitive, so `Global.`, `global.` and `GLOBAL.`
// are all recognised (Global.Newtonsoft.Json -> Newtonsoft.Json).
func emitDotNetName(out *scanAccumulator, token string) {
	if idx := strings.IndexByte(token, '.'); idx > 0 && strings.EqualFold(token[:idx], "global") {
		token = token[idx+1:]
	}
	if token = strings.Trim(strings.TrimSpace(token), "."); token != "" {
		out.addPackage(token)
	}
}

func emitDotNetConditionalName(out *scanAccumulator, token string) {
	for _, candidate := range strings.Split(token, ",") {
		candidate = strings.TrimSpace(candidate)
		if idx := strings.IndexByte(candidate, '.'); idx > 0 && strings.EqualFold(candidate[:idx], "global") {
			candidate = candidate[idx+1:]
		}
		if candidate = strings.Trim(candidate, "."); candidate != "" {
			out.addConditionalPackage(candidate)
		}
	}
}

// DotNetCandidates expands a NuGet package name into the source-level namespaces that reference it: the
// package name is (almost always) its root namespace, so the package name and its dotted prefixes are the
// candidates. Matching either the full name or a prefix against an observed namespace (or its prefix) counts
// as a reference.
func DotNetCandidates(packageName string) []string {
	return normalizeNames(dottedPrefixes(strings.ToLower(strings.TrimSpace(packageName))))
}

// dottedPrefixes returns a dotted name and each of its leading prefixes, longest first
// ("a.b.c" -> ["a.b.c", "a.b", "a"]). It biases matching toward "reachable": a package whose namespace is a
// prefix of an imported sub-namespace (or vice versa) still matches.
func dottedPrefixes(name string) []string {
	name = strings.Trim(strings.TrimSpace(name), ".")
	if name == "" {
		return nil
	}
	segments := strings.Split(name, ".")
	out := make([]string, 0, len(segments))
	for i := len(segments); i >= 1; i-- {
		out = append(out, strings.Join(segments[:i], "."))
	}
	return out
}

// dotnetUsingItemRe matches an MSBuild global-using item: a C# `<Using Include="X" .../>` or a VB
// `<Import Include="X" .../>`. Such an item imports X into EVERY file in the project, so source can
// reference X's types with no visible `using`; emitting X observes the package regardless. The Include
// value uses either quote style and is an MSBuild item list (`Include="A;B"`), so the caller splits it on
// `;`. The `\b` after the tag name excludes `<UsingTask>` and `<ImportGroup>`; a VB `<Import Project="..."/>`
// (an MSBuild file import, not a namespace) carries no Include attribute and is not matched.
var dotnetUsingItemRe = regexp.MustCompile(`(?is)<(?:Using|Import)\b[^>]*\bInclude\s*=\s*(?:"([^"]*)"|'([^']*)')`)

// dotnetRootNamespaceRe matches `<RootNamespace>X</RootNamespace>`. Types in a file with no namespace
// declaration fall under the root namespace, so a package sharing it is reachable unqualified; emitting X
// observes it. A value carrying an MSBuild property is left to the property handling.
var dotnetRootNamespaceRe = regexp.MustCompile(`(?is)<RootNamespace>\s*([^<]+?)\s*</RootNamespace>`)

// dotnetPackageIDRe matches the ID of the package that a project builds.
var dotnetPackageIDRe = regexp.MustCompile(`(?is)<PackageId>\s*([^<]+?)\s*</PackageId>`)

// dotnetReferenceRe matches what can bring other code into a project: a package, project, framework or assembly
// reference, and an import of another MSBuild file or SDK.
var dotnetReferenceRe = regexp.MustCompile(`(?i)Reference|<(?:Import|Sdk)\b`)

// dotnetSdkRe matches the SDK of a project. One that is not Microsoft's can add references of its own.
var dotnetSdkRe = regexp.MustCompile(`(?i)\bSdk\s*=\s*["']([^"']*)`)

var xmlCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)

// dotnetImplicitUsingsRe captures the `<ImplicitUsings>` value. `enable`/`true` turns implicit usings on;
// a value carrying an MSBuild property (`$(UseImplicitUsings)`) resolves at build time and cannot be read
// here, so it is treated as possibly-on (the safe direction). When on, the SDK compiles project- and
// package-contributed `<Using>` items into a generated `obj/…GlobalUsings.g.cs` the source tree lacks.
var dotnetImplicitUsingsRe = regexp.MustCompile(`(?is)<ImplicitUsings>\s*([^<]*?)\s*</ImplicitUsings>`)

// vbImportsRe captures the clause list of a VB `Imports` line, which unlike C# `using` may name several
// namespaces separated by commas (`Imports System, Dapper`). The first is also seen by csharpUsingRe, but a
// later single-segment namespace is not, so the whole list is split on `,` and each clause emitted.
var vbImportsRe = regexp.MustCompile(`(?im)^\s*imports\s+(.+?)\s*$`)

// isUnresolvedMSBuild reports whether a value embeds an MSBuild property (`$(...)`) or item (`@(...)`)
// expression, which resolves only at build time and so names a namespace this scan cannot know.
func isUnresolvedMSBuild(value string) bool {
	return strings.Contains(value, "$(") || strings.Contains(value, "@(")
}

// implicitUsingsInPlay reports whether a manifest turns implicit usings on, treating a property-driven
// value as possibly-on.
func implicitUsingsInPlay(body string) bool {
	for _, m := range dotnetImplicitUsingsRe.FindAllStringSubmatch(body, -1) {
		value := strings.TrimSpace(m[1])
		if strings.EqualFold(value, "enable") || strings.EqualFold(value, "true") || isUnresolvedMSBuild(value) {
			return true
		}
	}
	return false
}

// isGeneratedGlobalUsings reports whether a file is an SDK-generated global-usings file
// (GlobalUsings.g.cs or <Project>.GlobalUsings.g.cs), which enumerates every global using in effect.
func isGeneratedGlobalUsings(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), "globalusings.g.cs")
}

// isDotNetSourceExt reports whether a file name is compilable .NET source.
func isDotNetSourceExt(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".cs") || strings.HasSuffix(lower, ".vb")
}

// hasObjSegment reports whether a slash path descends through an obj/ build-output directory.
func hasObjSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "obj" {
			return true
		}
	}
	return false
}

// observeProjectImports is the second pass over what the source walk cannot see. It parses project/props
// files for declared global usings and root namespaces, reads generated source under obj/ (the global-using
// set and any source-generator output), and, per project, records a coverage reason when implicit usings
// are enabled but that project's generated global-using set is absent. It mutates out in place and never
// fails the scan; an unreadable tree makes coverage partial.
func (s *DotNetScanner) observeProjectImports(ctx context.Context, dir string, out *scanAccumulator, own *ownPackages) {
	if ctx == nil || ctx.Err() != nil {
		return
	}
	rootDir, err := os.OpenRoot(strings.TrimSpace(dir))
	if err != nil {
		out.addReason("the project directory could not be reopened to observe project imports")
		return
	}
	defer func() { _ = rootDir.Close() }()

	// A project's generated global-using set lives under <projectDir>/obj. implicitObjPrefixes collects that
	// prefix for each project with implicit usings enabled; generatedPaths collects every generated
	// global-usings file. A project whose prefix has no matching generated file was not built, so its global
	// usings are unobservable.
	var implicitObjPrefixes []string
	var generatedPaths []string
	files := 0
	entries := 0
	output := newOutputFinder(dotnetSkip, rootDir.FS())
	_ = fs.WalkDir(rootDir.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return fs.SkipAll
		}
		if walkErr != nil {
			// obj/ is exempt from the source walk because it is read here, so a gap in it is reported here.
			out.addReason("a directory could not be read before project imports were fully observed")
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		entries++
		if entries > s.limits.maxEntries {
			out.addReason("directory entry budget exceeded before project imports were fully observed")
			return fs.SkipAll
		}
		if d.IsDir() {
			// Unlike the source walk this pass reads obj/: the generated GlobalUsings.g.cs and the output of source
			// generators are there.
			if p != "." && (dotnetSkip.dirs[d.Name()] || strings.HasPrefix(d.Name(), ".") || d.Name() != "obj" && output.isOutput(p)) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 && hasObjSegment(p) {
			out.addReason("a symlink was not followed (" + p + ")") // the source walk reports the others
		}
		if !d.Type().IsRegular() {
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(strings.ToLower(name), ".fsproj") {
			out.addReason("F# source is not read (" + p + ")")
		}
		isManifest := isNuGetManifest(name)
		// Generated source under obj/ can name a package the hand-written source never does; the source walk
		// skips obj/, so it is read here (references only, no dynamic detection).
		isObjSource := isDotNetSourceExt(name) && hasObjSegment(p)
		if !isManifest && !isObjSource {
			return nil
		}
		if files >= s.limits.maxFiles {
			out.addReason("file budget exceeded before project imports were fully observed")
			return fs.SkipAll
		}
		files++
		content, ok := readThroughRoot(rootDir, p, s.limits.maxFileBytes)
		if !ok {
			out.addReason("a project or generated source file could not be read (" + p + ")")
			return nil
		}
		body := string(content)
		if isManifest {
			s.observeManifest(out, p, body)
			if implicitUsingsInPlay(body) {
				implicitObjPrefixes = append(implicitObjPrefixes, path.Join(path.Dir(p), "obj")+"/")
			}
		}
		if isObjSource {
			emitDotNetReferences(out, stripDotNetSourceComments(p, body), own.packageOf(p))
			if isGeneratedGlobalUsings(name) {
				generatedPaths = append(generatedPaths, p)
			}
		}
		return nil
	})
	for _, prefix := range implicitObjPrefixes {
		built := false
		for _, g := range generatedPaths {
			if strings.HasPrefix(g, prefix) {
				built = true
				break
			}
		}
		if !built {
			out.addReason("implicit/global usings are enabled for a project (" + prefix + ") but its generated global-using set is absent, so a package contributed as a global using and referenced unqualified cannot be observed; build the project or reference such packages explicitly")
		}
	}
}

// observeManifest emits the global usings and root namespace an MSBuild project or props file declares. A
// `<Using Include>` (or VB `<Import Include>`) value is an item list split on `;`; an item or root namespace
// carrying an unresolved MSBuild property or item expression names a namespace the scan cannot know, so it
// records a coverage reason instead of guessing.
func (s *DotNetScanner) observeManifest(out *scanAccumulator, p, body string) {
	for _, m := range dotnetUsingItemRe.FindAllStringSubmatch(body, -1) {
		value := m[1]
		if value == "" {
			value = m[2]
		}
		for _, item := range strings.Split(value, ";") {
			item = strings.TrimSpace(item)
			switch {
			case item == "":
				continue
			case isUnresolvedMSBuild(item):
				out.addReason("a global using is declared with an unresolved MSBuild expression (" + p + "), so its namespace cannot be observed")
			default:
				emitDotNetName(out, item)
			}
		}
	}
	for _, m := range dotnetRootNamespaceRe.FindAllStringSubmatch(body, -1) {
		value := strings.TrimSpace(m[1])
		switch {
		case value == "":
			continue
		case isUnresolvedMSBuild(value):
			out.addReason("a root namespace is declared with an unresolved MSBuild expression (" + p + "), so a package sharing it cannot be ruled out")
		default:
			emitDotNetName(out, value)
		}
	}
}
