package jvmreach

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/symbolcanon"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

// Tier2Analyzer builds a method-level JVM call graph from compiled bytecode. CHA is the default
// dispatch strategy. Points-to narrowing is deliberately opt-in: when enabled it applies a bounded,
// intraprocedural Andersen-style inclusion analysis to straight-line receiver locals, and falls back to
// CHA whenever the receiver may contain an unknown value. Both modes are RAISE-ONLY consumers: this
// analyzer returns only positively reached affected methods and never a negative result.
const tier2SubjectSeparator = "\x1f"

const (
	maxTier2Classes            = 20_000
	maxTier2ArchiveEntries     = 50_000
	maxTier2NestedArchiveDepth = 1
	maxTier2Edges              = 500_000
	tier2AnalysisTimeout       = 15 * time.Second
)

type Tier2Analyzer struct {
	pointsTo bool
}

// NewTier2 returns the owned JVM Tier-2 analyzer. pointsTo=false is the recall-first CHA default.
func NewTier2(pointsTo bool) *Tier2Analyzer { return &Tier2Analyzer{pointsTo: pointsTo} }

type methodGraph struct {
	classes       map[string]*classModel
	edges         map[string][]string
	entrypoints   []string
	coordByMethod map[string]string
	blind         map[string]bool
	own           map[string]bool // file keys, coordinates and classes from markOwnArchive
	classesSeen   int
	methodsBudget int
	subtypes      map[string][]string // direct subtypes by supertype name, built on the first virtual call
	defaults      map[string]bool     // methodSig of every interface method with a body, built with subtypes
	initializers  map[string][]string // see classInitializers
	fieldOwners   map[dispatchKey]string
	callsOnly     bool            // follow no lambda, class initialization or inherited interface method
	mainInit      map[string]bool // static initializers that the launcher runs before a main method
	dispatch      map[dispatchKey][]string
	dispatchSize  int
}

type dispatchKey struct{ owner, name, desc string }

func newMethodGraph() *methodGraph {
	return &methodGraph{
		classes:       map[string]*classModel{},
		edges:         map[string][]string{},
		coordByMethod: map[string]string{},
		blind:         map[string]bool{},
		own:           map[string]bool{},
		initializers:  map[string][]string{},
		fieldOwners:   map[dispatchKey]string{},
		mainInit:      map[string]bool{},
		methodsBudget: maxTier2MethodsTotal,
	}
}

// Analyze implements the reachproof analyzer contract. targetRef must contain compiled classes or jars;
// a source-only/not-built project returns a successful no-result analysis (the raise-only coordinator mints
// nothing). Only methods from archives carrying Maven pom.properties are eligible affected-symbol targets;
// unattributed Gradle/plain jars may contribute intermediate graph edges but can never raise a finding.
func (a *Tier2Analyzer) Analyze(ctx context.Context, targetRef string, subjects []string) (*reachability.Analysis, error) {
	if ctx == nil {
		return nil, fmt.Errorf("jvm tier-2: context is required")
	}
	if strings.TrimSpace(targetRef) == "" {
		return nil, fmt.Errorf("jvm tier-2: target directory is required")
	}
	// Tier-2 parses and graphs untrusted bytecode in-process. The deadline covers both phases,
	// including CHA dispatch construction, and a timeout fails closed to no JVM coverage.
	ctx, cancel := context.WithTimeout(ctx, tier2AnalysisTimeout)
	defer cancel()
	g := newMethodGraph()
	if err := scanTier2Workspace(ctx, targetRef, g, a.pointsTo); err != nil {
		return nil, err
	}
	if len(g.entrypoints) == 0 {
		return &reachability.Analysis{}, nil
	}
	if err := g.buildEdges(ctx, a.pointsTo); err != nil {
		return nil, err
	}
	// A method with a coordinate can be what a finding asks for, so its callers are searched before it.
	var executable, assumed, packaged []string
	for _, entry := range g.entrypoints {
		switch {
		case g.rootCategory(entry) == rootApplicationMain:
			executable = append(executable, entry)
			owner, _, _, _ := splitMethodKey(entry)
			inits, err := g.classInitializers(ctx, owner)
			if err != nil {
				return nil, err
			}
			for _, init := range inits {
				g.mainInit[init] = true
				executable = append(executable, init)
			}
		case g.coordByMethod[entry] == "":
			assumed = append(assumed, entry)
		default:
			packaged = append(packaged, entry)
		}
	}
	reached, prev, err := reachableMethods(ctx, g.edges, executable, assumed, packaged)
	if err != nil {
		return nil, err
	}
	index, err := g.indexSubjectMethods(ctx)
	if err != nil {
		return nil, err
	}
	results := make([]reachability.Result, 0, len(subjects))
	seen := map[string]bool{}
	for subjectIdx, raw := range subjects {
		if subjectIdx&0x3ff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if strings.TrimSpace(raw) == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		purl, symbol, ok := splitTier2Subject(raw)
		if !ok {
			continue
		}
		expectedCoord := coordKeyOf(sbom.Component{PURL: purl})
		if expectedCoord == "" {
			continue
		}
		want := canonicalJVMSymbol(symbol)
		if len(want.Segments) < 2 {
			continue
		}
		wantDesc, hasDesc := subjectDescriptor(symbol)
		// Overloads share owner and name, so only a supplied descriptor identifies one method, and
		// only on the owner the subject names. The index holds methods by their class and method tail,
		// so com.lib.Codec and other.lib.Codec both pass it; exact is reserved for the candidate whose
		// full owner equals the subject's. A descriptor the artifact does not declare on that owner
		// cannot be honoured exactly; the match then falls back to the name and is labelled
		// approximate rather than dropped. When no owner matches, a reached candidate with the
		// subject's descriptor is still preferred over another overload of the same name.
		declaredExact := false
		var exactPick, ownerPick, descPick, namePick pathPick
		for methodIdx, method := range index[tailKey(expectedCoord, want)] {
			if methodIdx&0x3ff == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			ownerMatches := sameSegments(want, canonicalMethodKey(method))
			descMatch := false
			if hasDesc {
				_, _, desc, _ := splitMethodKey(method)
				descMatch = desc == wantDesc
			}
			exactMatch := descMatch && ownerMatches
			declaredExact = declaredExact || exactMatch
			if !reached[method] {
				continue
			}
			keys, root, depth := methodKeyPath(prev, method)
			if depth == 1 && !g.mainInit[method] {
				continue // a method of the project where a path starts: no call to it was found
			}
			category := g.rootCategory(root)
			namePick.consider(method, category, keys, depth)
			if ownerMatches {
				ownerPick.consider(method, category, keys, depth)
			}
			if descMatch {
				descPick.consider(method, category, keys, depth)
			}
			if exactMatch {
				exactPick.consider(method, category, keys, depth)
			}
		}
		var pick pathPick
		var identity string
		switch {
		case declaredExact:
			pick, identity = exactPick, identityExact
		case ownerPick.method != "" && hasDesc:
			pick, identity = ownerPick, identityNameOnlyUndeclared
		case ownerPick.method != "":
			pick, identity = ownerPick, identityNameOnlyNoDescriptor
		case descPick.method != "":
			pick, identity = descPick, identityOwnerUnmatched
		default:
			pick, identity = namePick, identityOwnerUnmatched
		}
		if pick.method == "" {
			continue
		}
		category := pick.category
		if pick.depth > len(pick.keys) {
			category = rootNotRecorded
		}
		tags := make([]string, len(pick.keys))
		tags[0] = " [" + category + "]"
		last := len(tags) - 1
		identityTag := " [" + identity + "]"
		if coord := g.coordByMethod[pick.method]; coord != "" {
			room := maxTier2FrameBytes - len(tags[last]) - len(" [maven ]") - len(identityTag) - min(minTier2MethodBytes, len(displayMethod(pick.method)))
			tags[last] += " [maven " + cutText(coord, room) + "]"
		}
		tags[last] += identityTag
		path := displayPath(pick.keys, tags)
		results = append(results, reachability.Result{Symbol: raw, Reachable: true, Path: path})
	}
	entries := append([]string(nil), g.entrypoints...)
	sort.Strings(entries)
	return &reachability.Analysis{Results: results, Entrypoints: entries}, nil
}

func splitTier2Subject(raw string) (purl, symbol string, ok bool) {
	parts := strings.SplitN(raw, tier2SubjectSeparator, 2)
	if len(parts) != 2 {
		return "", "", false
	}
	purl = strings.TrimSpace(parts[0])
	symbol = strings.TrimSpace(parts[1])
	if !strings.HasPrefix(purl, "pkg:maven/") || symbol == "" {
		return "", "", false
	}
	return purl, symbol, true
}

func canonicalJVMSymbol(raw string) symbolcanon.Symbol {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexByte(raw, '('); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.ReplaceAll(raw, "$", ".")
	return symbolcanon.Canonicalize(symbolcanon.Generic, raw)
}

// subjectKey is what a subject and a library method must share: the Maven coordinate and the last
// two canonical segments, the class and the method name.
type subjectKey struct{ coord, class, name string }

// tailKey requires a symbol with at least two segments.
func tailKey(coord string, s symbolcanon.Symbol) subjectKey {
	n := len(s.Segments)
	return subjectKey{coord, s.Segments[n-2], s.Segments[n-1]}
}

// indexSubjectMethods groups the attributed methods by subjectKey, in no particular order.
func (g *methodGraph) indexSubjectMethods(ctx context.Context) (map[subjectKey][]string, error) {
	index := make(map[subjectKey][]string, len(g.coordByMethod))
	methodIdx := 0
	for method, coord := range g.coordByMethod {
		if methodIdx&0x3ff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		methodIdx++
		if observed := canonicalMethodKey(method); len(observed.Segments) >= 2 {
			key := tailKey(coord, observed)
			index[key] = append(index[key], method)
		}
	}
	return index, nil
}

// sameSegments reports whether two canonical symbols name the same fully qualified member. The
// index compares only the last two segments, which two packages can share.
func sameSegments(a, b symbolcanon.Symbol) bool {
	if len(a.Segments) != len(b.Segments) {
		return false
	}
	for i := range a.Segments {
		if a.Segments[i] != b.Segments[i] {
			return false
		}
	}
	return true
}

func canonicalMethodKey(key string) symbolcanon.Symbol {
	owner, name, _, ok := splitMethodKey(key)
	if !ok {
		return symbolcanon.Symbol{}
	}
	return canonicalJVMSymbol(strings.ReplaceAll(owner, "/", ".") + "." + name)
}

func scanTier2Workspace(ctx context.Context, root string, g *methodGraph, pointsTo bool) error {
	info, err := fs.Stat(osDirFS(root), ".")
	if err != nil || !info.IsDir() {
		if err == nil {
			err = fmt.Errorf("not a directory")
		}
		return fmt.Errorf("jvm tier-2 scan %q: %w", root, err)
	}
	type workspaceFile struct {
		path    string
		archive bool
	}
	var files []workspaceFile
	archives := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		lower := strings.ToLower(d.Name())
		switch {
		case strings.HasSuffix(lower, ".class") && isAppClassPath(path):
			files = append(files, workspaceFile{path: path})
		case isArchive(lower):
			if archives >= maxArchives {
				return filepath.SkipAll
			}
			archives++
			files = append(files, workspaceFile{path: path, archive: true})
			return markOwnArchive(ctx, path, g.own)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("jvm tier-2 walk %q: %w", root, err)
	}
	// Classes are read after the walk: a copy of a module's archive can precede the module itself.
	for _, f := range files {
		if f.archive {
			err = ingestTier2Archive(ctx, f.path, g, pointsTo)
		} else if err = ctx.Err(); err == nil {
			err = addTier2Class(ctx, g, readFile(f.path), "", true, original, pointsTo)
		}
		if err != nil {
			return fmt.Errorf("jvm tier-2 read %q: %w", f.path, err)
		}
	}
	return ctx.Err()
}

// ownClassKey marks in methodGraph.own that the module with this coordinate builds the class.
func ownClassKey(coord, class string) string { return coord + "\x00" + class }

// markOwnArchive records the Maven coordinate where it is certain, also with each class, else the file
// key, of an archive that packages the classes directory of its own module: Maven target/x.jar or
// Gradle build/libs/x.jar. Copies of the archive are recognized by the coordinate or the file key.
func markOwnArchive(ctx context.Context, path string, own map[string]bool) error {
	dir := filepath.Dir(path)
	parent := filepath.Dir(dir)
	gradle := filepath.Base(dir) == "libs" && filepath.Base(parent) == "build"
	outputs := []string{filepath.Join(dir, "classes")}
	if gradle {
		classes := filepath.Join(parent, "classes")
		outputs, _ = fs.Glob(os.DirFS(classes), "*/*") // language, source set
		for i, output := range outputs {
			outputs[i] = filepath.Join(classes, filepath.FromSlash(output))
		}
	}
	outputs = slices.DeleteFunc(outputs, func(output string) bool {
		info, err := os.Stat(output)
		return err != nil || !info.IsDir()
	})
	if len(outputs) == 0 {
		return nil
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil
	}
	defer func() { _ = zr.Close() }()
	var shared []string
	foreign, descriptors := false, 0
	for i, f := range zr.File {
		if i >= maxTier2ArchiveEntries {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		switch {
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties"):
			descriptors++
		case strings.HasSuffix(f.Name, "module-info.class"): // every modular archive has one
		case strings.HasSuffix(f.Name, ".class") && filepath.IsLocal(f.Name):
			if slices.ContainsFunc(outputs, func(output string) bool {
				_, err := os.Lstat(filepath.Join(output, filepath.FromSlash(f.Name)))
				return err == nil
			}) {
				shared = append(shared, strings.TrimSuffix(f.Name, ".class"))
			} else {
				foreign = true
			}
		}
	}
	if len(shared) == 0 {
		return nil
	}
	coord := coordOfArchive(&zr.Reader)
	// Gradle writes no descriptor, and an archive with foreign classes or several descriptors bundles
	// libraries: its coordinate can name one of them.
	if coord != "" && !gradle && !foreign && descriptors == 1 {
		own[coord] = true
		for _, class := range shared {
			own[ownClassKey(coord, class)] = true
		}
	} else {
		own[archiveFileKey(path, coord)] = true
	}
	return nil
}

// archiveFileKey includes the coordinate, so a library that only shares the file name does not match.
func archiveFileKey(path, coord string) string { return filepath.Base(path) + "\x00" + coord }

func osDirFS(root string) fs.FS { return os.DirFS(root) }

func ingestTier2Archive(ctx context.Context, path string, g *methodGraph, pointsTo bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil
	}
	defer func() { _ = zr.Close() }()
	return ingestTier2Zip(ctx, &zr.Reader, path, g, maxTier2NestedArchiveDepth, pointsTo)
}

// ingestTier2Zip reads one archive.
func ingestTier2Zip(ctx context.Context, zr *zip.Reader, path string, g *methodGraph, depth int, pointsTo bool) error {
	coord := coordOfArchive(zr)
	from := original
	if g.own[archiveFileKey(path, coord)] {
		from = ownBundle
	} else if g.own[coord] {
		from = ownModule
	}
	for i, f := range zr.File {
		if i >= maxTier2ArchiveEntries || g.classesSeen >= maxTier2Classes {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		name := f.Name
		switch {
		case strings.HasSuffix(name, ".class"):
			app := strings.HasPrefix(name, "BOOT-INF/classes/") || strings.HasPrefix(name, "WEB-INF/classes/")
			classCoord, classFrom := coord, from
			if app {
				classCoord, classFrom = "", original
			}
			if err := addTier2Class(ctx, g, readZipEntry(f, maxClassBytes), classCoord, app, classFrom, pointsTo); err != nil {
				return err
			}
		case depth > 0 && isArchive(strings.ToLower(name)) &&
			(strings.HasPrefix(name, "BOOT-INF/lib/") || strings.HasPrefix(name, "WEB-INF/lib/")):
			if data := readZipEntry(f, maxNestedJARSize); len(data) > 0 {
				if nested, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err == nil {
					if err := ingestTier2Zip(ctx, nested, name, g, depth-1, pointsTo); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// packaging says whether a class was read from an archive that the project built from its own classes.
// A copy gives way to one with a lower value.
type packaging int

const (
	original  packaging = iota // any other source
	ownModule                  // the coordinate is that of the module
	ownBundle                  // the coordinate can be that of a bundled library
)

// addTier2Class keeps the first copy of a class, except that a repackaged copy gives way to the
// original: the application's own classes directory, or the library archive that was bundled. A copy in
// a bundle also gives way to the one in its module's archive. The classes directory has no coordinate,
// so its class keeps the one of the archive if a module with that coordinate builds the class.
func addTier2Class(ctx context.Context, g *methodGraph, data []byte, coord string, app bool, from packaging, pointsTo bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) == 0 || g.classesSeen >= maxTier2Classes || g.methodsBudget == 0 {
		return nil
	}
	g.classesSeen++
	m, err := parseTier2Class(ctx, data, coord, app, pointsTo, &g.methodsBudget)
	if err != nil || m == nil || m.name == "" {
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	}
	m.packaging = from
	if prev := g.classes[m.name]; prev != nil {
		if prev.packaging <= from {
			return nil
		}
		for _, method := range prev.methods {
			delete(g.coordByMethod, fullMethodKey(method.owner, method.name, method.desc))
		}
		if app && g.own[ownClassKey(prev.coord, m.name)] {
			coord = prev.coord
		}
	}
	g.classes[m.name] = m
	for _, method := range m.methods {
		key := fullMethodKey(method.owner, method.name, method.desc)
		if app {
			g.entrypoints = append(g.entrypoints, key)
		}
		if coord != "" {
			g.coordByMethod[key] = coord
		}
		if method.access&accNative != 0 {
			g.blind["jni"] = true
		}
		for _, call := range method.calls {
			markBlindCall(g.blind, call)
		}
	}
	return nil
}

func markBlindCall(blind map[string]bool, c callSite) {
	owner := c.owner
	if owner == "java/lang/reflect/Proxy" {
		blind["proxy"] = true
	}
	if strings.HasPrefix(owner, "java/lang/reflect/") || owner == "java/lang/Class" || strings.HasPrefix(owner, "java/lang/invoke/") {
		blind["reflection"] = true
	}
	if owner == "java/util/ServiceLoader" {
		blind["service_loader"] = true
	}
	if strings.HasPrefix(owner, "javax/naming/") || strings.HasPrefix(owner, "jakarta/naming/") {
		blind["jndi"] = true
	}
	if strings.Contains(owner, "ClassLoader") || (owner == "java/lang/Class" && c.name == "forName") {
		blind["classloader"] = true
	}
	if owner == "java/lang/System" && (c.name == "load" || c.name == "loadLibrary") {
		blind["jni"] = true
	}
	if strings.HasPrefix(owner, "org/springframework/") || strings.HasPrefix(owner, "jakarta/inject/") || strings.HasPrefix(owner, "javax/inject/") {
		blind["di"] = true
	}
	if c.opcode == 0xba {
		blind["invokedynamic"] = true
	}
}

var errEdgeLimit = errors.New("jvm tier-2: call-graph edge limit exceeded")

// buildEdges falls back to the direct calls alone when only they fit the edge limit. A part of the
// other edges would depend on the class order.
func (g *methodGraph) buildEdges(ctx context.Context, pointsTo bool) error {
	err := g.addEdges(ctx, pointsTo)
	if !errors.Is(err, errEdgeLimit) {
		return err
	}
	g.callsOnly = true
	g.edges = map[string][]string{}
	g.subtypes, g.dispatchSize = nil, 0
	g.initializers = map[string][]string{}
	return g.addEdges(ctx, pointsTo)
}

func (g *methodGraph) addEdges(ctx context.Context, pointsTo bool) error {
	edgeCount := 0
	methodCount := 0
	for _, cls := range g.classes {
		for _, method := range cls.methods {
			if methodCount&0x3f == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			methodCount++
			from := fullMethodKey(method.owner, method.name, method.desc)
			seen := map[string]bool{}
			// A running method's own class is already initialized.
			own, err := g.classInitializers(ctx, cls.name)
			if err != nil {
				return err
			}
			for _, init := range own {
				seen[init] = true
			}
			for callIdx, call := range method.calls {
				if callIdx&0x3f == 0 {
					if err := ctx.Err(); err != nil {
						return err
					}
				}
				if g.callsOnly && call.lambda {
					continue
				}
				targets, err := g.resolveCall(ctx, call, pointsTo)
				if err != nil {
					return err
				}
				initialized, err := g.initializedClass(ctx, call)
				if err != nil {
					return err
				}
				inits, err := g.classInitializers(ctx, initialized)
				if err != nil {
					return err
				}
				for _, group := range [][]string{inits, targets} {
					for _, target := range group {
						if target != "" && !seen[target] {
							if edgeCount >= maxTier2Edges {
								return errEdgeLimit
							}
							seen[target] = true
							g.edges[from] = append(g.edges[from], target)
							edgeCount++
						}
					}
				}
			}
			sort.Strings(g.edges[from])
		}
	}
	return nil
}

// initializedClass names the class that c initializes if that has not happened yet, or "" (JVMS 5.5).
func (g *methodGraph) initializedClass(ctx context.Context, c callSite) (string, error) {
	if g.callsOnly {
		return "", nil
	}
	switch c.opcode {
	case 0xb2, 0xb3:
		key := dispatchKey{c.owner, c.name, c.desc}
		owner, ok := g.fieldOwners[key]
		if !ok {
			var err error
			if owner, err = g.staticFieldOwner(ctx, c.owner, memberKey{c.name, c.desc}, map[string]bool{}); err != nil {
				return "", err
			}
			g.fieldOwners[key] = owner
		}
		return owner, nil
	case 0xb8:
		if g.lookupDeclared(c.owner, c.name, c.desc) != "" {
			return c.owner, nil
		}
	case 0xbb:
		return c.owner, nil
	}
	return "", nil
}

// staticFieldOwner resolves a static field: the class, its superinterfaces, then its superclass.
func (g *methodGraph) staticFieldOwner(ctx context.Context, typ string, field memberKey, seen map[string]bool) (string, error) {
	for cls := g.classes[typ]; cls != nil && !seen[cls.name]; cls = g.classes[cls.super] {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		seen[cls.name] = true
		if cls.staticFields[field] {
			return cls.name, nil
		}
		for _, iface := range cls.interfaces {
			if owner, err := g.staticFieldOwner(ctx, iface, field, seen); owner != "" || err != nil {
				return owner, err
			}
		}
	}
	return "", nil
}

// classInitializers returns the static initializers that run when typ is initialized: its own and,
// for a class, those of its superclasses and of the superinterfaces with an instance method body.
// Callers must not change the result.
func (g *methodGraph) classInitializers(ctx context.Context, typ string) ([]string, error) {
	if out, ok := g.initializers[typ]; ok || g.classes[typ] == nil {
		return out, nil
	}
	var out []string
	seen := map[string]bool{typ: true}
	queue := []string{typ}
	for visited := 0; visited < len(queue); visited++ {
		if visited&0x3f == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		cls := g.classes[queue[visited]]
		if cls == nil {
			continue
		}
		if cls.name == typ || cls.access&accInterface == 0 || cls.hasInstanceBody() {
			if cls.clinit == "" {
				cls.clinit = g.lookupDeclared(cls.name, "<clinit>", "()V")
			}
			if cls.clinit != "" {
				out = append(out, cls.clinit)
			}
		}
		if g.classes[typ].access&accInterface != 0 {
			break
		}
		for _, super := range append([]string{cls.super}, cls.interfaces...) {
			if !seen[super] {
				seen[super] = true
				queue = append(queue, super)
			}
		}
	}
	if size := len(out) + 1; g.dispatchSize+size <= maxTier2Edges { // shares the ceiling of the dispatch cache
		g.initializers[typ] = out
		g.dispatchSize += size
	}
	return out, nil
}

func (m *classModel) hasInstanceBody() bool {
	for _, method := range m.methods {
		if method.access&(accAbstract|accStatic) == 0 {
			return true
		}
	}
	return false
}

func (g *methodGraph) resolveCall(ctx context.Context, c callSite, pointsTo bool) ([]string, error) {
	if c.opcode == 0xb8 || c.opcode == 0xb7 {
		if key := g.lookupDeclared(c.owner, c.name, c.desc); key != "" {
			return []string{key}, nil
		}
		return nil, nil
	}
	if c.opcode != 0xb6 && c.opcode != 0xb9 {
		return nil, nil
	}
	if g.subtypes == nil {
		if err := g.indexSubtypes(ctx); err != nil {
			return nil, err
		}
	}
	if pointsTo && !c.receiverUnknown && len(c.receiverTypes) > 0 {
		var narrowed []string
		for i, typ := range c.receiverTypes {
			if i&0x3f == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			isSubtype, err := g.isSubtype(ctx, typ, c.owner, map[string]bool{})
			if err != nil {
				return nil, err
			}
			if !isSubtype {
				if !g.callsOnly && g.classes[typ] == nil && !strings.HasPrefix(typ, "java/") {
					narrowed = nil // a receiver that is not in the scan can be a subtype
					break
				}
				continue
			}
			key, err := g.virtualDispatch(ctx, typ, c.name, c.desc)
			if err != nil {
				return nil, err
			}
			if key == "" {
				if g.callsOnly {
					continue
				}
				narrowed = nil // the method of this receiver is not known
				break
			}
			narrowed = append(narrowed, key)
		}
		if len(narrowed) > 0 {
			return uniqueSorted(narrowed), nil
		}
	}
	return g.hierarchyTargets(ctx, dispatchKey{c.owner, c.name, c.desc})
}

// hierarchyTargets returns the methods a virtual call can select on any known subtype of its owner,
// sorted. Call sites with the same key share the result, which callers must not change.
func (g *methodGraph) hierarchyTargets(ctx context.Context, k dispatchKey) ([]string, error) {
	if targets, ok := g.dispatch[k]; ok {
		return targets, nil
	}
	var out []string
	seen := map[string]bool{k.owner: true}
	queue := []string{k.owner}
	for visited := 0; visited < len(queue); visited++ {
		if visited&0x3f == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		key, err := g.virtualDispatch(ctx, queue[visited], k.name, k.desc)
		if err != nil {
			return nil, err
		}
		if key != "" {
			out = append(out, key)
		}
		for _, sub := range g.subtypes[queue[visited]] {
			if !seen[sub] {
				seen[sub] = true
				queue = append(queue, sub)
			}
		}
	}
	out = uniqueSorted(out)
	// Overlapping hierarchies can repeat targets, so the cache has the same ceiling as the edges.
	if size := len(out) + 1; g.dispatchSize+size <= maxTier2Edges {
		g.dispatch[k] = out
		g.dispatchSize += size
	}
	return out, nil
}

// indexSubtypes records direct subtypes only, so the index grows with the declared supertypes and
// not with the depth of the hierarchy. A supertype that was not found still lists its subtypes.
func (g *methodGraph) indexSubtypes(ctx context.Context) error {
	subtypes := make(map[string][]string, len(g.classes))
	defaults := map[string]bool{}
	for name, cls := range g.classes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if cls.access&accInterface != 0 && !g.callsOnly {
			for sig, method := range cls.methods {
				if method.access&(accAbstract|accStatic|accPrivate) == 0 {
					defaults[sig] = true
				}
			}
		}
		if cls.super != "" {
			subtypes[cls.super] = append(subtypes[cls.super], name)
		}
		for _, iface := range cls.interfaces {
			// Broken input can repeat a supertype; its last entry is then this class already.
			if subs := subtypes[iface]; len(subs) == 0 || subs[len(subs)-1] != name {
				subtypes[iface] = append(subs, name)
			}
		}
	}
	g.subtypes, g.defaults, g.dispatch = subtypes, defaults, map[dispatchKey][]string{}
	return nil
}

func (g *methodGraph) lookupDeclared(owner, name, desc string) string {
	cls := g.classes[owner]
	if cls == nil {
		return ""
	}
	if _, ok := cls.methods[methodSig(name, desc)]; ok {
		return fullMethodKey(owner, name, desc)
	}
	return ""
}

// virtualDispatch returns the method a call selects on typ: the first one in its superclasses, else
// an inherited interface method.
func (g *methodGraph) virtualDispatch(ctx context.Context, typ, name, desc string) (string, error) {
	receiver := typ
	seen := map[string]bool{}
	for depth := 0; typ != "" && !seen[typ]; depth++ {
		if depth&0x3f == 0 {
			if err := ctx.Err(); err != nil {
				return "", err
			}
		}
		seen[typ] = true
		cls := g.classes[typ]
		if cls == nil {
			break
		}
		if _, ok := cls.methods[methodSig(name, desc)]; ok {
			return fullMethodKey(typ, name, desc), nil
		}
		typ = cls.super
	}
	if g.classes[receiver] == nil || !g.defaults[methodSig(name, desc)] {
		return "", nil
	}
	owner, err := g.defaultMethodOwner(ctx, receiver, methodSig(name, desc))
	if owner == "" || err != nil {
		return "", err
	}
	return fullMethodKey(owner, name, desc), nil
}

// defaultMethodOwner returns the interface whose method body typ inherits (JVMS 5.4.6), given that no
// known superclass declares sig. It returns "" when a missing supertype could decide otherwise. JDK
// interfaces cannot: they extend no scanned interface, and a clash forces typ to declare the method.
func (g *methodGraph) defaultMethodOwner(ctx context.Context, typ, sig string) (string, error) {
	var declaring []string
	seen := map[string]bool{typ: true, "java/lang/Object": true, "java/lang/Record": true}
	queue := []string{typ}
	for visited := 0; visited < len(queue); visited++ {
		if visited&0x3f == 0 {
			if err := ctx.Err(); err != nil {
				return "", err
			}
		}
		cls := g.classes[queue[visited]]
		if m := cls.methods[sig]; m != nil && cls.access&accInterface != 0 && m.access&(accStatic|accPrivate) == 0 {
			declaring = append(declaring, cls.name)
		}
		for i, super := range append([]string{cls.super}, cls.interfaces...) {
			if super == "" || seen[super] {
				continue
			}
			seen[super] = true
			if g.classes[super] != nil {
				queue = append(queue, super)
			} else if i == 0 || !strings.HasPrefix(super, "java/") {
				return "", nil
			}
		}
	}
	owner := ""
	for _, candidate := range declaring {
		overridden := false
		for _, other := range declaring {
			if other == candidate || overridden {
				continue
			}
			var err error
			if overridden, err = g.isSubtype(ctx, other, candidate, map[string]bool{}); err != nil {
				return "", err
			}
		}
		if overridden || g.classes[candidate].methods[sig].access&accAbstract != 0 {
			continue
		}
		if owner != "" {
			return "", nil // the JVM throws IncompatibleClassChangeError
		}
		owner = candidate
	}
	return owner, nil
}

func (g *methodGraph) isSubtype(ctx context.Context, typ, want string, seen map[string]bool) (bool, error) {
	queue := []string{typ}
	for visited := 0; len(queue) > 0; visited++ {
		if visited&0x3f == 0 {
			if err := ctx.Err(); err != nil {
				return false, err
			}
		}
		cur := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if cur == want {
			return true, nil
		}
		if cur == "" || seen[cur] {
			continue
		}
		seen[cur] = true
		cls := g.classes[cur]
		if cls == nil {
			continue
		}
		queue = append(queue, cls.super)
		queue = append(queue, cls.interfaces...)
	}
	return false, nil
}

// reachableMethods searches from each root group in turn over one shared reached set, so a method is
// attributed to the first group that reaches it. The reached set equals that of a single search from
// all roots; only the predecessors depend on the group order.
func reachableMethods(ctx context.Context, edges map[string][]string, rootGroups ...[]string) (map[string]bool, map[string]string, error) {
	reached := map[string]bool{}
	prev := map[string]string{}
	for _, roots := range rootGroups {
		if err := searchFrom(ctx, edges, roots, reached, prev); err != nil {
			return nil, nil, err
		}
	}
	return reached, prev, nil
}

// searchFrom runs one breadth-first search from roots and skips every method already in reached.
func searchFrom(ctx context.Context, edges map[string][]string, roots []string, reached map[string]bool, prev map[string]string) error {
	queue := make([]string, 0, len(roots))
	// Seed in key order: a node reached from two roots at one depth keeps the same parent whatever
	// order the classes were read in.
	roots = append([]string(nil), roots...)
	sort.Strings(roots)
	for _, root := range roots {
		if root == "" || reached[root] {
			continue
		}
		reached[root] = true
		queue = append(queue, root)
	}
	for visited := 0; len(queue) > 0; visited++ {
		if visited&0x3ff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		cur := queue[0]
		queue = queue[1:]
		for edgeIdx, next := range edges[cur] {
			if edgeIdx&0x3ff == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			if reached[next] {
				continue
			}
			reached[next] = true
			prev[next] = cur
			queue = append(queue, next)
		}
	}
	return nil
}

// maxTier2PathFrames bounds a reported witness. A longer chain is cut at its target end, so its
// first frame is not the root and is labelled rootNotRecorded. The cap applies to display
// only: candidates are ranked on their full depth before any frame is dropped.
const maxTier2PathFrames = 128

// maxTier2FrameBytes is the longest path element a reachability claim accepts. A longer frame would
// make the claim invalid and lose the verdict.
const maxTier2FrameBytes = 256

// minTier2MethodBytes is the room that a long Maven coordinate must leave for the method text.
const minTier2MethodBytes = 48

// methodKeyPath returns the BFS witness from a root to target as raw method keys, root first,
// capped at maxTier2PathFrames frames kept from the target end, the root itself, and the full depth
// of the chain in frames. The BFS predecessor map is a forest, so the walk ends at a root.
func methodKeyPath(prev map[string]string, target string) (keys []string, root string, depth int) {
	if target == "" {
		return nil, "", 0
	}
	path := []string{target}
	depth = 1
	cur := target
	for prev[cur] != "" {
		cur = prev[cur]
		depth++
		if len(path) < maxTier2PathFrames {
			path = append(path, cur)
		}
	}
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return path, cur, depth
}

// displayPath renders each key followed by its tag. A method text that would push the frame over
// maxTier2FrameBytes is cut, so the tag always survives.
func displayPath(keys, tags []string) []string {
	out := make([]string, len(keys))
	for i, key := range keys {
		out[i] = cutText(displayMethod(key), maxTier2FrameBytes-len(tags[i])) + tags[i]
	}
	return out
}

func cutText(text string, room int) string {
	if len(text) > room {
		return strings.ToValidUTF8(text[:max(room-len("..."), 0)], "") + "..."
	}
	return text
}

// pathPick prefers a witness that starts at an executable entry, then the shortest one by full chain
// depth, breaking ties on the method key so the choice does not depend on map iteration or class
// order. keys may be capped for display; depth is never capped, so a complete witness is never
// dropped for a longer truncated one.
type pathPick struct {
	method   string
	category string
	keys     []string
	depth    int
}

func (p *pathPick) consider(method, category string, keys []string, depth int) {
	if len(keys) == 0 || depth <= 0 {
		return
	}
	better := depth < p.depth || (depth == p.depth && method < p.method)
	if executable := executableRoot(category); executable != executableRoot(p.category) {
		better = executable
	}
	if p.method == "" || better {
		p.method, p.category, p.keys, p.depth = method, category, keys, depth
	}
}

const (
	identityExact                = "identity: exact owner, name and descriptor"
	identityNameOnlyNoDescriptor = "identity: approximate, name only, no JVM descriptor supplied"
	identityNameOnlyUndeclared   = "identity: approximate, name only, descriptor not declared in the artifact"
	identityOwnerUnmatched       = "identity: approximate, class and method name only, owner package not matched"

	rootApplicationMain   = "root: application main method"
	rootMainInitializer   = "root: static initializer of an application main class"
	rootNonPublicMain     = "root: non-public static main, not a Java 8 launcher entry"
	rootApplicationMethod = "root: application method, assumed entry"
	rootNotRecorded       = "root: not recorded, path truncated"
)

func executableRoot(category string) bool {
	return category == rootApplicationMain || category == rootMainInitializer
}

// rootCategory names why a root method was treated as an entry; key must be one of g.entrypoints or
// g.mainInit. Every method of an application class is a root, so only a public static void
// main(String[]) and the static initializers the launcher runs before it are executable entries
// in their own right: the Java 8 launcher refuses any other main. A static main with another access
// level has the launcher's shape without being callable by it, so it is named apart. Any other
// application method supports the path only if something outside invokes it.
func (g *methodGraph) rootCategory(key string) string {
	owner, name, desc, ok := splitMethodKey(key)
	if !ok {
		return rootNotRecorded
	}
	if g.mainInit[key] {
		return rootMainInitializer
	}
	if cls := g.classes[owner]; cls != nil && name == "main" && desc == "([Ljava/lang/String;)V" {
		if m := cls.methods[methodSig(name, desc)]; m != nil && m.access&accStatic != 0 {
			if m.access&accPublic != 0 {
				return rootApplicationMain
			}
			return rootNonPublicMain
		}
	}
	return rootApplicationMethod
}

// subjectDescriptor returns the JVM method descriptor a subject supplies after the method name,
// such as "(Ljava/lang/String;)V". Source-style parameter lists like "(String)" are not
// descriptors and identify no single overload.
func subjectDescriptor(symbol string) (string, bool) {
	i := strings.IndexByte(symbol, '(')
	if i < 0 {
		return "", false
	}
	desc := strings.TrimSpace(symbol[i:])
	if !validJVMMethodDescriptor(desc) {
		return "", false
	}
	return desc, true
}

func validJVMMethodDescriptor(d string) bool {
	if len(d) < 3 || d[0] != '(' {
		return false
	}
	i := 1
	for i < len(d) && d[i] != ')' {
		n := jvmFieldTypeLen(d[i:])
		if n == 0 {
			return false
		}
		i += n
	}
	if i >= len(d) {
		return false
	}
	ret := d[i+1:]
	if ret == "V" {
		return true
	}
	n := jvmFieldTypeLen(ret)
	return n > 0 && n == len(ret)
}

// jvmFieldTypeLen returns the length of the field type at the start of s, or 0 when s does not
// start with one (JVMS 4.3.2).
func jvmFieldTypeLen(s string) int {
	dims := 0
	for dims < len(s) && s[dims] == '[' {
		dims++
	}
	if dims > 255 || dims >= len(s) {
		return 0
	}
	switch s[dims] {
	case 'B', 'C', 'D', 'F', 'I', 'J', 'S', 'Z':
		return dims + 1
	case 'L':
		end := strings.IndexByte(s[dims:], ';')
		if end <= 1 {
			return 0
		}
		if strings.ContainsAny(s[dims+1:dims+end], ".[();") {
			return 0
		}
		return dims + end + 1
	}
	return 0
}

func fullMethodKey(owner, name, desc string) string { return owner + "\x00" + name + "\x00" + desc }

func splitMethodKey(key string) (owner, name, desc string, ok bool) {
	parts := strings.SplitN(key, "\x00", 3)
	if len(parts) != 3 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// displayMethod renders a method key with its descriptor, so overloads stay distinct in a witness.
func displayMethod(key string) string {
	owner, name, desc, ok := splitMethodKey(key)
	if !ok {
		return key
	}
	return strings.ReplaceAll(owner, "/", ".") + "." + name + desc
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
