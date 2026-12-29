// Package ownsbom is Synapse's OWNED SBOM producer: a per-ecosystem parser registry
// that reads dependency manifests/lockfiles directly and emits a normalized sbom.SBOM, WITHOUT shelling
// out to a third-party scanner. It is the detection-independence path – an alternative implementation of
// the ports.SBOMGenerator producer port, swappable with the Syft adapter behind the same port
// (the moat: "not dependent on any one scanner"). Each ecosystem is owned by an EcosystemParser; the
// Registry walks the target tree, dispatches each recognized manifest to its parser, and merges the
// fragments. Vendor-neutral by construction – it imports no scanner library, only domain types.
package ownsbom

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gosum"
	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	// ownsbomVersion identifies this producer in SBOM provenance. Bump when parser behavior changes.
	// 0.8.0: Composer/Mix/Julia/renv/Dart now emit dependency edges (EPIC #1034, #1036).
	// 0.9.0: gradle.lockfile is parsed. The bump matters beyond provenance: an SBOM cached under 0.8.0 for a tree
	// holding a gradle.lockfile has no components from it, and the cache key includes this version.
	// 0.10.0: a component named by several manifests takes the scope sbom.MergeScope picks, not the first
	// manifest's, and a build script's custom test suite is a test configuration (#1692). An SBOM cached under
	// 0.9.0 would keep the walk-order scope.
	// 0.11.0: a Gradle test-only dependency is test scope, not development (#1692). A cached SBOM would keep the
	// development scope, and with it the old exit code.
	// 0.12.0: GitHub Actions `uses:` references in workflows and composite actions are components (#1665). A
	// cached SBOM would not carry them.
	// 0.13.0: retain Go requirement provenance and the root module graph status.
	// 0.21.0: pnpm resolves v5 aliases and plain peer-suffixed values to their peer-context rows. A graph
	// cached under 0.20.0 can lack those direct children and edges.
	// 0.22.0: a bun.lock package carries the integrity digest its entries declare (#2127). An SBOM cached under
	// 0.21.0 has no checksum on any Bun package.
	// 0.23.0: a hosted Dart package carries the sha256 its pubspec.lock description declares. An SBOM
	// cached under 0.22.0 has no checksum on any Dart package.
	// 0.24.0: a Go requirement carries the module content checksum its go.sum records for that exact version.
	// An SBOM cached under 0.23.0 has no content checksum on any Go module.
	// 0.25.0: a pnpm project link carries each importer declaration and its version request. A graph cached
	// under 0.24.0 has no request on any pnpm project link.
	// 0.26.0: a Bun package version whose installed copies reach different packages is one graph node per
	// copy group. A graph cached under 0.25.0 merges them and reaches peers the copy cannot see.
	// 0.27.0: Bun peer coverage distinguishes missing required and optional peers from workspace-supplied peers.
	// An SBOM cached under 0.26.0 cannot make that distinction.
	// 0.28.0: a pnpm package version reached through several peer snapshots is one graph node per snapshot.
	// A graph cached under 0.27.0 merges them and reaches peers the snapshot did not select.
	// 0.29.0: a pnpm workspace member is one graph node per importer directory and owns the links its importer
	// declares. A graph cached under 0.28.0 has no member nodes or member links.
	// 0.30.0: a bun.lock workspace's required HTTP(S) archive requests are counted on the document
	// (BunArchiveOmissions) and disclosed as a source warning. A document cached under 0.29.0 carries no
	// count, so a tree whose lock requires an archive could still read as fully resolved.
	// 0.31.0: a versioned Go replacement carries its effective module and content checksum
	// (GoModule.ContentModule). An SBOM cached under 0.30.0 lacks that source on replaced modules.
	// 0.32.0: Pipfile.lock includes packages pinned in custom categories. An SBOM cached under 0.31.0
	// lacks them.
	// 0.33.0: Gemfile.lock components carry the SHA-256 recorded for their exact spec. An SBOM cached
	// under an earlier version lacks those digests.
	// 0.34.0: a pnpm lock that requires a remote tarball or git package discloses it as a source warning and
	// partial resolution, and never lists its URL as a package. An SBOM cached under 0.33.0 can read as
	// fully resolved, or carry that URL.
	// 0.35.0: a pnpm lock with two YAML documents is read to its end. An SBOM cached under 0.34.0 can hold
	// only the packages of pnpm's own document. A required pnpm package without a snapshot makes resolution
	// partial at any depth. A package that Gemfile.lock or Pipfile.lock takes from git, a URL or a path is
	// disclosed, and never listed as the registry package with the same name.
	// 0.36.0: composer.lock components carry the licenses the lock records, with the lock as their source.
	// An SBOM cached under 0.35.0 lists those packages without a license.
	// 0.37.0: a package version pinned by several lockfiles lists every one of them, and keeps a checksum one
	// of them recorded whatever the walk order (it is dropped only when two locks disagree). An SBOM cached
	// under an earlier version names only the first lockfile walked.
	// 0.38.0: two lockfiles that disagree about a checksum drop it whatever the folder order, a Python package
	// keeps the smallest of its recorded hashes, and a pnpm member that two lockfiles cover lists its manifest
	// once. An SBOM cached under 0.37.0 can differ in all three.
	// 0.39.0: Python lockfiles that list different files of one release keep the smallest digest they share.
	// An SBOM cached under 0.38.0 can lack it.
	// 0.40.0: nested Go modules that require one version keep its content checksum only when they agree on the
	// source and the checksum. An SBOM cached under 0.39.0 can carry the checksum of the first folder by name.
	// 0.41.0: a workspace replacement can change the source of a Go module checksum.
	// 0.42.0: a mix.lock package is named after its Hex package, not after its OTP application. An SBOM cached
	// under 0.41.0 can name another package and miss the edges to a renamed one.
	// 0.43.0: a mix.lock package carries the SHA-256 of its archive that the lock declares. An SBOM cached under
	// 0.42.0 has no checksum on any Hex package.
	// 0.44.0: cached inventories from 0.43.0 omit all uv.lock distribution hashes.
	ownsbomVersion = "ownsbom/0.44.0"
	// maxManifestBytes caps a single manifest read so a hostile/corrupt repo cannot OOM the scan with an
	// absurd file. Real manifests are KB–low-MB; exceeding this is malicious or wrong, so it fails loud.
	maxManifestBytes = 64 << 20
	// maxManifests bounds the total manifests parsed in one scan, so a repo with a pathological NUMBER of
	// manifests (millions of tiny go.mod) fails loud rather than accumulating unbounded memory/time.
	maxManifests = 50_000
)

// ParseInput is everything an EcosystemParser needs to parse one matched manifest: its full path +
// content, plus the containing directory so a parser can read a COMPANION lockfile – many ecosystems
// pin versions in a lockfile separate from the dependency-declaring manifest (poetry.lock beside
// pyproject.toml, package-lock.json beside package.json, the pom.xml parent/BOM chain). Carried as a
// struct so the contract can grow fields without breaking the parsers that implement it.
type ParseInput struct {
	Dir     string // directory containing the manifest (for a parser's companion-file reads)
	Path    string // full path of the matched manifest (scope/glob decisions + Component.Location)
	Content []byte // the matched manifest's bytes
	// Root is the scan target directory. A parser that looks above Dir for build configuration (Maven's
	// .mvn/maven.config) stops here. Empty means "do not look above Dir". Scope classification measures Path
	// from here too (PathScope).
	Root       string
	workspaces map[npmWorkspace]bool
	goContents goContents
	goWork     goWorkspaces
	// inputs records a file that a parser opens and SBOMProducerIdentity does not cover. Nil records nothing.
	inputs *inputRecorder

	ChecksumConflicts ChecksumConflicts // optional, shared by the parsers of one walk
}

// PathScope classifies the manifest's scope from the part of Path below Root. Parsers classify through it
// and never hand Path to sbom.ClassifyScope directly: Path is absolute, and the directories above Root (a
// CI checkout at /builds/team/test/app, a server workspace under a temp dir) are not part of the project.
// Without a Root, an absolute Path keeps only its file name, which can demote nothing on a directory name.
func (in ParseInput) PathScope() string { return sbom.ClassifyScope(in.Root, in.Path, "") }

// EcosystemParser owns one package ecosystem: it claims a set of manifest filenames (markers) and parses
// one (with its directory context) into normalized SBOM fragments (components + dependency edges).
// Implementations are PURE w.r.t. the registry's contract and return domain types only, so a vendor
// parser type never crosses this boundary; a parser that reads a companion file does its own bounded I/O.
type EcosystemParser interface {
	Ecosystem() string // "go", "npm",...
	Markers() []string // manifest basenames it parses, e.g. "go.mod" (matched case-insensitively)
	Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error)
}

// PathMatcher is implemented by a parser whose manifests are recognized by where they sit rather than by a
// fixed basename, such as GitHub Actions workflows, which may have any name under .github/workflows.
type PathMatcher interface {
	// MatchesPath reports whether the file at rel, a slash-separated path relative to the scan root, is a
	// manifest this parser owns.
	MatchesPath(rel string) bool
}

// Registry is an owned SBOM producer: it dispatches each recognized manifest to its EcosystemParser and
// merges the result into one normalized sbom.SBOM. It satisfies ports.SBOMGenerator.
type Registry struct {
	byMarker map[string]EcosystemParser // lower-cased manifest basename -> parser
	byPath   []EcosystemParser          // parsers that also recognize manifests by path (PathMatcher)
	ecos     []string                   // distinct ecosystems present, sorted
	// mavenFetcher is kept so the registry can report what POM fetching could not do. It is the same instance
	// the Maven parser holds, so its per-scan state is the state being reported.
	mavenFetcher POMFetcher
	// mavenBuildWarning is a fixed account of the Maven build configuration, such as an explicitly configured
	// settings.xml that could not be read. It is restated on every generation.
	mavenBuildWarning string
}

var (
	_ ports.RootFSManifestGenerator = (*Registry)(nil)
	_ ports.SBOMGenerator           = (*Registry)(nil)
	_ ports.SBOMWarningReporter     = (*Registry)(nil)
	_ ports.SBOMProducerIdentity    = (*Registry)(nil)
)

// SBOMProducerIdentity identifies the registry and the content of every input it would read, but Maven
// resolution can depend on external state. A tree with a directory the walk cannot list, or a manifest it cannot
// stat or read, is not cacheable either: its inventory is a lower bound, and a cached copy would be served as
// complete once the tree is readable again. A manifest that stats but cannot be read during generation shows up
// only there, so the caller does not store such a document.
//
// The identity folds the relative path and SHA-256 of each manifest and each companion file a parser reads beside
// it (go.sum, go.work, package.json, Cargo.toml, Gemfile, pubspec.yaml). A lockfile can also name a workspace member that
// this walk does not reach; generation then sets SBOM.UnkeyedInput and the caller does not store the document.
// The SBOM cache's own key is file metadata only, so without this two trees whose manifests share path, size and
// modification time, as reproducible archives make them, would share an entry and one tree's packages would be
// reported for the other.
func (r *Registry) SBOMProducerIdentity(ctx context.Context, dir string) (string, bool, error) {
	cacheable := true
	var unreadable ports.UnreadablePaths
	inputs := newInputDigest(dir)
	add := func(kind byte, path string) error {
		if !inputs.add(kind, path) {
			cacheable = false
			return fs.SkipAll
		}
		return nil
	}
	err := r.walkManifestInputs(ctx, dir, &unreadable, true, func(path string, parser EcosystemParser) error {
		// Package warnings describe skipped inputs and are not persisted in the cache.
		_, archive := parser.(packaged)
		if archive || strings.EqualFold(filepath.Base(path), "pom.xml") {
			cacheable = false
			return fs.SkipAll
		}
		return add('m', path)
	}, func(path string) error {
		if filepath.Base(path) == "go.work" {
			if data, ok := readManifestFile(path); ok {
				_, absolute, err := gosum.ParseWorkspace(data, filepath.Dir(path))
				if absolute || err != nil {
					cacheable = false
					return fs.SkipAll
				}
			}
		}
		return add('c', path)
	})
	if err != nil || !cacheable || unreadable.Total != 0 {
		return ownsbomVersion, false, err
	}
	return ownsbomVersion + "\x00inputs:" + inputs.sum256(), true, nil
}

// New builds a registry from the given parsers. Two parsers claiming the same marker is a configuration
// error (ambiguous dispatch), not a silent last-wins. Markers are matched case-insensitively (a Gemfile
// vs gemfile, and case-insensitive filesystems), matching the existing manifest enricher's convention.
func New(parsers ...EcosystemParser) (*Registry, error) {
	r := &Registry{byMarker: make(map[string]EcosystemParser)}
	ecoset := map[string]bool{}
	for _, p := range parsers {
		if p == nil {
			return nil, fmt.Errorf("%w: nil ecosystem parser", shared.ErrValidation)
		}
		for _, m := range p.Markers() {
			lm := strings.ToLower(m)
			if _, dup := r.byMarker[lm]; dup {
				return nil, fmt.Errorf("%w: two parsers claim marker %q", shared.ErrValidation, lm)
			}
			r.byMarker[lm] = p
		}
		if _, ok := p.(PathMatcher); ok {
			r.byPath = append(r.byPath, p)
		}
		if !ecoset[p.Ecosystem()] {
			ecoset[p.Ecosystem()] = true
			r.ecos = append(r.ecos, p.Ecosystem())
		}
	}
	sort.Strings(r.ecos)
	return r, nil
}

// DefaultRegistry assembles the owned parsers into the detection-independent SBOM producer, covering Go,
// JS (npm/yarn/pnpm), Python (PyPI/Poetry/Pipfile/uv/Conda), Rust, Java (Maven + Gradle), Ruby, PHP,.NET,
// Swift, Dart, Elixir, R (renv), Julia, and Conan. The parsers claim distinct markers, so New does not
// error here in practice.
func DefaultRegistry() (*Registry, error) {
	return DefaultRegistryWith(RegistryOptions{})
}

// RegistryOptions carries the capabilities a caller chooses to grant the owned parsers. Every field is off by
// default, so DefaultRegistry stays the inert, offline-safe producer and a caller opts in explicitly.
type RegistryOptions struct {
	// MavenPOMFetcher lets the Maven parser resolve a POM the local repository does not hold. Without it a
	// machine that has never run Maven, which is what a CI runner is, resolves almost none of a Spring
	// project's tree. It makes outbound https requests, so it belongs to an online scan only and an --offline
	// scan must leave it nil.
	MavenPOMFetcher POMFetcher
	// MavenBuild is the Maven build configuration profiles are evaluated against. Nil reads it from
	// SYNAPSE_MAVEN_PROFILES, SYNAPSE_MAVEN_PROPERTIES and the operator's settings.xml <activeProfiles>.
	MavenBuild *MavenBuildConfig
}

// SBOMWarnings reports what the producer could not resolve, so a truncated dependency tree is never mistaken
// for a small one. Today that is the Maven POM fetcher's account of hosts it could not use.
func (r *Registry) SBOMWarnings() []string {
	if r == nil || r.mavenFetcher == nil {
		return nil
	}
	if _, scoped := r.mavenFetcher.(scanScopedFetcher); scoped {
		return nil // a scan-scoped fetcher's warnings travel on the generated document instead
	}
	return r.mavenFetcher.Warnings()
}

// DefaultRegistryWith assembles the owned parsers with the granted capabilities.
func DefaultRegistryWith(opts RegistryOptions) (*Registry, error) {
	var build MavenBuildConfig
	var buildWarning string
	if opts.MavenBuild != nil {
		build = *opts.MavenBuild
	} else {
		build, buildWarning = MavenBuildConfigFromEnv()
	}
	reg, err := New(GoMod{}, NPM{}, Yarn{}, Pnpm{}, Bun{}, PyPI{}, Poetry{}, Pipfile{}, UV{}, Cargo{},
		Maven{Fetcher: opts.MavenPOMFetcher, Build: build}, Gradle{}, GradleLockfile{}, BuildGradle{}, Gem{}, Composer{}, NuGet{},
		NuGetAssets{}, Swift{}, Dart{}, Elixir{}, Conda{}, Renv{}, Julia{}, Conan{}, GitHubActions{},
		packaged("npm"), packaged("pypi"), packaged("maven"))
	if err != nil {
		return nil, err
	}
	reg.mavenFetcher = opts.MavenPOMFetcher
	reg.mavenBuildWarning = buildWarning
	return reg, nil
}

// MarkerEcosystems returns each registry marker mapped to the ecosystem parser that claims it.
func (r *Registry) MarkerEcosystems() map[string]string {
	out := make(map[string]string, len(r.byMarker))
	for marker, parser := range r.byMarker {
		out[marker] = parser.Ecosystem()
	}
	return out
}

// GenerateRootFSManifests leaves installed packages and archives to the
// image cataloger. A separate release scan uses the full registry.
func (r *Registry) GenerateRootFSManifests(ctx context.Context, root string) (*sbom.SBOM, error) {
	manifests := *r
	manifests.byPath = slices.DeleteFunc(slices.Clone(r.byPath), func(parser EcosystemParser) bool {
		_, release := parser.(packaged)
		return release
	})
	return manifests.Generate(ctx, root)
}

// Generate walks the target directory, parses every recognized manifest with its EcosystemParser, and
// merges the fragments into a normalized SBOM. Manifests are matched by basename (case-insensitive);
// unknown files and dependency-cache/VCS directories (node_modules, vendor,.git, …) are skipped. A
// manifest that fails to parse fails the whole scan with its path (fail-loud – a silently-dropped
// manifest is undercounted risk). Components are de-duplicated by identity (PURL, else name@version): the
// first copy is kept and sbom.MergeScope decides its scope across every copy, so a package one manifest
// declares for production is production even when a test-only declaration was walked first (#1692). Edges
// are concatenated. Hardened against a hostile tree: non-regular files are skipped (no symlink
// escape), each manifest is size-capped, and the total manifest count is bounded.
func (r *Registry) Generate(ctx context.Context, targetRef string) (*sbom.SBOM, error) {
	var comps []sbom.Component
	var deps []sbom.Dependency
	var goGraph string
	workspaces := make(map[npmWorkspace]bool)
	nestedRoots := make(map[int]string)
	goSums := goContents{}
	goWork := goWorkspaces{}
	index := map[string]int{} // component identity -> position in comps
	evidence := sbom.LicenseEvidenceIndex{}
	conflicts := ChecksumConflicts{}
	pins := map[int]*lockPins{} // position in comps -> what each lockfile records, for a version several pin
	// Notes are per generation, so one scan's unresolved coordinates never reach another scan's report.
	notes := &producerNotes{}
	if r.mavenBuildWarning != "" {
		notes.add(r.mavenBuildWarning)
	}
	parseCtx := withProducerNotes(ctx, notes)
	// The configured fetcher outlives this scan; its per-scan state is split off so nothing one scan learned or
	// was refused is applied to another tenant's scan.
	scanFetcher := r.mavenFetcher
	if scoped, ok := scanFetcher.(scanScopedFetcher); ok {
		scanFetcher = scoped.ForScan()
		parseCtx = withScanPOMFetcher(parseCtx, scanFetcher)
	}
	var unreadable ports.UnreadablePaths
	inputs := &inputRecorder{reached: map[string]bool{}}
	walkErr := r.walkManifests(ctx, targetRef, &unreadable, false, func(path string, parser EcosystemParser) error {
		content, err := os.ReadFile(path) // #nosec G304 -- WalkDir entry under the target root, re-verified regular (non-symlink) via Lstat immediately above
		if err != nil {
			// A manifest that cannot be read is named and skipped, like a directory that cannot be listed.
			// One that is read and fails to parse still fails the generation below.
			unreadable.Add(relToTarget(targetRef, path))
			return nil
		}
		if _, archive := parser.(packaged); !archive {
			content = decodeManifestText(content)
		}
		dir := filepath.Dir(path)
		pcomps, pdeps, perr := parser.Parse(parseCtx, ParseInput{Dir: dir, Path: path, Content: content, Root: targetRef, workspaces: workspaces, goContents: goSums, goWork: goWork, inputs: inputs, ChecksumConflicts: conflicts})
		if perr != nil {
			return fmt.Errorf("parse %s: %w", ports.DisplayPath(relToTarget(targetRef, path)), perr)
		}
		if parser.Ecosystem() == "go" && path == filepath.Join(targetRef, "go.mod") {
			goGraph = sbom.GoGraphManifestOnly
		}
		// Reserve room for a full manifest before copying its components into the inventory.
		comps = slices.Grow(comps, len(pcomps))
		for _, c := range pcomps {
			// A parser that splits one package version into several graph nodes names each with a
			// DependencyRef; those copies stay separate so their edges do not merge.
			id := c.DependencyID()
			if i, dup := index[id]; dup {
				evidence.Merge(i, &comps[i], c)
				// Every lockfile that pins this version owns the finding, so all of them are kept.
				if pins[i] == nil {
					pins[i] = &lockPins{checksums: LockChecksums{}}
					pins[i].add(comps[i])
				}
				pins[i].add(c)
				// A nested go.mod can sort before the root and declare the same
				// release indirectly. The build list resolves the root requirement.
				if c.GoModule != nil && path == filepath.Join(targetRef, "go.mod") {
					comps[i].GoModule, comps[i].Location = c.GoModule, path
				}
				// The first copy stays the component, but not its scope: the walk reached its manifest first
				// because of the directory names, which says nothing about how the dependency is used. Location
				// follows the scope, since it names the manifest the scope came from.
				if scope := sbom.MergeScope(comps[i].Scope, c.Scope); scope != comps[i].Scope {
					comps[i].Scope, comps[i].Location = scope, c.Location
				}
				continue
			}
			index[id] = len(comps)
			c.Supplier, c.SupplierSource = sbom.SupplierWithSource(c.Supplier, c.PURL)
			comps = append(comps, c)
		}
		if dir != filepath.Clean(targetRef) {
			for i, row := range pdeps {
				if row.ProjectRoot {
					nestedRoots[len(deps)+i] = dir
				}
			}
		}
		deps = append(deps, pdeps...)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	for i := range comps {
		if pins[i] != nil {
			pins[i].apply(&comps[i])
		} else {
			comps[i].Checksums = OneChecksumPerAlgorithm(comps[i].Checksums)
		}
		comps[i].Checksums = conflicts.Filter(comps[i].PURL, comps[i].Checksums)
		if comps[i].GoModule != nil {
			goSums.apply(&comps[i])
		}
	}
	// A nested manifest can describe an installed workspace. Resolve owners
	// after the walk so a parent lock sorted later can identify that workspace.
	for i, dir := range nestedRoots {
		if workspaces[npmWorkspace{dir, deps[i].Ref}] {
			deps[i].ProjectRoot = false
		}
	}
	var bunPeers *sbom.BunPeerCoverage
	if notes.bunPeers != (sbom.BunPeerCoverage{}) {
		bunPeers = &notes.bunPeers
	}
	return &sbom.SBOM{
		TargetRef:           targetRef,
		Source:              "ownsbom",
		GeneratorVersion:    ownsbomVersion,
		Components:          comps,
		Dependencies:        deps,
		GoModuleGraph:       goGraph,
		BunPeers:            bunPeers,
		BunArchiveOmissions: bunArchiveOmissionsOf(notes),
		Warnings:            generationWarnings(notes, scanFetcher, r.mavenFetcher),
		Unreadable:          unreadable.Paths,
		UnreadableTotal:     unreadable.Total,

		UnresolvedRequiredSelection: notes.hasMissingRequiredSelection(),
		UnkeyedInput:                inputs.unkeyed,
	}, nil
}

// walkManifests applies the same traversal and size boundaries to generation and cache eligibility. A
// directory below the target that cannot be listed, or a manifest that cannot be stat'ed, is recorded in
// unreadable and skipped, so one unreadable directory costs the components under it and not the whole
// inventory. stopAtUnreadable ends the walk at the first one, for a caller that only needs to know there is
// one. An unreadable target still fails.
func (r *Registry) walkManifests(ctx context.Context, targetRef string, unreadable *ports.UnreadablePaths, stopAtUnreadable bool, visit func(string, EcosystemParser) error) error {
	return r.walkManifestInputs(ctx, targetRef, unreadable, stopAtUnreadable, visit, nil)
}

// walkManifestInputs is walkManifests that also reports each regular companion file (see companionInput) to
// companion, when it is non-nil. Companions are not manifests: no parser is dispatched for them and they count
// against no manifest cap.
func (r *Registry) walkManifestInputs(ctx context.Context, targetRef string, unreadable *ports.UnreadablePaths, stopAtUnreadable bool, visit func(string, EcosystemParser) error, companion func(string) error) error {
	skipped := func(path string) error {
		unreadable.Add(relToTarget(targetRef, path))
		if stopAtUnreadable {
			return fs.SkipAll
		}
		return nil
	}
	info, err := os.Stat(targetRef)
	if err != nil {
		return fmt.Errorf("stat target: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: ownsbom target must be a directory, got %q", shared.ErrValidation, targetRef)
	}
	manifests := 0
	return filepath.WalkDir(targetRef, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == targetRef {
				return err
			}
			// Directories SkipDir names never get here: WalkDir asks before it reads them, so an unreadable
			// node_modules stays silent while an unreadable dist, which can hold a lockfile, is named.
			return skipped(path)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if companion != nil && d.Name() == "go.work" && !d.Type().IsRegular() {
			return companion(path)
		}
		if d.IsDir() {
			if path == targetRef {
				return fssecurity.CheckDirectorySearch(path)
			}
			if SkipDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // cheap pre-filter from the cached dir entry (symlink/device/etc.)
		}
		parser, ok := r.parserFor(relToTarget(targetRef, path))
		if !ok {
			if companion != nil && companionInput(d.Name()) {
				return companion(path)
			}
			return nil
		}
		// Re-stat via Lstat right before the read (parity with the SAST adapter): narrows the TOCTOU
		// window where a regular manifest is swapped for a symlink after WalkDir cached its type, and
		// yields the authoritative size for the cap – never follow a symlinked manifest out of the tree.
		fi, lerr := os.Lstat(path)
		if lerr != nil {
			// A manifest listed in a directory that can be read but not searched (mode r--) cannot be
			// stat'ed. It is a gap in the inventory, named like an unreadable directory.
			return skipped(path)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		if fi.Size() > maxManifestBytes {
			if _, archive := parser.(packaged); archive {
				return skipped(path)
			}
			return fmt.Errorf("%w: manifest %s is %d bytes (> %d cap)", shared.ErrValidation, ports.DisplayPath(relToTarget(targetRef, path)), fi.Size(), maxManifestBytes)
		}
		if manifests++; manifests > maxManifests {
			return fmt.Errorf("%w: target exceeds %d manifests; refusing to scan", shared.ErrValidation, maxManifests)
		}
		return visit(path, parser)
	})
}

// relToTarget returns a workspace-relative diagnostic path. Never expose an outside path if a caller changes.
func relToTarget(targetRef, path string) string {
	rel, err := filepath.Rel(targetRef, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "(unknown path)"
	}
	return filepath.ToSlash(rel)
}

// MatchesPath reports whether the registry reads this workspace-relative path.
func (r *Registry) MatchesPath(rel string) bool {
	_, ok := r.parserFor(rel)
	return ok
}

func (r *Registry) parserFor(rel string) (EcosystemParser, bool) {
	if p, ok := r.byMarker[strings.ToLower(filepath.Base(rel))]; ok {
		return p, true
	}
	rel = filepath.ToSlash(rel)
	for _, p := range r.byPath {
		if p.(PathMatcher).MatchesPath(rel) {
			return p, true
		}
	}
	return nil, false
}

// SkipDir prunes dependency-cache + VCS directories so the registry parses only top-level manifests, not
// a vendored copy's nested manifests (which would double-count or mis-scope). The acquirer's completeness
// walk and synapse-cli doctor prune the same directories, so a lockfile the registry never reads cannot
// change what they report.
func SkipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".idea", ".vscode", ".hg", ".svn":
		return true
	}
	return false
}

// readManifestFile safely reads a COMPANION manifest beside a matched lockfile (e.g. Cargo.toml next to
// Cargo.lock): it must be a regular file (Lstat – never follow a symlink out of the tree) under the size
// cap. ok=false on any miss (missing, irregular, oversized) – a companion read is best-effort, never
// fatal. Parsers whose scope/version data lives in a sibling file use this rather than a raw os.ReadFile,
// so the registry's file-safety posture (no symlink escape, bounded size) extends to companion reads.
//
// CALLER CONTRACT: pass a fixed basename joined to a registry-derived directory – filepath.Join(in.Dir,
// "<name>") – NEVER a path derived from manifest CONTENT. The Lstat/size guards block symlinks + oversize
// but not an in-tree-relative `..`; a future content-derived companion path (e.g. a Maven module ref)
// must add explicit root containment (filepath.Rel/Clean) before calling this. The basename must be one that
// companionInput lists: any other file is refused, because the cache identity would not cover it.
func readManifestFile(path string) ([]byte, bool) {
	if !companionInput(filepath.Base(path)) {
		return nil, false
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxManifestBytes {
		return nil, false
	}
	content, err := os.ReadFile(path) // #nosec G304 -- regular file, size-capped via Lstat above, under the target tree
	if err != nil {
		return nil, false
	}
	return decodeManifestText(content), true
}

// decodeManifestText normalises a manifest to UTF-8 before any parser sees it. A requirements.txt written
// on Windows through a PowerShell redirect is UTF-16LE with a byte-order mark, and every parser here reads
// bytes: the pinned versions are all there and none of them match, so the file yields nothing and the
// repository reports an empty inventory. Found on a real service whose requirements.txt holds 122 pinned
// Python dependencies, all of them invisible.
//
// Only a byte-order mark converts. A BOM is an explicit declaration by the writer, so acting on it cannot
// misread a file; guessing an encoding from content could, and a manifest is exactly the wrong place to
// guess. A UTF-8 BOM is stripped for the same reason: it would otherwise sit on the first key and break the
// first entry alone, which is worse than failing outright because it looks like a parse that worked.
func decodeManifestText(content []byte) []byte {
	switch {
	case len(content) >= 3 && content[0] == 0xEF && content[1] == 0xBB && content[2] == 0xBF:
		return content[3:]
	case len(content) >= 2 && content[0] == 0xFF && content[1] == 0xFE:
		return utf16ToUTF8(content[2:], true)
	case len(content) >= 2 && content[0] == 0xFE && content[1] == 0xFF:
		return utf16ToUTF8(content[2:], false)
	}
	return content
}

// utf16ToUTF8 decodes UTF-16 code units, honouring surrogate pairs. An unpaired surrogate or a trailing odd
// byte becomes U+FFFD rather than aborting: a manifest with one bad rune should still yield its other
// entries, which is the same posture the parsers take toward a line they cannot read.
func utf16ToUTF8(b []byte, little bool) []byte {
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if little {
			units = append(units, uint16(b[i])|uint16(b[i+1])<<8)
		} else {
			units = append(units, uint16(b[i])<<8|uint16(b[i+1]))
		}
	}
	return []byte(string(utf16.Decode(units)))
}
