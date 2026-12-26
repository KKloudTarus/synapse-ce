// Package sbom models a Software Bill of Materials and its components/licenses.
package sbom

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// ClassifyFirstParty marks components whose module identity belongs to the scanned
// project itself (first-party). localModules is the set of module paths declared in
// the repository (go.mod `module`, package.json name, …).
//
// A component is first-party only when it BOTH (a) name-matches a local module AND
// (b) has no resolvable version. A real third-party dependency is pinned to a
// resolved version by its lockfile, so it is never misclassified even when the repo
// happens to contain a same-named local manifest (e.g. a third-party `vue@2.7.16`
// alongside a local package.json named "vue"). First-party classification only
// changes behavior for unversioned modules (they cannot be confirmed against an
// advisory), so gating on version-resolution is both the bug fix and semantically
// correct.
func ClassifyFirstParty(comps []Component, localModules []string) {
	if len(localModules) == 0 {
		return
	}
	set := make(map[string]bool, len(localModules))
	for _, m := range localModules {
		if m = strings.TrimSpace(m); m != "" {
			set[m] = true
		}
	}
	matches := func(name string) bool {
		if set[name] {
			return true
		}
		for m := range set {
			if strings.HasPrefix(name, m+"/") {
				return true
			}
		}
		return false
	}
	for i := range comps {
		if IsResolvedVersion(comps[i].Version) {
			continue // a resolved version means it's a real (third-party) package
		}
		if matches(comps[i].Name) {
			comps[i].FirstParty = true
		}
	}
}

// Format enumerates supported SBOM document formats.
type Format string

const (
	FormatCycloneDX Format = "cyclonedx"
	FormatSPDX      Format = "spdx"
)

// SBOM is a software bill of materials for a scanned target.
type SBOM struct {
	ID               shared.ID
	TargetRef        string // repo path, directory, or container image reference
	Source           string // generator, e.g. "syft"
	GeneratorVersion string // generator tool version, captured for reproducibility
	Components       []Component
	Dependencies     []Dependency // edges of the dependency graph (by component identity)

	// A subject without a package identity stays outside the inventory.
	DeclaredSubject *Component     `json:",omitempty"`
	DeclaredTools   []EvidenceTool `json:",omitempty"`
	// DeclaredToolRefs binds identity evidence to existing graph nodes.
	DeclaredToolRefs map[string]string `json:",omitempty"`

	// DependencyResolver identifies the import rules used to resolve document-local references.
	DependencyResolver string `json:",omitempty"`

	// GoModuleGraph records the result for the root go.mod, including successful graphs with no internal edges.
	GoModuleGraph string `json:",omitempty"`
	// BunPeers records dependency coverage separately from component inventory.
	BunPeers *BunPeerCoverage `json:",omitempty"`

	// Raw is the generator's original SBOM document (e.g. CycloneDX JSON from Syft),
	// kept so a downstream detector (Grype) consumes the EXACT SBOM rather than a
	// lossy reconstruction. Not persisted or serialized (json:"-").
	Raw []byte `json:"-"`

	// Warnings are what the producer could not resolve, or resolved only conditionally, in THIS generation:
	// a Maven version range with no repository metadata, a profile whose activation depends on the build
	// machine. They belong to the scan that generated the document, so they are never persisted or cached
	// with it (json:"-"); the scan copies them into its source warnings.
	Warnings []string `json:"-"`

	// Unreadable names what the producer would have read below the target in THIS generation and could not: a
	// directory it could not list, or a manifest it could not open. The producer keeps every component it
	// did read, so a non-zero UnreadableTotal makes the inventory a lower bound. Unreadable holds a bounded,
	// display-safe prefix of the paths, relative to the target; UnreadableTotal counts all of them. Like
	// Warnings, both belong to one generation and are never persisted or cached (json:"-").
	Unreadable      []string `json:"-"`
	UnreadableTotal int      `json:"-"`

	// UnresolvedRequiredSelection records that the producer recognized a package that a lock requires and
	// the inventory does not hold, in THIS generation: a selection without a snapshot, or a package from
	// a remote tarball, git or a path that the scan does not read. A pnpm lock whose layout the parser does
	// not know counts too. The
	// component the lock would have selected cannot be inventoried, so resolution is a lower bound even
	// when every component it did read is pinned. The structured bit, not the warning text, is what the
	// resolution decision reads, so rewording a warning cannot change coverage. Like Warnings, it belongs
	// to one generation and is never persisted or cached (json:"-").
	UnresolvedRequiredSelection bool `json:"-"`

	// BunArchiveOmissions counts the dependency requests a bun.lock's workspaces declared as required
	// (dependencies/devDependencies) against a direct HTTP(S) archive, in THIS generation. Such a locator
	// identifies an artifact, not a version, so the parser keeps the lock's pinned components but cannot
	// represent the archive as one. A non-zero count means dependency resolution covered a subset of what
	// the lock requires, even when every retained component is pinned and the graph is clean. Like
	// Warnings it belongs to one generation and is never persisted or cached (json:"-").
	BunArchiveOmissions int `json:"-"`

	// UnkeyedInput records that the producer opened a file that its cache identity does not cover, in THIS
	// generation, such as a workspace member behind a symlink or below vendor. Another tree with the same
	// identity can hold a different file there, so the document must not be cached.
	UnkeyedInput bool `json:"-"`

	Audit shared.Audit
}

// BunPeerCoverage counts peer declarations across the scanned Bun locks, once per installed copy. A peer is
// missing when the slot it resolves to is absent or holds no compatible version.
type BunPeerCoverage struct {
	MissingRequired int
	MissingOptional int
	Workspace       int
}

// HasMissingRequired reports whether required Bun peers could not be resolved.
func (c *BunPeerCoverage) HasMissingRequired() bool {
	return c != nil && c.MissingRequired > 0
}

// Diagnostic summarizes peer evidence without exposing package names or paths.
func (c *BunPeerCoverage) Diagnostic() string {
	if c == nil || *c == (BunPeerCoverage{}) {
		return ""
	}
	return fmt.Sprintf("Bun peer dependencies: %d required and %d optional without a compatible package, %d supplied by a local workspace", c.MissingRequired, c.MissingOptional, c.Workspace)
}

const (
	GoGraphManifestOnly = "manifest-only"
	GoGraphComplete     = "complete"
	GoGraphIncomplete   = "incomplete"
	GoGraphUnavailable  = "unavailable"
	GoGraphDisabled     = "disabled"
)

// GoModule separates a go.mod requirement from membership in the selected module list.
// Selection alone does not establish that any package was compiled.
type GoModule struct {
	Requirement string `json:",omitempty"` // original minimum, empty for a selection without a root declaration
	Indirect    bool   `json:",omitempty"` // the require directive has a // indirect comment
	Selected    bool
	// ContentH1 is the h1: module content checksum that the go.sum beside the manifest records for the
	// component's own path and version, or for the ContentModule coordinate when a versioned replace
	// supplied a different module. It is a recorded declaration: nothing fetched or hashed the module. It
	// covers the module's file tree, so it is not a digest of the module zip, an executable or a single file,
	// and a "/go.mod" checksum never fills it. Empty when go.sum records no content line for this version,
	// when the line is malformed or contradicted, when a local or unresolved replacement supplies the module, or
	// when nested modules without a root requirement disagree about its source or checksum.
	ContentH1 string `json:",omitempty"`
	// ContentModule is the effective "<path>@<version>" that ContentH1 hashes when a versioned
	// replace directive supplied the module from a different path or version. Empty when ContentH1
	// is empty or applies directly to the component's own path and version.
	ContentModule string `json:",omitempty"`
}

// Component is a single dependency / package.
type Component struct {
	Name     string
	Version  string
	PURL     string // package URL (purl spec)
	CPE      string `json:",omitempty"` // authoritative CPE 2.3 identifier from the SBOM producer
	Licenses []License
	GoModule *GoModule `json:",omitempty"`

	// Supplier is the entity that supplies the component (a Maven groupId, an npm scope, a GitHub org, a
	// package registry) – the NTIA "supplier name" minimum SBOM element. Captured from the producer/imported
	// SBOM when it carries one, else derived from the PURL namespace (SupplierFromPURL); empty when neither
	// yields one (a bare, namespaceless package). Emitted as SPDX PackageSupplier on export.
	Supplier string `json:",omitempty"`
	// SupplierSource records HOW Supplier was obtained – SupplierDeclared (asserted by the producer or an
	// imported/untrusted client SBOM) vs SupplierDerived (deterministically inferred by Synapse from the PURL
	// namespace) – so a downstream trust decision can tell an authoritative supplier from an echoed or inferred
	// one (mirrors LicenseSource/LicenseConfidence). Empty when Supplier is empty.
	SupplierSource string `json:",omitempty"`

	// Imported declarations remain independent of license normalization and scope classification.
	DeclaredGroup   string `json:",omitempty"`
	DeclaredType    string `json:",omitempty"`
	MetadataSubject bool   `json:",omitempty"`
	// DependencyRef disambiguates graph nodes that share a package identity.
	DependencyRef    string          `json:",omitempty"`
	DeclaredLicenses []LicenseChoice `json:",omitempty"`
	DeclaredScope    string          `json:",omitempty"`
	// DeclaredImage names the container image an imported SBOM describes. Only its subject carries it.
	DeclaredImage *DeclaredImage `json:",omitempty"`

	// License provenance: where the license data came from and, when it
	// is still unknown, why – so coverage is explainable + audit-ready.
	LicenseSource     string // "sbom" | "registry" | "local-file" | "" (unknown)
	LicenseConfidence string // "declared" | "registry" | "unknown"
	// LicenseConfidencePct is the license-text match coverage (0..100) when the license was
	// recovered by classifying a LICENSE file (source=local-file); 0 for other sources.
	LicenseConfidencePct float64
	// LicenseEvidence retains the original, package-bound sources independently of policy normalization.
	LicenseEvidence []LicenseEvidence `json:",omitempty"`
	// NPMInstallPaths binds local package.json and notices to the exact locked copies.
	NPMInstallPaths []string `json:",omitempty"`
	UnknownReason   string   // UnknownReason* when no license resolved

	// Provenance classification: is this the project's own module
	// (first-party) vs an external dependency (third-party). First-party modules
	// scanned from source carry no resolvable version, so their advisories are
	// historical, not actionable.
	FirstParty bool

	// Scope classification: where this component lives in the repo –
	// production code vs dev/test/example/fixture/benchmark/docs – so findings on
	// non-shipping assets can be ranked as background, not actionable. Location is
	// the on-disk manifest path the classification was derived from.
	Scope     string
	Location  string
	Locations []string
	// GoBinaryOccurrences binds each embedded module observation to its executable.
	GoBinaryOccurrences []GoBinaryOccurrence `json:",omitempty"`

	// LayerID is the container-image layer (its uncompressed diff_id digest, e.g.
	// "sha256:…") that introduced this component, recovered from Syft's
	// `syft:location:N:layerID`. Empty for non-image scans. It joins a component –
	// and thus any vulnerability on it – back to the image layer it came from
	// (Epic D layer attribution); cross-references ImageInfo.Layers.
	LayerID string

	// Reachability is a COARSE, deterministic JVM class-reachability verdict: whether the
	// application's own compiled code (transitively) references any of this component's classes.
	// Empty = not analyzed / unknown (the default – non-JVM, source not built, or analysis skipped).
	// It only DEPRIORITIZES a finding, never suppresses one; Unreferenced means "no STATIC reference
	// found", NOT "provably unused" (reflection/DI/ServiceLoader edges are invisible to it).
	Reachability string

	// SHA1 is the lowercase hex SHA-1 of the component's artifact file (e.g. a JAR), when the SBOM
	// producer supplied it (syft emits it in CycloneDX `hashes`). Empty otherwise. It fingerprints the
	// exact artifact bytes, so it can recover the Maven coordinate of a shaded/renamed/metadata-less JAR
	// whose in-file identity was stripped, where pom.properties recovery cannot.
	SHA1 string `json:",omitempty"`

	// verifiedRPMOrigin is process-local evidence produced only after ospkg
	// verifies a pinned RPM signing key. It must never be serialized or inferred
	// from an imported PURL qualifier.
	verifiedRPMOrigin string

	// Checksums are the component artifact's integrity digests as recorded by the lockfile / producer
	// (e.g. npm `integrity` sha512, a Cargo.lock sha256), giving tamper evidence per component. Kept
	// alongside SHA1 (which is a single legacy hex form); empty when the source records none. Emitted as
	// SPDX package checksums on export.
	Checksums []Checksum `json:",omitempty"`

	// DeclaredEvidence is supplied by the importing client. It does not establish a local path or verify artifact bytes.
	DeclaredEvidence *DeclaredEvidence `json:",omitempty"`
}

// DeclaredImage is the identity of a container image as the importing client states it.
type DeclaredImage struct {
	Platform      string `json:",omitempty"`
	Digest        string `json:",omitempty"`
	IndexDigest   string `json:",omitempty"`
	IndexPlatform string `json:",omitempty"`
}

var (
	declaredDigestRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	declaredPlatformRE = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}(/[A-Za-z0-9._+-]{1,64}){1,2}$`)
)

// Valid returns the image without the values that are not a digest or a platform name. They come from a client.
func (i DeclaredImage) Valid() DeclaredImage {
	keep := func(value string, valid *regexp.Regexp) string {
		if valid.MatchString(value) {
			return value
		}
		return ""
	}
	return DeclaredImage{
		Platform: keep(i.Platform, declaredPlatformRE), Digest: keep(i.Digest, declaredDigestRE),
		IndexDigest: keep(i.IndexDigest, declaredDigestRE), IndexPlatform: keep(i.IndexPlatform, declaredPlatformRE),
	}
}

// GoBinaryOccurrence keeps the Go module sum separate from the digest of the file containing it.
type GoBinaryOccurrence struct {
	Location         string `json:"location"`
	LayerID          string `json:"layerDiffID,omitempty"`
	ExecutableSHA256 string `json:"executableSHA256,omitempty"`
	ModuleH1         string `json:"moduleH1,omitempty"`
}

// DeclaredEvidence keeps the author's component assertions separate from local observations.
type DeclaredEvidence struct {
	Hashes    []Checksum         `json:"hashes,omitempty"`
	Locations []string           `json:"locations,omitempty"`
	Identity  []IdentityEvidence `json:"identity,omitempty"`
}

// EvidenceTool identifies a tool the author credits for component identification.
type EvidenceTool struct {
	Ref     string `json:"bom-ref"`
	Type    string `json:"type,omitempty"` // Empty for a service.
	Group   string `json:"group,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

// IdentityEvidence attributes the methods and their conclusions to one component field.
type IdentityEvidence struct {
	Field          string           `json:"field"`
	Confidence     *float64         `json:"confidence,omitempty"`
	ConcludedValue *string          `json:"concludedValue,omitempty"`
	Methods        []IdentityMethod `json:"methods,omitempty"`
	Tools          []string         `json:"tools,omitempty"`
}

// IdentityMethod records a technique's own confidence, including an explicit zero.
type IdentityMethod struct {
	Technique  string   `json:"technique"`
	Confidence *float64 `json:"confidence"`
	Value      *string  `json:"value,omitempty"`
}

// Checksum is one integrity digest of a component artifact. Algorithm is an SPDX-style name (SHA1, SHA256,
// SHA512, ...); Value is the digest as the source recorded it (hex for SHA-256/SHA-1, base64 for an npm
// sha512 integrity).
type Checksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// Coarse JVM class-reachability verdicts. Empty ("") = not analyzed / unknown.
const (
	ReachabilityReachable    = "reachable"    // the app's compiled code (transitively) references a class of this component
	ReachabilityUnreferenced = "unreferenced" // no static reference found from the app closure (NOT proof of dead code)
)

// Component scope classifications.
const (
	ScopeProduction    = "production"
	ScopeDevelopment   = "development"
	ScopeTest          = "test"
	ScopeExample       = "example"
	ScopeFixture       = "fixture"
	ScopeBenchmark     = "benchmark"
	ScopeDocumentation = "documentation"
	ScopeVendored      = "vendored"
	ScopeUnknown       = "unknown"
)

// IsBackgroundScope reports whether a scope is non-shipping or not-first-party
// (example/test/vendored/etc.) – findings there are background, not actionable.
func IsBackgroundScope(s string) bool {
	switch s {
	case ScopeExample, ScopeTest, ScopeFixture, ScopeBenchmark, ScopeDocumentation, ScopeVendored:
		return true
	}
	return false
}

// ClassifyScope derives a component's or finding's scope from its location path + CycloneDX scope (npm dev
// deps -> "excluded"). Directory heuristics win, since a vulnerable package under examples/ is background
// regardless of how it's declared.
//
// root is the scan root location is measured from. Only the part of location below root is classified (see
// RootRelative): a scan of /home/runner/work/demo/app is a production project, and its root package.json must
// not read as an example because a directory above the checkout is called demo. A location outside root, or
// an absolute location with no root, keeps only its file name, so the directory heuristics never see a
// segment from outside the project. Pass root = "" only for a location that is already project-relative.
func ClassifyScope(root, location, cdxScope string) string {
	rel, inside := RootRelative(root, location)
	if !inside {
		rel = path.Base(cleanSlashPath(location))
	}
	segs := strings.FieldsFunc(strings.ToLower(rel), func(r rune) bool { return r == '/' })
	for _, s := range segs {
		switch s {
		// Vendored third-party code copied into the tree. A weakness there is somebody else's
		// source: it is background for a first-party assessment, exactly like a fixture. The
		// owned-manifest walk already skips these directories, so a real dependency component
		// is never demoted by this branch – only file-path findings (SAST/secret/misconfig).
		case "vendor", "vendors", "node_modules", "bower_components", "jspm_packages",
			"third_party", "thirdparty", "third-party", "site-packages", "dist-packages":
			return ScopeVendored
		case "examples", "example", "sample", "samples", "demo", "demos":
			return ScopeExample
		case "fixtures", "fixture", "testdata", "__fixtures__":
			return ScopeFixture
		case "test", "tests", "__tests__", "spec", "e2e":
			return ScopeTest
		case "benchmark", "benchmarks", "bench", "perf":
			return ScopeBenchmark
		case "docs", "doc", "documentation", "examples-docs", "website":
			return ScopeDocumentation
		}
	}
	base := ""
	if len(segs) > 0 {
		base = segs[len(segs)-1]
	}
	// Test-file NAME conventions the directory heuristics above miss: languages that keep the test
	// beside its source (Go `foo_test.go`, pytest `test_foo.py`/`foo_test.py`, jest/jasmine
	// `foo.test.ts`/`foo.spec.js`, RSpec/minitest `foo_spec.rb`/`foo_test.rb`). A first-party SAST /
	// secret / misconfig hit in one of these is background, not production risk — this is what stops a
	// deliberately-insecure test fixture (a fake credential, a test that shells out) from failing a gate.
	if isTestFilename(base) {
		return ScopeTest
	}
	// Manifest-type heuristics (dev/test requirement files).
	switch {
	case strings.Contains(base, "requirements-dev"), strings.Contains(base, "dev-requirements"),
		strings.Contains(base, "requirements_dev"), base == "tools.go", strings.Contains(base, "package-dev"):
		return ScopeDevelopment
	case strings.Contains(base, "requirements-test"), strings.Contains(base, "test-requirements"):
		return ScopeTest
	}
	if strings.EqualFold(cdxScope, "excluded") {
		return ScopeDevelopment // CycloneDX "excluded" = npm devDependency
	}
	if strings.EqualFold(cdxScope, "required") {
		return ScopeProduction
	}
	if location == "" {
		return ScopeUnknown
	}
	return ScopeProduction
}

// isTestFilename reports whether base (a lowercased file name) matches a language's test-file naming
// convention where the test lives beside its source (so a directory heuristic never sees a "test"
// path segment). High-confidence, low-false-positive suffixes/prefixes only.
func isTestFilename(base string) bool {
	switch {
	case strings.HasSuffix(base, "_test.go"): // Go
		return true
	case strings.HasSuffix(base, "_test.py"), strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py"): // pytest / unittest
		return true
	case strings.HasSuffix(base, "_test.rb"), strings.HasSuffix(base, "_spec.rb"): // minitest / RSpec
		return true
	case isJSTestFile(base): // jest / jasmine (foo.test.ts, foo.spec.js)
		return true
	}
	return false
}

// isJSTestFile matches the jest/jasmine `.test.`/`.spec.` infix ONLY on a JS/TS source extension, so a
// non-code specification artifact (openapi.spec.yaml, api.spec.json) is not misread as a test file.
func isJSTestFile(base string) bool {
	if !strings.Contains(base, ".test.") && !strings.Contains(base, ".spec.") {
		return false
	}
	for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// IsResolvedVersion reports whether a component version is a concrete, matchable
// version (vs UNKNOWN / empty / a floating tag). Advisories can only be soundly
// confirmed against a resolved version.
func IsResolvedVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "unknown") || strings.EqualFold(v, "latest") {
		return false
	}
	switch c := v[0]; {
	case c >= '0' && c <= '9':
		return true
	case (c == 'v' || c == 'V') && len(v) > 1 && v[1] >= '0' && v[1] <= '9':
		return true
	}
	return false
}

// Unknown-license reasons – why a component has no resolved license.
const (
	LicenseSourceSBOM        = "sbom"
	LicenseSourceRegistry    = "registry"
	LicenseSourceOSMetadata  = "os-metadata"
	LicenseSourceManifest    = "manifest"
	LicenseSourceLicenseFile = "local-file" // wire value emitted by the JAR license-text resolver

	ReasonNoLicenseDeclared   = "no_license_declared"
	ReasonRegistryUnavailable = "registry_unavailable"
	ReasonMetadataMissing     = "metadata_missing"
	ReasonResolutionFailed    = "resolution_failed"
	ReasonUnsupportedEco      = "unsupported_ecosystem"
	ReasonFirstPartyModule    = "first_party_module" // the project's own module
	ReasonNoVersion           = "no_version"         // version unresolvable (UNKNOWN)
	ReasonLocalComponent      = "local_component"    // no PURL (local dir / CI action)
	// ReasonLicenseOnlyInSubfolder: a notice covers only a subfolder; the rest of the package has none.
	ReasonLicenseOnlyInSubfolder = "license_only_in_subfolder"
	// ReasonLicenseFileUnrecognized: a license file of the package matched no known license, was too large
	// or was not read. It also applies to a package that has other, recognized licenses.
	ReasonLicenseFileUnrecognized = "license_file_unrecognized"
)

// LicenseCoverage summarizes how much of the SBOM has a resolved license.
type LicenseCoverage struct {
	Total    int     `json:"total"`
	Detected int     `json:"detected"`
	Unknown  int     `json:"unknown"`
	Pct      float64 `json:"pct"`
}

// LicenseResolved reports whether every license file seen for the component is accounted for by a license.
func (c Component) LicenseResolved() bool {
	return len(c.Licenses) > 0 && c.UnknownReason != ReasonLicenseFileUnrecognized
}

// ComputeLicenseCoverage tallies resolved vs unknown licenses across THIRD-PARTY
// components. First-party modules are the project's own code (no registry license)
// and are excluded so they don't artificially depress coverage.
func ComputeLicenseCoverage(comps []Component) LicenseCoverage {
	c := LicenseCoverage{}
	for _, comp := range comps {
		if comp.FirstParty {
			continue
		}
		c.Total++
		if comp.LicenseResolved() {
			c.Detected++
		} else {
			c.Unknown++
		}
	}
	if c.Total > 0 {
		c.Pct = float64(c.Detected) / float64(c.Total) * 100
	} else if len(comps) > 0 {
		// Only first-party components were found. An empty inventory proves no coverage.
		c.Pct = 100
	}
	return c
}

// Dependency is one edge of the dependency graph: Ref depends on each of
// DependsOn. Identities are PURLs (or name@version when a component has no PURL).
//
// Scope is the dependency scope shared by every edge in this entry (Maven compile/runtime/provided/test/
// system, or "" for the parser default of production). A parser that resolves different scopes for a
// parent's children emits one Dependency per scope group, so Scope stays per-edge. Optional marks an
// optional dependency (Maven <optional>true</optional>, npm optionalDependencies), which a consumer never
// counts as a required path. Both are omitempty so existing stored graphs and the CycloneDX import are
// unaffected.
type Dependency struct {
	Ref       string
	DependsOn []string
	// ProjectRoot marks only a manifest's synthetic parent. Unknown refs cannot establish ownership.
	ProjectRoot bool   `json:",omitempty"`
	Scope       string `json:",omitempty"`
	Optional    bool   `json:",omitempty"`
	// RequestedRanges records, per DependsOn target (keyed by the same identity string used in DependsOn),
	// the version constraint the parent DECLARED for it (e.g. "^1.2.0", ">=1.4,<2", "~> 5.0"), alongside the
	// resolved version the target's component carries (D3.8). It contextualizes remediation: a direct-bump
	// suggestion can show the range currently allowing the vulnerable resolution. A target is present only
	// when the parsed manifest/lockfile format exposes the declared range; a format that records only
	// resolved versions (e.g. a CycloneDX SBOM) leaves it absent rather than inventing one. omitempty keeps
	// it out of existing stored graphs.
	RequestedRanges map[string]string `json:",omitempty"`
	// Declarations lists each manifest declaration behind this row's targets. Several declarations can
	// select one target: an alias beside the package's own name, or a runtime entry beside a development
	// entry. RequestedRanges holds one string per target, so it is set only when those declarations agree;
	// Declarations keeps every one. omitempty keeps it out of existing stored graphs.
	Declarations []DependencyDeclaration `json:",omitempty"`
}

// DependencyDeclaration is one manifest declaration of a dependency: the name it was declared under, the
// manifest group that holds it (dependencies, devDependencies, optionalDependencies), the target it
// resolved to (an identity in DependsOn), and the literal version request. Request is empty when the
// format does not record it, or when the declaration names a local path or a URL rather than a version.
type DependencyDeclaration struct {
	Name    string
	Group   string `json:",omitempty"`
	Target  string
	Request string `json:",omitempty"`
}

// PathToRoot returns the dependency path from a top-level dependency (a node that
// nothing else depends on) down to target, as [root,..., target]. It walks the
// reverse of the edges (an edge Ref->DependsOn means Ref needs DependsOn). A
// single-element path means target is itself a direct/top-level dependency;
// nil means target is not in the graph. Cycle-safe via a visited set.
func PathToRoot(deps []Dependency, target string) []string {
	return NewDependencyIndex(deps).PathToRoot(target)
}

// IsDirect honors an explicit declaration even when another component also needs
// the target. Otherwise retain the legacy rule for rootless and imported graphs:
// the target must appear in the graph with no component depending on it.
func IsDirect(deps []Dependency, componentIDs map[string]bool, target string) bool {
	return NewDependencyIndex(deps).IsDirect(componentIDs, target)
}

// IntroducedBy returns the COMPLETE set of direct (top-level) dependencies through which target is reachable
// — every root of the dependency graph that has a path down to target. Where PathToRoot returns a single
// chain, this returns every introducer, because removing a transitive vulnerable package requires bumping
// ALL the direct dependencies that pull it in (a package can arrive through several). It walks the reverse
// edges from target and collects each root reached; roots are nodes nothing depends on. The result is sorted
// and unique. Returns nil when target is not in the graph, or is reachable only through a cycle (no root
// above it); returns [target] when target is itself a direct/top-level dependency. Cycle-safe via a visited
// set.
func IntroducedBy(deps []Dependency, target string) []string {
	return NewDependencyIndex(deps).IntroducedBy(target)
}

// Dependency-scope risk ranks. A path's effective scope is the MOST restrictive scope on it (Maven scope
// narrowing): a compile dependency reached only through a test edge is test-only. Higher rank is more
// restrictive. Empty and the production scopes rank 0, so a parser that records no scope defaults to
// production and nothing regresses.
const (
	scopeRankProduction = 0 // compile, runtime, "" (default)
	scopeRankProvided   = 1 // provided, system: present at build but not shipped
	scopeRankTest       = 2 // test: never shipped, never transitive to a consumer
)

// scopeRank maps a raw edge scope (a Maven scope, or the domain Scope* labels) to its restriction rank.
// Unknown scopes are treated as production so an unrecognized value never hides a real dependency.
func scopeRank(scope string) int {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case ScopeTest, ScopeDevelopment:
		return scopeRankTest
	case "provided", "system":
		return scopeRankProvided
	default: // compile, runtime, "", production, or anything unrecognized
		return scopeRankProduction
	}
}

// scopeLabel is the normalized risk label for a restriction rank, the value ReachableScopes reports.
func scopeLabel(rank int) string {
	switch rank {
	case scopeRankTest:
		return ScopeTest
	case scopeRankProvided:
		return "provided"
	default:
		return ScopeProduction
	}
}

// ReachableScopes returns, for every node in the dependency graph, the set of normalized scope labels by
// which it is reachable from a root (a node nothing depends on). Traversal seeds each root at production and
// NARROWS along every edge to the more restrictive of the path scope so far and the edge's Scope, so a node
// reached only through test edges is reported test-only while a node with at least one all-production path is
// production-reachable. This turns dependency scope into a GRAPH property: a transitive package pulled in
// solely by a test dependency can be deprioritized even though its own file path looks like production. The
// result never omits a node in the graph; a node with no recorded scopes on any path is production. Empty
// edge scope is production, and the walk is cycle-safe (each (node, scope) is visited once).
func ReachableScopes(deps []Dependency) map[string]map[string]bool {
	type edge struct {
		child string
		rank  int
	}
	edges := map[string][]edge{}
	hasDependent := map[string]bool{}
	inGraph := map[string]bool{}
	for _, d := range deps {
		inGraph[d.Ref] = true
		rank := scopeRank(d.Scope)
		for _, child := range d.DependsOn {
			edges[d.Ref] = append(edges[d.Ref], edge{child: child, rank: rank})
			hasDependent[child] = true
			inGraph[child] = true
		}
	}
	result := map[string]map[string]bool{}
	seen := map[string]map[int]bool{} // node -> visited ranks, for cycle safety
	visit := func(node string, rank int) bool {
		if seen[node] == nil {
			seen[node] = map[int]bool{}
		}
		if seen[node][rank] {
			return false
		}
		seen[node][rank] = true
		if result[node] == nil {
			result[node] = map[string]bool{}
		}
		result[node][scopeLabel(rank)] = true
		return true
	}
	type item struct {
		node string
		rank int
	}
	var roots []string
	for id := range inGraph {
		if !hasDependent[id] {
			roots = append(roots, id)
		}
	}
	sort.Strings(roots)
	var queue []item
	for _, r := range roots {
		if visit(r, scopeRankProduction) {
			queue = append(queue, item{r, scopeRankProduction})
		}
	}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		for _, e := range edges[it.node] {
			narrowed := it.rank
			if e.rank > narrowed {
				narrowed = e.rank // most restrictive scope on the path wins
			}
			if visit(e.child, narrowed) {
				queue = append(queue, item{e.child, narrowed})
			}
		}
	}
	// A component with no root (every node reachable only inside a cycle) is never reached by the BFS above.
	// Report those nodes as production rather than omitting them: with no clean root path we cannot prove a
	// non-production scope, and omission would silently exclude them from a caller iterating the result.
	for id := range inGraph {
		if result[id] == nil {
			result[id] = map[string]bool{scopeLabel(scopeRankProduction): true}
		}
	}
	return result
}

// ProductionReachable reports, per node, whether it is reachable by at least one all-production path from a
// root. It is the boolean a risk consumer wants: a node NOT production-reachable is dev/test/provided-only
// and can be deprioritized. A node absent from the graph is reported false (not production-reachable) only if
// it is truly absent; a node in the graph with no edges is a root and is production.
func ProductionReachable(deps []Dependency) map[string]bool {
	scopes := ReachableScopes(deps)
	out := make(map[string]bool, len(scopes))
	for node, set := range scopes {
		out[node] = set[ScopeProduction]
	}
	return out
}

// DependencyID returns the graph node for this component, including older stored records.
func (c *Component) DependencyID() string {
	if c.DependencyRef != "" {
		return c.DependencyRef
	}
	return ComponentID(c.Name, c.Version, c.PURL)
}

// PnpmWorkspaceRefPrefix marks inventory-relative pnpm workspace references.
const PnpmWorkspaceRefPrefix = "synapse:pnpm-workspace:"

// PnpmSnapshotRefPrefix marks opaque references for distinct pnpm snapshots.
const PnpmSnapshotRefPrefix = "synapse:pnpm-snapshot:"

// ComponentID is the stable identity of a component for the dependency graph and
// cross-referencing: its PURL, or name@version when it has no PURL.
func ComponentID(name, version, purl string) string {
	if purl != "" {
		return purl
	}
	if version != "" {
		return name + "@" + version
	}
	return name
}

// LicenseEvidence locates a license statement relative to the inventory root.
type LicenseEvidence struct {
	Value      string
	Source     string
	Path       string
	Confidence float64 `json:",omitempty"`
	Scope      string  `json:",omitempty"`
	Expression string  `json:",omitempty"`
	StartLine  int     `json:",omitempty"`
	EndLine    int     `json:",omitempty"`
	Ambiguous  bool    `json:",omitempty"`
}

// LicenseChoice is one declared expression or a license identified by ID or name, with an optional URL.
type LicenseChoice struct {
	SPDXID     string `json:",omitempty"`
	Name       string `json:",omitempty"`
	URL        string `json:",omitempty"`
	Expression string `json:",omitempty"`
}

// License describes a detected license and its policy risk category.
type License struct {
	SPDXID   string
	Name     string
	RawValue string
	Category LicenseCategory
}

// LicenseCategory groups licenses by obligation/risk for policy evaluation.
type LicenseCategory string

const (
	LicensePermissive   LicenseCategory = "permissive"
	LicenseWeakCopyleft LicenseCategory = "weak-copyleft"
	LicenseCopyleft     LicenseCategory = "copyleft"
	LicenseProprietary  LicenseCategory = "proprietary"
	LicenseUnknown      LicenseCategory = "unknown"
)
