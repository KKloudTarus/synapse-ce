package ports

import "context"

// SourceImportGraph is one language's first-party import observation for a target.
//
// It is deliberately coarse: Tier-1 reachability asks only whether first-party code references a
// dependency at all, so a package name set plus an honest account of what could NOT be observed is
// sufficient — and far more robust than a call graph over languages whose dynamic loading defeats one.
type SourceImportGraph struct {
	// ImportedPackages are the distribution/crate/gem names first-party source references, lowercased.
	ImportedPackages []string
	// ConditionalPackages is the subset referenced only through a bounded dynamic or conditional construct.
	// It is affirmative evidence, but consumers must keep its result partial rather than treating the
	// observation as an unconditional proof path.
	ConditionalPackages []string
	// PossiblePackages are packages, lowercased, that source can use under a name that this scan cannot tie to them.
	// They get no negative conclusion, and neither does any package when AnyPackage is set.
	PossiblePackages []string
	AnyPackage       bool
	// Assemblies and XMLNamespaces are what .NET markup names instead of a CLR namespace. The assemblies are lowercased.
	Assemblies    []string
	XMLNamespaces []string
	// Entrypoints are the discovered entrypoints, kept as provenance for the sealed proof. They are
	// discovered structurally, not verified to execute.
	Entrypoints []string
	// CoverageReasons explains, in short non-source-quoting labels, why the observation is incomplete.
	// A NON-EMPTY list means no negative conclusion is safe: something could reference a dependency
	// without this scan seeing it.
	CoverageReasons []string
	// FilesScanned is the number of source files actually read.
	FilesScanned int
}

// Complete reports whether the observation is good enough to support a NEGATIVE conclusion.
func (g SourceImportGraph) Complete() bool { return len(g.CoverageReasons) == 0 }

// SourceImportScanner observes first-party imports for one language.
//
// Implementations must be source-only: they read and lex text, and never execute project code, a package
// manager, a build system or a language runtime, and never access the network. Any construct that could
// reference a dependency invisibly — dynamic loading, macro expansion, computed paths, metaprogramming —
// must be recorded in CoverageReasons rather than ignored, because a missed reference becomes a false
// "unreachable" that suppresses a real vulnerability.
type SourceImportScanner interface {
	ScanImports(ctx context.Context, dir string) (SourceImportGraph, error)
	// Lang is the ecosystem this scanner observes, matching the package-URL type ("cargo", "composer",
	// "gem"), so a coordinator can pair it with the right components.
	Lang() string
}

// RustSymbolIndex is what a source scan observed about SYMBOL-level references in a Rust project: the
// fully-qualified path references it saw, the `use` bindings (imported leaf/alias -> full path), and the bare
// call names. It is the raw evidence a Tier-2 symbol-reachability analyzer matches an advisory's affected
// functions against. It never resolves types, so a method call (`x.foo()`) is deliberately NOT captured:
// tying it to a crate needs type resolution a source scan cannot do, and the raise-only analyzer leaves such
// a symbol unknown rather than guessing.
type RustSymbolIndex struct {
	Qualified []string          // normalized fully-qualified path references, e.g. "serde_json::from_str"
	Uses      map[string]string // imported leaf or alias -> full path, e.g. "at" -> "time::at"
	Called    map[string]bool   // bare call names observed, e.g. "at", "from_str"
}

// RustSymbolScanner observes symbol-level references in first-party Rust source for Tier-2 raise-only
// reachability. Source-only (never runs cargo), case-preserving (Rust symbols are case-sensitive).
type RustSymbolScanner interface {
	ScanSymbols(ctx context.Context, dir string) (RustSymbolIndex, error)
}

// NuGetPackageNamespaces is the set of namespaces a NuGet package's restored assemblies export, and whether
// that set is fully known. Complete is false when any of the package's assemblies could not be located or
// fully read; a package with an incompletely known namespace set, or an empty one, must never be concluded
// unreachable (build-aware reachability fails closed).
//
// HasDependents is true when something that first-party source does not show can use the package: another restored
// package, or a project that the scan cannot follow. Without a reference in source the package must then not be concluded
// unreachable. A reference that is there still counts.
type NuGetPackageNamespaces struct {
	Namespaces    []string
	Complete      bool
	HasDependents bool
	// Assemblies has the lowercased names of the assemblies, and XMLNamespaces the URLs that they define for XAML.
	Assemblies    []string
	XMLNamespaces []string
}

// NuGetReachabilityData maps requested NuGet packages to the REAL namespaces their restored assemblies
// export, so reachability is decided against a package's actual namespaces rather than a guess from its id
// (AWSSDK.S3 ships the Amazon.S3 namespace). Implementations read bytes only (project.assets.json and the
// on-disk assembly cache) and run nothing.
type NuGetReachabilityData interface {
	// LoadReachabilityData resolves the given lowercased package ids under dir. present is false when no
	// restore graph (project.assets.json) exists, so build-aware reachability is impossible and the caller
	// must fail closed. A package absent from the map is unknown; one present with Complete=false or an
	// empty Namespaces set must not be concluded unreachable.
	LoadReachabilityData(ctx context.Context, dir string, packages []string) (map[string]NuGetPackageNamespaces, bool, error)
}
