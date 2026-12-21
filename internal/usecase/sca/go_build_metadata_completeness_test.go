package sca

import (
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// goBinaryModule is a Go module read from the build metadata of one executable in an image.
func goBinaryModule(path, version string) sbom.Component {
	return sbom.Component{
		Name: path, Version: version, PURL: "pkg:golang/" + path + "@" + version,
		GoBinaryOccurrences: []sbom.GoBinaryOccurrence{{Location: "/opt/tools/migrate", ExecutableSHA256: "ab12"}},
	}
}

// installedMarker is one installed Debian package read from the dpkg database.
func installedMarker() sbom.Component {
	return sbom.Component{Name: "inventory-marker", Version: "1.0-1", PURL: "pkg:deb/debian/inventory-marker@1.0-1?arch=amd64"}
}

// TestGoBuildMetadataCompletenessIgnoresUnrelatedOSPackages pins the rule that Go build metadata is the
// resolving source for the modules it records, so the same Go evidence gets the same dependency-resolution
// assessment whether or not the image also holds an installed OS package. It supports versions, not edges,
// and the result says so; it never vouches for an application component of another ecosystem.
func TestGoBuildMetadataCompletenessIgnoresUnrelatedOSPackages(t *testing.T) {
	goModules := []sbom.Component{
		goBinaryModule("github.com/acme/migrate", "v1.4.0"),
		goBinaryModule("github.com/lib/pq", "v1.10.9"),
		goBinaryModule("golang.org/x/sync", "v0.7.0"),
	}
	with := func(extra ...sbom.Component) []sbom.Component {
		return append(slices.Clone(goModules), extra...)
	}
	edges := []sbom.Dependency{{Ref: "pkg:golang/github.com/acme/migrate@v1.4.0", DependsOn: []string{
		"pkg:golang/github.com/lib/pq@v1.10.9", "pkg:golang/golang.org/x/sync@v0.7.0",
	}}}
	for _, tc := range []struct {
		name          string
		comps         []sbom.Component
		deps          []sbom.Dependency
		lockfiles     []string
		unresolved    []string
		wantConfident bool
		wantSources   []string
		wantNotice    bool   // the Go graph notice is present
		wantWarning   string // substring of the warning, when not confident
		forbidWarning string // substring the warning must not contain
	}{
		{
			name: "binary alone", comps: with(),
			wantConfident: true, wantSources: []string{goBuildMetadata}, wantNotice: true,
		},
		{
			name: "binary and an installed OS package", comps: with(installedMarker()),
			wantConfident: true, wantSources: []string{goBuildMetadata, osPackageDB}, wantNotice: true,
		},
		{
			name: "edges recorded for every module: no graph notice", comps: with(), deps: edges,
			wantConfident: true, wantSources: []string{goBuildMetadata},
		},
		{
			name: "installed OS package alone stays unchanged", comps: []sbom.Component{installedMarker()},
			wantConfident: true, wantSources: []string{osPackageDB},
		},
		{
			name:          "pinned PyPI component beside the binary is not vouched for by Go metadata",
			comps:         with(sbom.Component{Name: "requests", Version: "2.32.3", PURL: "pkg:pypi/requests@2.32.3"}),
			wantConfident: false, wantSources: []string{goBuildMetadata},
			wantWarning: "1 application component(s)", forbidWarning: "Only ",
		},
		{
			name:          "pinned npm component beside the binary needs its own evidence",
			comps:         with(sbom.Component{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"}),
			wantConfident: false, wantSources: []string{goBuildMetadata},
			wantWarning: "1 application component(s)",
		},
		{
			name:          "an installed OS package does not vouch for the npm component beside the binary",
			comps:         with(sbom.Component{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"}, installedMarker()),
			wantConfident: false, wantSources: []string{goBuildMetadata, osPackageDB},
			wantWarning: "1 application component(s)",
		},
		{
			name:          "a lockfile for the other ecosystem restores confidence beside the binary and OS package",
			comps:         with(sbom.Component{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"}, installedMarker()),
			lockfiles:     []string{"package-lock.json"},
			wantConfident: true, wantSources: []string{"package-lock.json", goBuildMetadata, osPackageDB}, wantNotice: true,
		},
		{
			name:          "an unrelated lockfile does not vouch for the npm component beside the binary",
			comps:         with(sbom.Component{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"}),
			lockfiles:     []string{"go.sum"},
			wantConfident: false, wantSources: []string{"go.sum", goBuildMetadata},
			wantWarning: "1 application component(s) beside the Go build metadata belong to npm", forbidWarning: "no lockfile, package database",
		},
		{
			name:          "an unrelated lockfile and an OS package do not vouch for the npm component beside the binary",
			comps:         with(sbom.Component{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"}, installedMarker()),
			lockfiles:     []string{"go.sum"},
			wantConfident: false, wantSources: []string{"go.sum", goBuildMetadata, osPackageDB},
			wantWarning: "found: go.sum",
		},
		{
			name:          "a lockfile for the other ecosystem restores confidence beside the binary without an OS package",
			comps:         with(sbom.Component{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"}),
			lockfiles:     []string{"package-lock.json"},
			wantConfident: true, wantSources: []string{"package-lock.json", goBuildMetadata}, wantNotice: true,
		},
		{
			name:          "the npm resolver marker resolves the npm component beside the binary",
			comps:         with(sbom.Component{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"}),
			lockfiles:     []string{"npm-resolved-tree"},
			wantConfident: true, wantSources: []string{"npm-resolved-tree", goBuildMetadata}, wantNotice: true,
		},
		{
			name: "every uncovered ecosystem needs its own lockfile beside the binary",
			comps: with(
				sbom.Component{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"},
				sbom.Component{Name: "requests", Version: "2.32.3", PURL: "pkg:pypi/requests@2.32.3"},
			),
			lockfiles:     []string{"package-lock.json"},
			wantConfident: false, wantSources: []string{"package-lock.json", goBuildMetadata},
			wantWarning: "belong to pypi",
		},
		{
			name:          "unresolved build system still fails with the binary present",
			comps:         with(installedMarker()),
			unresolved:    []string{"maven"},
			wantConfident: false, wantSources: []string{goBuildMetadata, osPackageDB},
			wantWarning: "Unresolved build system(s) present: maven",
		},
		{
			name: "unpinned application components cannot hide behind the binary and OS packages",
			comps: with(installedMarker(),
				sbom.Component{Name: "lodash", Version: "^4.0", PURL: "pkg:npm/lodash"},
				sbom.Component{Name: "chalk", Version: "~5", PURL: "pkg:npm/chalk"},
			),
			wantConfident: false, wantSources: []string{goBuildMetadata, osPackageDB},
			wantWarning: "No application lockfile found; only 3 of 5 application components have pinned versions",
		},
		{
			name:          "a committed lockfile keeps its place ahead of the synthetic sources",
			comps:         with(installedMarker()),
			lockfiles:     []string{"go.sum"},
			wantConfident: true, wantSources: []string{"go.sum", goBuildMetadata, osPackageDB}, wantNotice: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := &sbom.SBOM{Components: tc.comps, Dependencies: tc.deps}
			got := computeCompleteness(doc, tc.lockfiles, tc.unresolved)
			if got.Confident != tc.wantConfident {
				t.Fatalf("confident = %v, want %v (warning %q)", got.Confident, tc.wantConfident, got.Warning)
			}
			if !slices.Equal(got.Lockfiles, tc.wantSources) {
				t.Fatalf("resolving sources = %v, want %v", got.Lockfiles, tc.wantSources)
			}
			if notice := strings.Contains(got.Warning, "not which module requires which"); notice != tc.wantNotice {
				t.Fatalf("graph notice present = %v, want %v (warning %q)", notice, tc.wantNotice, got.Warning)
			}
			if tc.wantNotice && !strings.Contains(got.Warning, "Versions for 3 Go module(s)") {
				t.Fatalf("graph notice must count the Go modules outside the graph: %q", got.Warning)
			}
			if tc.wantWarning != "" && !strings.Contains(got.Warning, tc.wantWarning) {
				t.Fatalf("warning %q does not contain %q", got.Warning, tc.wantWarning)
			}
			if tc.forbidWarning != "" && strings.Contains(got.Warning, tc.forbidWarning) {
				t.Fatalf("warning %q must not contain %q", got.Warning, tc.forbidWarning)
			}
			if !got.Confident && strings.Contains(got.Warning, "not which module requires which") {
				t.Fatalf("an incomplete result must not carry the confident-only graph notice: %q", got.Warning)
			}
		})
	}
}

// TestGoBuildMetadataSameAssessmentWithAndWithoutOSPackages compares the binary-only and mixed fixtures directly:
// adding one installed OS package must not change the confidence or the Go explanation.
func TestGoBuildMetadataSameAssessmentWithAndWithoutOSPackages(t *testing.T) {
	goModules := []sbom.Component{goBinaryModule("github.com/acme/migrate", "v1.4.0"), goBinaryModule("github.com/lib/pq", "v1.10.9")}
	binaryOnly := computeCompleteness(&sbom.SBOM{Components: slices.Clone(goModules)}, nil, nil)
	mixed := computeCompleteness(&sbom.SBOM{Components: append(slices.Clone(goModules), installedMarker())}, nil, nil)
	if binaryOnly.Confident != mixed.Confident || !binaryOnly.Confident {
		t.Fatalf("confidence differs or is false: binary-only %v, with OS package %v", binaryOnly.Confident, mixed.Confident)
	}
	if binaryOnly.Warning != mixed.Warning {
		t.Fatalf("explanation differs:\n binary-only: %q\n with OS package: %q", binaryOnly.Warning, mixed.Warning)
	}
}

// TestAllPinnedWithoutResolvingSourceDoesNotClaimUnresolvedVersions keeps the warning honest when every
// version is pinned but nothing records how the application components were resolved.
func TestAllPinnedWithoutResolvingSourceDoesNotClaimUnresolvedVersions(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{
		{Name: "requests", Version: "2.32.3", PURL: "pkg:pypi/requests@2.32.3"},
		{Name: "urllib3", Version: "2.2.2", PURL: "pkg:pypi/urllib3@2.2.2"},
	}}
	got := computeCompleteness(doc, nil, nil)
	if got.Confident {
		t.Fatalf("no resolving source must stay not confident: %+v", got)
	}
	if strings.Contains(got.Warning, "Only 2 of 2") || strings.Contains(got.Warning, "unresolved") {
		t.Fatalf("all versions are pinned; the warning must not call them unresolved: %q", got.Warning)
	}
	if !strings.Contains(got.Warning, "All 2 components have pinned versions") || !strings.Contains(got.Warning, "2 application component(s)") {
		t.Fatalf("warning must state what is missing: %q", got.Warning)
	}
}

// TestLockfileEcosystemBindsEachSourceToOneEcosystem pins the mapping the Go binary rule relies on: a
// lockfile vouches only for its own ecosystem, and an unknown source vouches for nothing.
func TestLockfileEcosystemBindsEachSourceToOneEcosystem(t *testing.T) {
	for source, want := range map[string]string{
		"package-lock.json":      "npm",
		"Gemfile.lock":           "gem",
		"poetry.lock":            "pypi",
		"go.sum":                 "golang",
		"Cargo.lock":             "cargo",
		"composer.lock":          "composer",
		"gradle.lockfile":        "maven",
		"maven-dependency-tree":  "maven",
		"npm-resolved-tree":      "npm",
		"pypi-resolved-tree":     "pypi",
		"rubygems-resolved-tree": "gem",
		"go-resolved-tree":       "golang",
		"-resolved-tree":         "",
		"requirements.txt":       "",
		goBuildMetadata:          "",
		osPackageDB:              "",
	} {
		if got := lockfileEcosystem(source); got != want {
			t.Errorf("lockfileEcosystem(%q) = %q, want %q", source, got, want)
		}
	}
	missing, components := lockfileMissingEcosystems([]string{"go.sum", "yarn.lock"}, map[string]int{"npm": 2, "pypi": 1, "": 1})
	if !slices.Equal(missing, []string{"pypi", "unknown"}) || components != 2 {
		t.Fatalf("missing = %v (%d components), want [pypi unknown] (2)", missing, components)
	}
}
