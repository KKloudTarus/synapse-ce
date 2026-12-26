package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// pnpmDeclaredLock is a pnpm v9 single-project lock whose "." importer declares two external packages.
// first-kit always has its package and snapshot rows; the caller decides which second-kit rows exist.
func pnpmDeclaredLock(packages, snapshots string) string {
	return `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
      second-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
` + packages + `
snapshots:
` + snapshots
}

func writePnpmProject(t *testing.T, dir, lock string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"package.json":   `{"name":"fixture","version":"1.0.0"}`,
		"pnpm-lock.yaml": lock,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

type pnpmOutcome struct {
	Engine    string `json:"engine"`
	Execution string `json:"execution"`
	Coverage  string `json:"coverage"`
	Reason    string `json:"reason"`
	Required  bool   `json:"required"`
}

type pnpmComponent struct {
	Name    string `json:"Name"`
	Version string `json:"Version"`
	PURL    string `json:"PURL"`
}

type pnpmDependency struct {
	Ref       string   `json:"Ref"`
	DependsOn []string `json:"DependsOn"`
}

type pnpmLicenseRow struct {
	Component     string `json:"component"`
	Version       string `json:"version"`
	VersionStatus string `json:"version_status"`
	PURL          string `json:"purl"`
	License       string `json:"license"`
	Category      string `json:"category"`
	Verdict       string `json:"verdict"`
	PolicyRuleID  string `json:"policy_rule_id"`
}

type pnpmNativeReport struct {
	ScanMode       string `json:"scan_mode"`
	EngineCoverage struct {
		Status    string `json:"status"`
		Required  int    `json:"required"`
		Completed int    `json:"completed"`
	} `json:"engine_coverage"`
	EngineOutcomes []pnpmOutcome `json:"engine_outcomes"`
	Completeness   struct {
		ComponentsTotal    int  `json:"components_total"`
		ComponentsResolved int  `json:"components_resolved"`
		Confident          bool `json:"confident"`
	} `json:"completeness"`
	SBOM struct {
		Components   []pnpmComponent  `json:"Components"`
		Dependencies []pnpmDependency `json:"Dependencies"`
	} `json:"sbom"`
	ComponentLicenses []pnpmLicenseRow `json:"component_licenses"`
}

func pnpmOutcomeOf(report pnpmNativeReport, engine string) (pnpmOutcome, bool) {
	for _, outcome := range report.EngineOutcomes {
		if outcome.Engine == engine {
			return outcome, true
		}
	}
	return pnpmOutcome{}, false
}

func pnpmComponentPairs(components []pnpmComponent) []string {
	pairs := make([]string, 0, len(components))
	for _, c := range components {
		pairs = append(pairs, c.Name+"@"+c.Version)
	}
	slices.Sort(pairs)
	return pairs
}

// Decode the exported CycloneDX document as one JSON value and check every dependency ref resolves.
type pnpmCDX struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Component *struct {
			BOMRef string `json:"bom-ref"`
		} `json:"component"`
	} `json:"metadata"`
	Components []struct {
		BOMRef  string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

func decodePnpmCDX(t *testing.T, out []byte) pnpmCDX {
	t.Helper()
	var bom pnpmCDX
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatalf("decode --sbom document: %v\n%.2000s", err, out)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	if bom.Metadata.Component == nil || bom.Metadata.Component.BOMRef == "" {
		t.Fatalf("CycloneDX metadata has no component bom-ref")
	}
	refs := map[string]bool{bom.Metadata.Component.BOMRef: true}
	for _, c := range bom.Components {
		if c.BOMRef != "" {
			refs[c.BOMRef] = true
		}
	}
	for _, dependency := range bom.Dependencies {
		if !refs[dependency.Ref] {
			t.Fatalf("dependency ref %q does not resolve to a component", dependency.Ref)
		}
		for _, target := range dependency.DependsOn {
			if !refs[target] {
				t.Fatalf("dependency %q depends on unresolved ref %q", dependency.Ref, target)
			}
		}
	}
	return bom
}

func pnpmCDXComponents(bom pnpmCDX) []string {
	pairs := make([]string, 0, len(bom.Components))
	for _, c := range bom.Components {
		pairs = append(pairs, c.Name+"@"+c.Version)
	}
	slices.Sort(pairs)
	return pairs
}

func pnpmCDXRootLinks(bom pnpmCDX) []string {
	root := bom.Metadata.Component.BOMRef
	links := []string{}
	for _, dependency := range bom.Dependencies {
		if dependency.Ref == root {
			links = append(links, dependency.DependsOn...)
		}
	}
	slices.Sort(links)
	return links
}

func assertPnpmPartialNative(t *testing.T, report pnpmNativeReport, wantComponents, wantLicensePURLs []string) {
	t.Helper()
	if report.ScanMode != "licenses" {
		t.Fatalf("scan_mode = %q, want licenses", report.ScanMode)
	}
	if report.EngineCoverage.Status != "partial" || report.EngineCoverage.Required != 3 || report.EngineCoverage.Completed != 2 {
		t.Fatalf("engine_coverage = %+v, want partial 2/3", report.EngineCoverage)
	}
	for _, engine := range []string{"inventory", "licenses"} {
		outcome, ok := pnpmOutcomeOf(report, engine)
		if !ok || outcome.Execution != "completed" || outcome.Coverage != "complete" || outcome.Reason != "" {
			t.Fatalf("%s outcome = %+v, want completed/complete", engine, outcome)
		}
	}
	dependency, ok := pnpmOutcomeOf(report, "dependency_resolution")
	if !ok || dependency.Execution != "completed" || dependency.Coverage != "partial" || dependency.Reason != "dependency_unresolved" {
		t.Fatalf("dependency_resolution outcome = %+v, want completed/partial/dependency_unresolved", dependency)
	}
	if !report.Completeness.Confident || report.Completeness.ComponentsTotal != len(wantComponents) || report.Completeness.ComponentsResolved != len(wantComponents) {
		t.Fatalf("completeness = %+v, want confident %d/%d pinned", report.Completeness, len(wantComponents), len(wantComponents))
	}
	if got := pnpmComponentPairs(report.SBOM.Components); !slices.Equal(got, wantComponents) {
		t.Fatalf("native components = %v, want %v", got, wantComponents)
	}
	rootLinks := []string{}
	for _, dependency := range report.SBOM.Dependencies {
		if dependency.Ref == "pkg:npm/fixture@1.0.0" {
			rootLinks = append(rootLinks, dependency.DependsOn...)
		}
	}
	slices.Sort(rootLinks)
	if !slices.Equal(rootLinks, []string{"pkg:npm/first-kit@1.0.0"}) {
		t.Fatalf("native root links = %v, want only first-kit", rootLinks)
	}
	if len(report.ComponentLicenses) != len(wantLicensePURLs) {
		t.Fatalf("component_licenses = %+v, want rows for %v", report.ComponentLicenses, wantLicensePURLs)
	}
	seen := map[string]bool{}
	for _, row := range report.ComponentLicenses {
		if !slices.Contains(wantLicensePURLs, row.PURL) || seen[row.PURL] {
			t.Fatalf("unexpected license row %+v, want one per %v", row, wantLicensePURLs)
		}
		seen[row.PURL] = true
		if row.Version != "1.0.0" || row.VersionStatus != "RESOLVED" || row.License != "" ||
			row.Category != "unknown" || row.Verdict != "warn" || row.PolicyRuleID != "LIC-UNKNOWN" {
			t.Fatalf("license row %+v changed version or license decision", row)
		}
	}
}

func assertPnpmPartialCDX(t *testing.T, bom pnpmCDX, wantComponents []string) {
	t.Helper()
	if got := pnpmCDXComponents(bom); !slices.Equal(got, wantComponents) {
		t.Fatalf("CycloneDX components = %v, want %v", got, wantComponents)
	}
	if links := pnpmCDXRootLinks(bom); !slices.Equal(links, []string{"pkg:npm/first-kit@1.0.0"}) {
		t.Fatalf("CycloneDX root links = %v, want only first-kit", links)
	}
	for _, c := range bom.Components {
		if c.Version != "1.0.0" {
			t.Fatalf("CycloneDX component %s version = %q, want 1.0.0", c.Name, c.Version)
		}
	}
}

// TestOfflinePnpmMissingRequiredSnapshotScoresPartial runs both missing-root-selection fixtures through
// the real CLI in both output formats with and without --require-complete. A required pnpm selection of
// the lock's own project with no matching snapshot must make dependency_resolution partial, keep the
// readable inventory and pinned confidence, keep stdout one parseable document, default to exit 0 and
// fail only the strict coverage gate.
func TestOfflinePnpmMissingRequiredSnapshotScoresPartial(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	cases := []struct {
		name             string
		lock             string
		wantComponents   []string
		wantLicensePURLs []string
	}{
		{
			name: "second snapshot missing",
			lock: pnpmDeclaredLock(
				"  first-kit@1.0.0: {}\n  second-kit@1.0.0: {}\n",
				"  first-kit@1.0.0: {}\n",
			),
			wantComponents:   []string{"first-kit@1.0.0", "second-kit@1.0.0"},
			wantLicensePURLs: []string{"pkg:npm/first-kit@1.0.0", "pkg:npm/second-kit@1.0.0"},
		},
		{
			name: "second package and snapshot missing",
			lock: pnpmDeclaredLock(
				"  first-kit@1.0.0: {}\n",
				"  first-kit@1.0.0: {}\n",
			),
			wantComponents:   []string{"first-kit@1.0.0"},
			wantLicensePURLs: []string{"pkg:npm/first-kit@1.0.0"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			project := filepath.Join(work, strings.ReplaceAll(tc.name, " ", "-"))
			writePnpmProject(t, project, tc.lock)
			for _, format := range []string{"json", "sbom"} {
				for _, gate := range []struct {
					name   string
					strict bool
				}{{"default", false}, {"strict", true}} {
					t.Run(format+"/"+gate.name, func(t *testing.T) {
						args := []string{"--" + format}
						wantCode := 0
						if gate.strict {
							args = append(args, "--require-complete")
							wantCode = exitGate
						}
						out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", args...)
						if code != wantCode {
							t.Fatalf("exit %d, want %d\nstdout: %.2000s\nstderr: %.2000s", code, wantCode, out, stderr)
						}
						// The coverage diagnostic belongs on stderr, never in the document on stdout.
						if !strings.Contains(stderr, "synapse-cli: engine coverage partial: 2 of 3 required engine(s) completed") {
							t.Fatalf("no partial coverage diagnostic on stderr:\n%.2000s", stderr)
						}
						if format == "json" {
							var report pnpmNativeReport
							if err := json.Unmarshal(out, &report); err != nil {
								t.Fatalf("decode --json report: %v\n%.2000s", err, out)
							}
							assertPnpmPartialNative(t, report, tc.wantComponents, tc.wantLicensePURLs)
						} else {
							bom := decodePnpmCDX(t, out)
							assertPnpmPartialCDX(t, bom, tc.wantComponents)
						}
					})
				}
			}
		})
	}
}

// TestOfflinePnpmCompleteRootKeepsResolutionComplete runs the control locks through the same matrix:
// a valid mixed prod/dev/optional graph, an empty project importer, a legacy lock with no importer
// declarations, a local workspace link and an optional-only miss.
// Each must exit 0 with and without --require-complete, report 3/3 complete native engines and print no
// partial coverage on the CycloneDX path.
func TestOfflinePnpmCompleteRootKeepsResolutionComplete(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	controls := []struct {
		name string
		lock string
	}{
		{
			name: "valid mixed production development optional graph",
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
    devDependencies:
      second-kit: {specifier: ^1.0.0, version: 2.0.0}
    optionalDependencies:
      third-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}
  second-kit@2.0.0: {}
  third-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
  second-kit@2.0.0: {}
  third-kit@1.0.0: {}
`,
		},
		{
			name: "empty project importer",
			lock: `lockfileVersion: '9.0'

importers:
  .: {}
  apps/docs:
    dependencies:
      second-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  second-kit@1.0.0: {}

snapshots:
  second-kit@1.0.0: {}
`,
		},
		{
			name: "legacy lock with no importer declarations",
			lock: `lockfileVersion: '5.4'

packages:
  /first-kit/1.0.0:
    resolution: {integrity: sha512-aaa}
`,
		},
		{
			name: "workspace link instead of snapshot",
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
      second-kit: {specifier: workspace:*, version: link:../second-kit}

packages:
  first-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
`,
		},
		{
			name: "optional-only missing branch",
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
    optionalDependencies:
      second-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
`,
		},
	}
	for _, tc := range controls {
		t.Run(tc.name, func(t *testing.T) {
			project := filepath.Join(work, strings.ReplaceAll(tc.name, " ", "-"))
			writePnpmProject(t, project, tc.lock)
			for _, format := range []string{"json", "sbom"} {
				for _, gate := range []struct {
					name   string
					strict bool
				}{{"default", false}, {"strict", true}} {
					t.Run(format+"/"+gate.name, func(t *testing.T) {
						args := []string{"--" + format}
						if gate.strict {
							args = append(args, "--require-complete")
						}
						out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", args...)
						if code != 0 {
							t.Fatalf("exit %d, want 0\nstdout: %.2000s\nstderr: %.2000s", code, out, stderr)
						}
						if format == "json" {
							var report pnpmNativeReport
							if err := json.Unmarshal(out, &report); err != nil {
								t.Fatalf("decode --json report: %v\n%.2000s", err, out)
							}
							if report.EngineCoverage.Status != "complete" || report.EngineCoverage.Required != 3 || report.EngineCoverage.Completed != 3 {
								t.Fatalf("engine_coverage = %+v, want complete 3/3", report.EngineCoverage)
							}
							for _, engine := range []string{"inventory", "dependency_resolution", "licenses"} {
								outcome, ok := pnpmOutcomeOf(report, engine)
								if !ok || outcome.Execution != "completed" || outcome.Coverage != "complete" || outcome.Reason != "" {
									t.Fatalf("%s outcome = %+v, want completed/complete", engine, outcome)
								}
							}
						} else {
							_ = decodePnpmCDX(t, out)
							if strings.Contains(stderr, "engine coverage") {
								t.Fatalf("complete control printed a coverage diagnostic\nstderr: %.2000s", stderr)
							}
						}
					})
				}
			}
		})
	}
}

// TestOfflinePnpmMissingPackageAtAnyDepth runs a lock without the snapshot of second-kit through each output
// format. Every format names the package, and only a required path to it makes the scan partial.
func TestOfflinePnpmMissingPackageAtAnyDepth(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	lock := func(importer, group string) string {
		return `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: 1.0.0, version: 1.0.0}
` + importer + `
packages:
  first-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0:
` + group
	}
	const missing = "pnpm dependency second-kit@1.0.0 has no matching snapshot, scope unknown"
	for _, tc := range []struct {
		name, lock, warning string
		partial             bool
	}{
		{"transitive", lock("", "    dependencies: {second-kit: 1.0.0}\n"), missing, true},
		{"workspace member", lock("  apps/docs:\n    devDependencies:\n      second-kit: {specifier: 1.0.0, version: 1.0.0}\n", "    {}\n"), missing, true},
		{"transitive optional", lock("", "    optionalDependencies: {second-kit: 1.0.0}\n"),
			"pnpm optional dependency second-kit@1.0.0 has no matching snapshot, scope unknown", false},
	} {
		project := filepath.Join(work, tc.name)
		writePnpmProject(t, project, tc.lock)
		for _, format := range []string{"", "--json", "--sbom"} {
			t.Run(tc.name+" "+format, func(t *testing.T) {
				args := []string{"--require-complete"}
				if format != "" {
					args = append(args, format)
				}
				wantCode := 0
				if tc.partial {
					wantCode = exitGate
				}
				out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", args...)
				if code != wantCode {
					t.Errorf("exit %d, want %d", code, wantCode)
				}
				shown := stderr
				if format == "" {
					shown = string(out)
				}
				if strings.Count(shown, tc.warning) != 1 {
					t.Errorf("want %q once in:\n%.2000s", tc.warning, shown)
				}
			})
		}
	}
}
