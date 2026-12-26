package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The fixtures below hold the same three packages, a@1.0.0, b@1.0.0 and c@1.0.0, in three shapes, each
// written once as an npm v3 lockfile and once as a pnpm v9 lockfile:
//
//   - chain-a: a is direct, a depends on b, b depends on c.
//   - chain-c: c is direct, c depends on b, b depends on a.
//   - scoped:  a is an ordinary dependency, c a development dependency and b an optional dependency;
//     a and c both depend on b.
//
// The expected graph is frozen from those declarations, so a fully pinned component list alone cannot
// pass: each edge is checked by both endpoints, inside the document that carries it.

const membershipSubject = "pkg:npm/fixture@1.0.0"

// workspaceMemberX is the graph node of the packages/x workspace member, named by its manifest path.
const workspaceMemberX = "synapse:pnpm-workspace:packages%2Fx%2Fpackage.json"

// rootGroup is the scope and optionality a direct child was declared under.
type rootGroup struct {
	Scope    string
	Optional bool
}

// memberGraph is the membership a document states: the packages and their versions, the direct children of
// the document subject with the groups they were declared under, and the package-to-package pairs.
type memberGraph struct {
	versions map[string]string
	direct   map[string][]rootGroup
	pairs    map[string][]string
}

// parentChildPairs counts each distinct parent and child pair once.
func (g memberGraph) parentChildPairs() int {
	n := 0
	for _, children := range g.pairs {
		n += len(children)
	}
	return n
}

type membershipCase struct {
	name     string
	manifest string
	npmLock  string
	pnpmLock string
	want     memberGraph
}

func pkg(name string) string { return "pkg:npm/" + name + "@1.0.0" }

func threeVersions() map[string]string {
	return map[string]string{pkg("a"): "1.0.0", pkg("b"): "1.0.0", pkg("c"): "1.0.0"}
}

const pnpmPackagesABC = `packages:

  a@1.0.0:
    resolution: {integrity: sha512-aaaa}

  b@1.0.0:
    resolution: {integrity: sha512-bbbb}

  c@1.0.0:
    resolution: {integrity: sha512-cccc}
`

var membershipCases = []membershipCase{
	{
		name:     "chain-a",
		manifest: `{"name":"fixture","version":"1.0.0","dependencies":{"a":"1.0.0"}}`,
		npmLock: `{"name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"fixture","version":"1.0.0","dependencies":{"a":"1.0.0"}},
"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1.0.0"}},
"node_modules/b":{"version":"1.0.0","dependencies":{"c":"1.0.0"}},
"node_modules/c":{"version":"1.0.0"}}}`,
		pnpmLock: `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: 1.0.0
        version: 1.0.0

` + pnpmPackagesABC + `
snapshots:

  a@1.0.0:
    dependencies:
      b: 1.0.0

  b@1.0.0:
    dependencies:
      c: 1.0.0

  c@1.0.0: {}
`,
		want: memberGraph{
			versions: threeVersions(),
			direct:   map[string][]rootGroup{pkg("a"): {{Scope: "production"}}},
			pairs:    map[string][]string{pkg("a"): {pkg("b")}, pkg("b"): {pkg("c")}},
		},
	},
	{
		name:     "chain-c",
		manifest: `{"name":"fixture","version":"1.0.0","dependencies":{"c":"1.0.0"}}`,
		npmLock: `{"name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"fixture","version":"1.0.0","dependencies":{"c":"1.0.0"}},
"node_modules/a":{"version":"1.0.0"},
"node_modules/b":{"version":"1.0.0","dependencies":{"a":"1.0.0"}},
"node_modules/c":{"version":"1.0.0","dependencies":{"b":"1.0.0"}}}}`,
		pnpmLock: `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      c:
        specifier: 1.0.0
        version: 1.0.0

` + pnpmPackagesABC + `
snapshots:

  a@1.0.0: {}

  b@1.0.0:
    dependencies:
      a: 1.0.0

  c@1.0.0:
    dependencies:
      b: 1.0.0
`,
		want: memberGraph{
			versions: threeVersions(),
			direct:   map[string][]rootGroup{pkg("c"): {{Scope: "production"}}},
			pairs:    map[string][]string{pkg("c"): {pkg("b")}, pkg("b"): {pkg("a")}},
		},
	},
	{
		name: "scoped",
		// Each group declares a different request, so a request attached to the wrong child is visible.
		manifest: `{"name":"fixture","version":"1.0.0","dependencies":{"a":"^1.0.0"},"devDependencies":{"c":"1.0.x"},"optionalDependencies":{"b":"~1.0.0"}}`,
		npmLock: `{"name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"fixture","version":"1.0.0","dependencies":{"a":"^1.0.0"},"devDependencies":{"c":"1.0.x"},"optionalDependencies":{"b":"~1.0.0"}},
"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1.0.0"}},
"node_modules/b":{"version":"1.0.0"},
"node_modules/c":{"version":"1.0.0","dev":true,"dependencies":{"b":"1.0.0"}}}}`,
		pnpmLock: `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      c:
        specifier: 1.0.x
        version: 1.0.0
    optionalDependencies:
      b:
        specifier: ~1.0.0
        version: 1.0.0

` + pnpmPackagesABC + `
snapshots:

  a@1.0.0:
    dependencies:
      b: 1.0.0

  b@1.0.0: {}

  c@1.0.0:
    dependencies:
      b: 1.0.0
`,
		want: memberGraph{
			versions: threeVersions(),
			direct: map[string][]rootGroup{
				pkg("a"): {{Scope: "production"}},
				pkg("b"): {{Scope: "production", Optional: true}},
				pkg("c"): {{Scope: "development"}},
			},
			pairs: map[string][]string{pkg("a"): {pkg("b")}, pkg("c"): {pkg("b")}},
		},
	},
}

func writeMembershipFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// membershipReport is the part of the --json report this test reads.
type membershipReport struct {
	SBOM *struct {
		Components []struct {
			Version       string
			PURL          string
			DependencyRef string
		}
		Dependencies []struct {
			Ref         string
			DependsOn   []string
			ProjectRoot bool
			Scope       string
			Optional    bool
			// RequestedRanges maps each child of the row to the request it was declared with.
			RequestedRanges map[string]string
		}
	} `json:"sbom"`
	EngineOutcomes []struct {
		Engine    string `json:"engine"`
		Execution string `json:"execution"`
		Coverage  string `json:"coverage"`
		Reason    string `json:"reason"`
	} `json:"engine_outcomes"`
	SourceWarnings []string `json:"source_warnings"`
}

// parseJSONMembership reads the native graph. A parent's children are split across rows by scope and
// optionality, so the children of each parent are the union across its rows, and each direct child keeps
// the groups it was declared under. Every reference must resolve to a package in the same document, and
// every project-root row must name the one document subject.
func parseJSONMembership(out []byte) (memberGraph, membershipReport, []string) {
	var report membershipReport
	if err := json.Unmarshal(out, &report); err != nil {
		return memberGraph{}, report, []string{"decode --json report: " + err.Error()}
	}
	g := memberGraph{versions: map[string]string{}, direct: map[string][]rootGroup{}, pairs: map[string][]string{}}
	if report.SBOM == nil {
		return g, report, nil
	}
	var problems []string
	for _, c := range report.SBOM.Components {
		// A workspace member or split package copy is a graph node under its DependencyRef.
		ref := c.DependencyRef
		if ref == "" {
			ref = c.PURL
		}
		g.versions[ref] = c.Version
	}
	children := map[string]map[string]bool{}
	for _, row := range report.SBOM.Dependencies {
		if row.ProjectRoot {
			if row.Ref != membershipSubject {
				problems = append(problems, fmt.Sprintf("project-root row names %q, want the subject %q", row.Ref, membershipSubject))
			}
			for _, child := range row.DependsOn {
				if _, ok := g.versions[child]; !ok {
					problems = append(problems, "dangling root child "+child)
					continue
				}
				group := rootGroup{Scope: row.Scope, Optional: row.Optional}
				if !slices.Contains(g.direct[child], group) {
					g.direct[child] = append(g.direct[child], group)
				}
			}
			continue
		}
		if _, ok := g.versions[row.Ref]; !ok {
			problems = append(problems, "dangling parent "+row.Ref)
			continue
		}
		for _, child := range row.DependsOn {
			if _, ok := g.versions[child]; !ok {
				problems = append(problems, fmt.Sprintf("dangling child %s of %s", child, row.Ref))
				continue
			}
			if children[row.Ref] == nil {
				children[row.Ref] = map[string]bool{}
			}
			children[row.Ref][child] = true
		}
	}
	for parent, set := range children {
		g.pairs[parent] = slices.Sorted(maps.Keys(set))
	}
	return g, report, problems
}

// requestedRangeDiffs checks the metadata of each direct link in the native report: every project-root row
// carries, for each of its children, exactly the request the manifest declared for that child.
func requestedRangeDiffs(report membershipReport, manifest string) []string {
	var declared struct {
		Dependencies, DevDependencies, OptionalDependencies map[string]string
	}
	if err := json.Unmarshal([]byte(manifest), &declared); err != nil {
		return []string{"decode manifest: " + err.Error()}
	}
	requests := map[string]string{}
	for _, group := range []map[string]string{declared.Dependencies, declared.DevDependencies, declared.OptionalDependencies} {
		for name, request := range group {
			requests[pkg(name)] = request
		}
	}
	if report.SBOM == nil {
		return nil
	}
	var diffs []string
	for _, row := range report.SBOM.Dependencies {
		if !row.ProjectRoot {
			continue
		}
		want := map[string]string{}
		for _, child := range row.DependsOn {
			want[child] = requests[child]
		}
		if !maps.Equal(row.RequestedRanges, want) {
			diffs = append(diffs, fmt.Sprintf("requested ranges of the %s/optional=%t root row = %v, want %v", row.Scope, row.Optional, row.RequestedRanges, want))
		}
	}
	return diffs
}

// parseCycloneDXMembership reads the exported graph. CycloneDX carries one row per parent with all its
// distinct children; a repeated parent row or a repeated child is a defect. References resolve against the
// component bom-refs and the metadata subject of the same document. The subject's row gives the direct
// children; the export has no field for the declared group, so the groups stay empty here.
func parseCycloneDXMembership(out []byte) (memberGraph, string, []string) {
	var bom struct {
		BOMFormat string `json:"bomFormat"`
		Metadata  struct {
			Component struct {
				BOMRef string `json:"bom-ref"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			BOMRef  string `json:"bom-ref"`
			Version string `json:"version"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		return memberGraph{}, "", []string{"decode --sbom output: " + err.Error()}
	}
	g := memberGraph{versions: map[string]string{}, direct: map[string][]rootGroup{}, pairs: map[string][]string{}}
	var problems []string
	if bom.BOMFormat != "CycloneDX" {
		problems = append(problems, fmt.Sprintf("bomFormat = %q, want CycloneDX", bom.BOMFormat))
	}
	subject := bom.Metadata.Component.BOMRef
	if subject == "" {
		problems = append(problems, "metadata.component has no bom-ref")
	}
	for _, c := range bom.Components {
		g.versions[c.BOMRef] = c.Version
	}
	seenRow := map[string]bool{}
	for _, row := range bom.Dependencies {
		if seenRow[row.Ref] {
			problems = append(problems, "more than one dependency row for "+row.Ref)
		}
		seenRow[row.Ref] = true
		_, isComponent := g.versions[row.Ref]
		if row.Ref != subject && !isComponent {
			problems = append(problems, "dangling parent "+row.Ref)
			continue
		}
		seenChild := map[string]bool{}
		for _, child := range row.DependsOn {
			if seenChild[child] {
				problems = append(problems, fmt.Sprintf("child %s repeated under %s", child, row.Ref))
			}
			seenChild[child] = true
			if _, ok := g.versions[child]; !ok {
				problems = append(problems, fmt.Sprintf("dangling child %s of %s", child, row.Ref))
				continue
			}
			if row.Ref == subject {
				g.direct[child] = nil
				continue
			}
			g.pairs[row.Ref] = append(g.pairs[row.Ref], child)
		}
		if row.Ref != subject {
			slices.Sort(g.pairs[row.Ref])
		}
	}
	return g, subject, problems
}

// diffMembership compares a document's graph with the frozen expectation by both endpoints of every edge.
// withGroups also compares the declared group of each direct child, which only the native report carries.
func diffMembership(got, want memberGraph, withGroups bool) []string {
	var diffs []string
	if !maps.Equal(got.versions, want.versions) {
		diffs = append(diffs, fmt.Sprintf("packages = %v, want %v", got.versions, want.versions))
	}
	gotDirect := slices.Sorted(maps.Keys(got.direct))
	wantDirect := slices.Sorted(maps.Keys(want.direct))
	if !slices.Equal(gotDirect, wantDirect) {
		diffs = append(diffs, fmt.Sprintf("direct children = %v, want %v", gotDirect, wantDirect))
	}
	if withGroups {
		for _, child := range wantDirect {
			gotGroups := slices.Clone(got.direct[child])
			wantGroups := slices.Clone(want.direct[child])
			sortGroups(gotGroups)
			sortGroups(wantGroups)
			if !slices.Equal(gotGroups, wantGroups) {
				diffs = append(diffs, fmt.Sprintf("groups of %s = %v, want %v", child, gotGroups, wantGroups))
			}
		}
	}
	if !maps.EqualFunc(got.pairs, want.pairs, slices.Equal[[]string]) {
		diffs = append(diffs, fmt.Sprintf("package pairs = %v, want %v", got.pairs, want.pairs))
	}
	return diffs
}

func sortGroups(groups []rootGroup) {
	slices.SortFunc(groups, func(a, b rootGroup) int {
		if c := strings.Compare(a.Scope, b.Scope); c != 0 {
			return c
		}
		switch {
		case a.Optional == b.Optional:
			return 0
		case a.Optional:
			return 1
		default:
			return -1
		}
	})
}

// membershipTally counts, for one lockfile format, the direct positives found, the packages correctly left
// off the subject, the package occurrences and the distinct package pairs, once per condition.
type membershipTally struct {
	directPositives, indirectNegatives, occurrences, pairs int
}

func (t *membershipTally) add(got, want memberGraph) {
	for purl := range got.versions {
		_, gotDirect := got.direct[purl]
		_, wantDirect := want.direct[purl]
		switch {
		case gotDirect && wantDirect:
			t.directPositives++
		case !gotDirect && !wantDirect:
			t.indirectNegatives++
		}
	}
	t.occurrences += len(got.versions)
	t.pairs += got.parentChildPairs()
}

// TestCLIPnpmAndNpmProjectMembership runs the stock CLI offline in license-only mode over each fixture, in
// both lockfile formats and both output formats, with no external program or registry. Per lockfile format
// it requires 5/5 direct positives, 4 correct indirect negatives, 9 package occurrences and 6 package pairs.
// An unused detection source must not change the graph, and matching must stay unselected.
func TestCLIPnpmAndNpmProjectMembership(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	formats := []struct {
		name, file string
		lock       func(membershipCase) string
	}{
		{"npm-v3", "package-lock.json", func(c membershipCase) string { return c.npmLock }},
		{"pnpm-v9", "pnpm-lock.yaml", func(c membershipCase) string { return c.pnpmLock }},
	}
	for _, format := range formats {
		t.Run(format.name, func(t *testing.T) {
			var native, exported membershipTally
			for _, c := range membershipCases {
				project := filepath.Join(work, format.name, c.name)
				writeMembershipFiles(t, project, map[string]string{"package.json": c.manifest, format.file: format.lock(c)})

				out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--json")
				if code != 0 {
					t.Fatalf("%s --json exit %d, stderr:\n%s", c.name, code, stderr)
				}
				got, report, problems := parseJSONMembership(out)
				if len(problems) > 0 {
					t.Fatalf("%s --json graph: %v", c.name, problems)
				}
				if diffs := diffMembership(got, c.want, true); len(diffs) > 0 {
					t.Errorf("%s --json: %v", c.name, diffs)
				}
				if diffs := requestedRangeDiffs(report, c.manifest); len(diffs) > 0 {
					t.Errorf("%s --json: %v", c.name, diffs)
				}
				assertMatchingUnselected(t, c.name, report)
				native.add(got, c.want)

				withSource, stderr, code := runOfflineLicenseScan(t, bin, work, project, "grype", "--json")
				if code != 0 {
					t.Fatalf("%s --json with an unused source exit %d, stderr:\n%s", c.name, code, stderr)
				}
				gotWithSource, reportWithSource, problems := parseJSONMembership(withSource)
				if len(problems) > 0 {
					t.Fatalf("%s --json with an unused source: %v", c.name, problems)
				}
				if diffs := diffMembership(gotWithSource, got, true); len(diffs) > 0 {
					t.Errorf("%s: an unused detection source changed the graph: %v", c.name, diffs)
				}
				assertMatchingUnselected(t, c.name+" with an unused source", reportWithSource)

				bom, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
				if code != 0 {
					t.Fatalf("%s --sbom exit %d, stderr:\n%s", c.name, code, stderr)
				}
				gotBOM, _, problems := parseCycloneDXMembership(bom)
				if len(problems) > 0 {
					t.Fatalf("%s --sbom graph: %v", c.name, problems)
				}
				if diffs := diffMembership(gotBOM, c.want, false); len(diffs) > 0 {
					t.Errorf("%s --sbom: %v", c.name, diffs)
				}
				exported.add(gotBOM, c.want)
			}
			want := membershipTally{directPositives: 5, indirectNegatives: 4, occurrences: 9, pairs: 6}
			if native != want {
				t.Errorf("--json tally = %+v, want %+v", native, want)
			}
			if exported != want {
				t.Errorf("--sbom tally = %+v, want %+v", exported, want)
			}
		})
	}
}

func assertMatchingUnselected(t *testing.T, label string, report membershipReport) {
	t.Helper()
	for _, o := range report.EngineOutcomes {
		if o.Engine == "sca" {
			if o.Execution != "not_run" || o.Reason != "not_selected" {
				t.Errorf("%s: sca outcome = %s (%s), want not_run (not_selected)", label, o.Execution, o.Reason)
			}
			return
		}
	}
	t.Errorf("%s: no sca engine outcome recorded", label)
}

const missingSnapshotNote = "pnpm dependency zz@9.9.9 has no matching snapshot, scope unknown"

// Stderr lines the CLI prints when a required dependency could not be resolved. The CycloneDX document
// carries no coverage field, so for the --sbom run these lines are the disclosure.
const (
	partialCoverageLine  = "synapse-cli: engine coverage partial: 2 of 3 required engine(s) completed"
	unresolvedResolution = "synapse-cli:   incomplete: dependency_resolution completed (dependency_unresolved), coverage partial"
)

// missingSnapshotNotes returns the stderr lines that report a declaration without a snapshot.
func missingSnapshotNotes(stderr string) []string {
	var notes []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.Contains(line, "has no matching snapshot") {
			notes = append(notes, line)
		}
	}
	return notes
}

// checkMissingDeclarationDisclosure checks one run's stderr: the missing-snapshot fixture must name zz@9.9.9
// once in a bounded line and report partial dependency resolution; every other control prints neither.
func checkMissingDeclarationDisclosure(t *testing.T, format, stderr string, wantNote bool) {
	t.Helper()
	notes := missingSnapshotNotes(stderr)
	switch {
	case wantNote && len(notes) != 1:
		t.Errorf("%s: missing-declaration notes on stderr = %d, want 1:\n%s", format, len(notes), stderr)
	case !wantNote && len(notes) != 0:
		t.Errorf("%s: spurious missing-declaration note on stderr:\n%s", format, stderr)
	}
	for _, line := range notes {
		if !strings.HasSuffix(line, missingSnapshotNote) || len(line) > 200 {
			t.Errorf("%s: missing-declaration note = %q, want one bounded line ending %q", format, line, missingSnapshotNote)
		}
	}
	lines := strings.Split(stderr, "\n")
	if wantNote {
		if !slices.Contains(lines, partialCoverageLine) {
			t.Errorf("%s: no partial coverage diagnostic %q on stderr:\n%s", format, partialCoverageLine, stderr)
		}
		if !slices.Contains(lines, unresolvedResolution) {
			t.Errorf("%s: no unresolved dependency_resolution line %q on stderr:\n%s", format, unresolvedResolution, stderr)
		}
		return
	}
	// --json always prints the coverage line ("engine coverage complete: ..."); a complete control must not
	// print the partial form or name an incomplete engine. --sbom prints the line only when incomplete.
	if strings.Contains(stderr, "engine coverage partial") || strings.Contains(stderr, "incomplete: ") {
		t.Errorf("%s: complete control reported incomplete coverage:\n%s", format, stderr)
	}
	if format == "--sbom" && strings.Contains(stderr, "engine coverage") {
		t.Errorf("%s: complete control printed a coverage diagnostic:\n%s", format, stderr)
	}
}

// TestCLIPnpmMembershipControls covers the pnpm conditions around project membership:
//
//   - a workspace member's declarations stay off the document subject;
//   - a declaration with no snapshot is not exported as a package or a root child; the --json document
//     records it in source_warnings and as partial dependency resolution (dependency_unresolved), and both
//     the --json and the --sbom run disclose it on stderr: one bounded line naming it, plus the partial
//     engine coverage diagnostic;
//   - a workspace control, a genuinely empty importer and a legacy lock with no importer field produce no
//     missing-declaration note and no coverage diagnostic in either format.
func TestCLIPnpmMembershipControls(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	controls := []struct {
		name     string
		files    map[string]string
		want     memberGraph
		wantNote bool
	}{
		{
			name: "workspace",
			files: map[string]string{
				"package.json":            `{"name":"fixture","version":"1.0.0","dependencies":{"a":"1.0.0"}}`,
				"packages/x/package.json": `{"name":"x","version":"2.0.0","dependencies":{"c":"1.0.0"}}`,
				"pnpm-workspace.yaml":     "packages:\n  - packages/*\n",
				"pnpm-lock.yaml": `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: 1.0.0
        version: 1.0.0

  packages/x:
    dependencies:
      c:
        specifier: 1.0.0
        version: 1.0.0

` + pnpmPackagesABC + `
snapshots:

  a@1.0.0:
    dependencies:
      b: 1.0.0

  b@1.0.0: {}

  c@1.0.0: {}
`,
			},
			// The member is its own node and owns its declaration; only the root's stays on the subject.
			want: memberGraph{
				versions: map[string]string{pkg("a"): "1.0.0", pkg("b"): "1.0.0", pkg("c"): "1.0.0", workspaceMemberX: "2.0.0"},
				direct:   map[string][]rootGroup{pkg("a"): {{Scope: "production"}}},
				pairs:    map[string][]string{pkg("a"): {pkg("b")}, workspaceMemberX: {pkg("c")}},
			},
		},
		{
			name: "missing-snapshot",
			files: map[string]string{
				"package.json": `{"name":"fixture","version":"1.0.0","dependencies":{"a":"1.0.0","zz":"9.9.9"}}`,
				"pnpm-lock.yaml": `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: 1.0.0
        version: 1.0.0
      zz:
        specifier: 9.9.9
        version: 9.9.9

packages:

  a@1.0.0:
    resolution: {integrity: sha512-aaaa}

snapshots:

  a@1.0.0: {}
`,
			},
			want: memberGraph{
				versions: map[string]string{pkg("a"): "1.0.0"},
				direct:   map[string][]rootGroup{pkg("a"): {{Scope: "production"}}},
				pairs:    map[string][]string{},
			},
			wantNote: true,
		},
		{
			name: "empty-importer",
			files: map[string]string{
				"package.json":   `{"name":"fixture","version":"1.0.0"}`,
				"pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n",
			},
			want: memberGraph{versions: map[string]string{}, direct: map[string][]rootGroup{}, pairs: map[string][]string{}},
		},
		{
			name: "legacy-no-importers",
			files: map[string]string{
				"package.json": `{"name":"fixture","version":"1.0.0"}`,
				"pnpm-lock.yaml": `lockfileVersion: 5.4

packages:

  /a/1.0.0:
    resolution: {integrity: sha512-aaaa}
    dependencies:
      b: 1.0.0
    dev: false

  /b/1.0.0:
    resolution: {integrity: sha512-bbbb}
    dev: false
`,
			},
			want: memberGraph{
				versions: map[string]string{pkg("a"): "1.0.0", pkg("b"): "1.0.0"},
				direct:   map[string][]rootGroup{},
				pairs:    map[string][]string{pkg("a"): {pkg("b")}},
			},
		},
	}
	for _, c := range controls {
		t.Run(c.name, func(t *testing.T) {
			project := filepath.Join(work, c.name)
			writeMembershipFiles(t, project, c.files)

			out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--json")
			if code != 0 {
				t.Fatalf("--json exit %d, stderr:\n%s", code, stderr)
			}
			got, report, problems := parseJSONMembership(out)
			if len(problems) > 0 {
				t.Fatalf("--json graph: %v", problems)
			}
			if diffs := diffMembership(got, c.want, true); len(diffs) > 0 {
				t.Errorf("--json: %v", diffs)
			}
			if diffs := requestedRangeDiffs(report, c.files["package.json"]); len(diffs) > 0 {
				t.Errorf("--json: %v", diffs)
			}
			// The note must survive into the stored report, not only the terminal: source_warnings is what
			// a reader of the JSON document (and the server import) sees.
			stored := 0
			for _, w := range report.SourceWarnings {
				if strings.Contains(w, "has no matching snapshot") {
					stored++
					if w != missingSnapshotNote {
						t.Errorf("stored missing-declaration warning = %q, want %q", w, missingSnapshotNote)
					}
				}
			}
			switch {
			case c.wantNote && stored != 1:
				t.Errorf("missing-declaration warnings in source_warnings = %d, want 1: %q", stored, report.SourceWarnings)
			case !c.wantNote && stored != 0:
				t.Errorf("spurious missing-declaration warning in source_warnings: %q", report.SourceWarnings)
			}
			// The stored document scores the miss as partial dependency resolution, not only as a warning.
			resolution, found := "", false
			for _, o := range report.EngineOutcomes {
				if o.Engine == "dependency_resolution" {
					resolution, found = o.Execution+"/"+o.Coverage+"/"+o.Reason, true
				}
			}
			wantResolution := "completed/complete/"
			if c.wantNote {
				wantResolution = "completed/partial/dependency_unresolved"
			}
			if !found || resolution != wantResolution {
				t.Errorf("--json dependency_resolution outcome = %q (recorded %v), want %q", resolution, found, wantResolution)
			}
			checkMissingDeclarationDisclosure(t, "--json", stderr, c.wantNote)

			bom, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
			if code != 0 {
				t.Fatalf("--sbom exit %d, stderr:\n%s", code, stderr)
			}
			gotBOM, _, problems := parseCycloneDXMembership(bom)
			if len(problems) > 0 {
				t.Fatalf("--sbom graph: %v", problems)
			}
			// The export never fabricates zz@9.9.9 as a package or a root child (want omits it).
			if diffs := diffMembership(gotBOM, c.want, false); len(diffs) > 0 {
				t.Errorf("--sbom: %v", diffs)
			}
			checkMissingDeclarationDisclosure(t, "--sbom", stderr, c.wantNote)
		})
	}
}

// TestMembershipComparisonRejectsMutations proves the comparison is not satisfied by counts alone. Each
// mutation keeps the number of links of the chain-a graph and must still be reported.
func TestMembershipComparisonRejectsMutations(t *testing.T) {
	base := membershipCases[0].want
	clone := func() memberGraph {
		g := memberGraph{versions: maps.Clone(base.versions), direct: map[string][]rootGroup{}, pairs: map[string][]string{}}
		for k, v := range base.direct {
			g.direct[k] = slices.Clone(v)
		}
		for k, v := range base.pairs {
			g.pairs[k] = slices.Clone(v)
		}
		return g
	}
	if diffs := diffMembership(clone(), base, true); len(diffs) != 0 {
		t.Fatalf("unchanged graph reported: %v", diffs)
	}
	mutations := []struct {
		name   string
		mutate func(*memberGraph)
	}{
		{"direct edge retargeted", func(g *memberGraph) {
			g.direct[pkg("b")] = g.direct[pkg("a")]
			delete(g.direct, pkg("a"))
		}},
		{"wrong version", func(g *memberGraph) { g.versions[pkg("b")] = "1.0.1" }},
		{"moved owner", func(g *memberGraph) {
			g.pairs[pkg("a")] = []string{pkg("b"), pkg("c")}
			delete(g.pairs, pkg("b"))
		}},
		{"declared group changed", func(g *memberGraph) { g.direct[pkg("a")] = []rootGroup{{Scope: "development"}} }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			g := clone()
			links := len(g.direct) + g.parentChildPairs()
			m.mutate(&g)
			if after := len(g.direct) + g.parentChildPairs(); after != links {
				t.Fatalf("mutation changed the link count from %d to %d", links, after)
			}
			if diffs := diffMembership(g, base, true); len(diffs) == 0 {
				t.Fatal("mutation not reported")
			}
		})
	}
}

// TestCycloneDXMembershipParserRejectsBrokenDocuments checks the export checks themselves: a dangling child,
// a repeated parent row and a repeated child must each be reported.
func TestCycloneDXMembershipParserRejectsBrokenDocuments(t *testing.T) {
	doc := func(deps string) []byte {
		return []byte(`{"bomFormat":"CycloneDX","metadata":{"component":{"bom-ref":"root"}},"components":[
{"bom-ref":"pkg:npm/a@1.0.0","version":"1.0.0"},{"bom-ref":"pkg:npm/b@1.0.0","version":"1.0.0"}],
"dependencies":` + deps + `}`)
	}
	valid := `[{"ref":"root","dependsOn":["pkg:npm/a@1.0.0"]},{"ref":"pkg:npm/a@1.0.0","dependsOn":["pkg:npm/b@1.0.0"]}]`
	if _, _, problems := parseCycloneDXMembership(doc(valid)); len(problems) != 0 {
		t.Fatalf("valid document reported: %v", problems)
	}
	broken := map[string]string{
		"dangling child":      `[{"ref":"root","dependsOn":["pkg:npm/zz@1.0.0"]}]`,
		"repeated parent row": `[{"ref":"pkg:npm/a@1.0.0","dependsOn":["pkg:npm/b@1.0.0"]},{"ref":"pkg:npm/a@1.0.0","dependsOn":[]}]`,
		"repeated child":      `[{"ref":"root","dependsOn":["pkg:npm/a@1.0.0","pkg:npm/a@1.0.0"]}]`,
		"dangling parent":     `[{"ref":"pkg:npm/zz@1.0.0","dependsOn":["pkg:npm/a@1.0.0"]}]`,
	}
	for name, deps := range broken {
		t.Run(name, func(t *testing.T) {
			if _, _, problems := parseCycloneDXMembership(doc(deps)); len(problems) == 0 {
				t.Fatal("broken document not reported")
			}
		})
	}
}

// TestJSONMembershipParserRejectsBrokenDocuments checks the native report checks themselves: a dangling
// reference, a project-root row naming another subject, and a direct link whose request was dropped or
// attached to the wrong child must each be reported.
func TestJSONMembershipParserRejectsBrokenDocuments(t *testing.T) {
	const manifest = `{"name":"fixture","version":"1.0.0","dependencies":{"a":"^1.0.0"},"optionalDependencies":{"b":"~1.0.0"}}`
	doc := func(deps string) []byte {
		return []byte(`{"sbom":{"Components":[{"Version":"1.0.0","PURL":"pkg:npm/a@1.0.0"},{"Version":"1.0.0","PURL":"pkg:npm/b@1.0.0"}],
"Dependencies":` + deps + `}}`)
	}
	check := func(deps string) []string {
		_, report, problems := parseJSONMembership(doc(deps))
		return append(problems, requestedRangeDiffs(report, manifest)...)
	}
	valid := `[{"Ref":"pkg:npm/fixture@1.0.0","ProjectRoot":true,"Scope":"production","DependsOn":["pkg:npm/a@1.0.0"],"RequestedRanges":{"pkg:npm/a@1.0.0":"^1.0.0"}},
{"Ref":"pkg:npm/fixture@1.0.0","ProjectRoot":true,"Scope":"production","Optional":true,"DependsOn":["pkg:npm/b@1.0.0"],"RequestedRanges":{"pkg:npm/b@1.0.0":"~1.0.0"}},
{"Ref":"pkg:npm/a@1.0.0","DependsOn":["pkg:npm/b@1.0.0"]}]`
	if problems := check(valid); len(problems) != 0 {
		t.Fatalf("valid document reported: %v", problems)
	}
	broken := map[string]string{
		"dangling root child": `[{"Ref":"pkg:npm/fixture@1.0.0","ProjectRoot":true,"DependsOn":["pkg:npm/zz@1.0.0"],"RequestedRanges":{"pkg:npm/zz@1.0.0":""}}]`,
		"dangling parent":     `[{"Ref":"pkg:npm/zz@1.0.0","DependsOn":["pkg:npm/a@1.0.0"]}]`,
		"dangling child":      `[{"Ref":"pkg:npm/a@1.0.0","DependsOn":["pkg:npm/zz@1.0.0"]}]`,
		"root row names another subject": `[{"Ref":"pkg:npm/other@1.0.0","ProjectRoot":true,"Scope":"production","DependsOn":["pkg:npm/a@1.0.0"],
"RequestedRanges":{"pkg:npm/a@1.0.0":"^1.0.0"}}]`,
		"request dropped":          `[{"Ref":"pkg:npm/fixture@1.0.0","ProjectRoot":true,"Scope":"production","DependsOn":["pkg:npm/a@1.0.0"]}]`,
		"request on another child": `[{"Ref":"pkg:npm/fixture@1.0.0","ProjectRoot":true,"Scope":"production","DependsOn":["pkg:npm/a@1.0.0"],"RequestedRanges":{"pkg:npm/a@1.0.0":"~1.0.0"}}]`,
	}
	for name, deps := range broken {
		t.Run(name, func(t *testing.T) {
			if problems := check(deps); len(problems) == 0 {
				t.Fatal("broken document not reported")
			}
		})
	}
}
