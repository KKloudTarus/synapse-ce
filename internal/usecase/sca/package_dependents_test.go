package sca

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/composition/packagenames"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/lockdeps"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/pkgmentions"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/pyimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/jsreach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/pyreach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachproof"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/srcreach"
)

// everyComponent reports one vulnerability for each component except the project itself.
type everyComponent struct {
	version string // instead of the one of the component, and then without a package URL
}

func (everyComponent) Name() string { return "every-component" }

func (e everyComponent) Scan(_ context.Context, doc *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	var out []vulnerability.RawFinding
	for i, c := range doc.Components {
		if c.Name == "app" {
			continue
		}
		raw := vulnerability.RawFinding{
			Source: "every-component", AdvisoryID: fmt.Sprintf("CVE-2026-%04d", i), Component: c.Name, Version: c.Version,
			PackagePURL: c.PURL, Severity: shared.SeverityHigh, AffectedSymbols: []string{c.Name + ".run"},
		}
		if e.version != "" {
			raw.Version, raw.PackagePURL = e.version, ""
		}
		out = append(out, raw)
	}
	return out, nil
}

type dependentsSealer struct{}

func (dependentsSealer) Seal(context.Context, shared.ID, string, []byte, string) (evidence.Evidence, error) {
	return evidence.Evidence{}, nil
}

type dependentsAudit struct{}

func (dependentsAudit) Record(context.Context, ports.AuditEntry) error     { return nil }
func (dependentsAudit) RecordOnce(context.Context, ports.AuditEntry) error { return nil }

type dependentsIDs struct{ next int }

func (g *dependentsIDs) NewID() shared.ID {
	g.next++
	return shared.ID(fmt.Sprintf("judgment-%d", g.next))
}

type failingDependents struct{}

func (failingDependents) Dependents(context.Context, string, string, *int64) (ports.DependentPackages, error) {
	return ports.DependentPackages{}, errors.New("unreadable")
}

// dependentsService returns a service that scans files.
func dependentsService(t *testing.T, files map[string]string, dependents ports.PackageDependents, source ports.DetectionSource) *Service {
	t.Helper()
	svc, _ := dependentsServiceIn(t, files, dependents, source)
	return svc
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func dependentsServiceIn(t *testing.T, files map[string]string, dependents ports.PackageDependents, source ports.DetectionSource) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, files)
	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil,
		ports.Provenance{}, fakeClock{t: time.Unix(1_700_000_000, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: dir}, &fakeDetector{}, registry, []ports.DetectionSource{source}, nil, fakeLic{}, nil,
	)
	if dependents != nil {
		svc.SetPackageDependents(dependents)
	}
	svc.SetPackageMentions(pkgmentions.New(), packagenames.Other)
	return svc, dir
}

// importVerdicts scans files with the production provers, and returns the verdict of each package.
func importVerdicts(t *testing.T, files map[string]string, dependents ports.PackageDependents, later ...map[string]string) map[string]judgment.ReachabilityState {
	t.Helper()
	return scanImportVerdicts(t, files, dependents, everyComponent{}, later...)
}

func scanImportVerdicts(t *testing.T, files map[string]string, dependents ports.PackageDependents, source ports.DetectionSource, later ...map[string]string) map[string]judgment.ReachabilityState {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	clock := fakeClock{t: time.Unix(1_700_000_000, 0).UTC()}
	store := memory.NewJudgmentStore()
	judgments, err := analysis.NewService(store, dependentsSealer{}, dependentsAudit{}, clock, &dependentsIDs{})
	must(err)
	svc, dir := dependentsServiceIn(t, files, dependents, source)
	direct := func(ecosystem string) func(context.Context, string) (map[string]bool, bool) {
		return func(ctx context.Context, dir string) (map[string]bool, bool) {
			return srcimports.DirectDependencies(ctx, dir, ecosystem)
		}
	}
	python, err := pyreach.New(pyimports.New(), direct("pypi"))
	must(err)
	pythonRecorder, err := reachproof.NewCoordinatorForTier(python, judgments, dependentsAudit{}, clock, judgment.Tier1)
	must(err)
	svc.SetPyReachability(pythonRecorder)
	javascript, err := jsreach.NewRecorder(jsimports.NewWithPackageMentions(), jsresolve.NewResolver(), judgments, dependentsAudit{}, clock)
	must(err)
	svc.SetJSReachability(javascript)
	for _, lang := range []struct {
		ecosystem string
		scanner   ports.SourceImportScanner
		names     srcreach.CandidateNamer
		language  reachproof.Language
	}{
		{"cargo", srcimports.NewRustScanner(), srcimports.RustCandidates, reachproof.LanguageRust},
		{"composer", srcimports.NewPHPScanner(), srcimports.PHPCandidates, reachproof.LanguagePHP},
		{"gem", srcimports.NewRubyScanner(), srcimports.RubyCandidates, reachproof.LanguageRuby},
	} {
		analyzer, err := srcreach.New(lang.scanner, lang.names, direct(lang.ecosystem))
		must(err)
		recorder, err := reachproof.NewCoordinatorForLanguage(analyzer, judgments, dependentsAudit{}, clock, judgment.Tier1, lang.language)
		must(err)
		svc.SetSourceReachability(lang.ecosystem, recorder)
	}
	packages := map[shared.ID]string{}
	for _, changed := range append([]map[string]string{nil}, later...) { // one scan after each change
		writeFiles(t, dir, changed)
		scan, err := svc.ScanWithOptions(t.Context(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeVulnerabilities})
		must(err)
		for _, f := range scan.Findings {
			for _, v := range scan.Vulnerabilities {
				if vulnDedupKey(v) == f.DedupKey {
					packages[f.ID] = v.Component
				}
			}
		}
	}
	recorded, err := store.ListByEngagement(t.Context(), "e1")
	must(err)
	verdicts := map[string]judgment.ReachabilityState{}
	for id, claim := range judgment.WinningReachabilityClaims(recorded) {
		if claim.Reachable != judgment.ReachUnknown {
			verdicts[packages[shared.ID(id)]] = claim.Reachable
		}
	}
	return verdicts
}

func yarnEntry(name, rest string) string {
	return fmt.Sprintf("\"%s@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"%s@npm:1.0.0\"\n%s  languageName: node\n  linkType: hard\n\n", name, name, rest)
}

// Each project declares three packages: parent, which its source imports, child, which parent depends on, and unused.
func TestADeclaredPackageThatAnotherPackageUses(t *testing.T) {
	const integrity = `"integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="`
	for name, tc := range map[string]struct {
		files           map[string]string
		source, imports string // a file that also imports child
		names           [3]string
		without         map[string]string // what replaces the lock file to hide the edges
	}{
		"poetry": {map[string]string{
			"pyproject.toml": "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"parent\", \"child\", \"unused\"]\n",
			"app.py":         "import parent\n",
			"poetry.lock": "[[package]]\nname = \"parent\"\nversion = \"1.0\"\n\n[package.dependencies] # dependencies\n'child' = \"*\"\n\n" +
				"[[package]]\nname = \"child\"\nversion = \"1.0\"\n\n[[package]]\nname = \"unused\"\nversion = \"1.0\"\n\n[package.dependencies]\nparent = \"*\"\n",
		}, "app.py", "import parent\nimport child\n", [3]string{"parent", "child", "unused"},
			map[string]string{"poetry.lock": "", "requirements.txt": "parent==1.0\nchild==1.0\nunused==1.0\n"}},
		"npm": {map[string]string{
			"package.json": `{"name": "app", "version": "1.0.0", "dependencies": {"parent": "1.0.0", "child": "1.0.0", "unused": "1.0.0"}}`,
			"index.js":     "import parent from 'parent'\nparent()\n",
			"package-lock.json": `{"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": {
"": {"name": "app", "version": "1.0.0", "dependencies": {"parent": "1.0.0", "child": "1.0.0", "unused": "1.0.0"}},
"node_modules/parent": {"version": "1.0.0", ` + integrity + `, "dependencies": {"child": "1.0.0"}},
"node_modules/child": {"version": "1.0.0", ` + integrity + `},
"node_modules/unused": {"version": "1.0.0", ` + integrity + `}}}`,
		}, "index.js", "import parent from 'parent'\nimport child from 'child'\nparent(child)\n", [3]string{"parent", "child", "unused"}, nil},
		"yarn berry": {map[string]string{
			"web/package.json": `{"name": "app", "version": "1.0.0", "dependencies": {"parent": "1.0.0", "child": "1.0.0", "unused": "1.0.0"}}`,
			"web/index.js":     "import parent from 'parent'\nparent()\n",
			"web/yarn.lock": "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  dependencies:\n    child: \"npm:1.0.0\"\n    parent: \"npm:1.0.0\"\n    unused: \"npm:1.0.0\"\n  languageName: unknown\n  linkType: soft\n\n" +
				yarnEntry("child", "") + yarnEntry("parent", "  peerDependencies:\n    child: \"*\"\n") + yarnEntry("unused", ""),
		}, "web/index.js", "import parent from 'parent'\nimport child from 'child'\nparent(child)\n", [3]string{"parent", "child", "unused"}, nil},
		"yarn classic": {map[string]string{
			"web/package.json": `{"name": "app", "version": "1.0.0", "dependencies": {"parent": "1.0.0", "child": "1.0.0", "unused": "1.0.0"}}`,
			"web/index.js":     "import parent from 'parent'\nparent()\n",
			"web/yarn.lock":    "# yarn lockfile v1\n\nchild@1.0.0:\n  version \"1.0.0\"\n\nparent@1.0.0:\n  version \"1.0.0\"\n\nunused@1.0.0:\n  version \"1.0.0\"\n",
		}, "web/index.js", "import parent from 'parent'\nimport child from 'child'\nparent(child)\n", [3]string{"parent", "child", "unused"}, nil},
		"cargo": {map[string]string{
			"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nparent = \"1\"\nchild = \"1\"\nunused = \"1\"\n",
			"src/main.rs": "use parent::Value;\nfn main() {}\n",
			"Cargo.lock": "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"child\",\n \"parent\",\n \"unused\",\n]\n\n" +
				"[[package]]\nname = \"child\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n" +
				"[[package]]\nname = \"parent\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"child\",\n]\n\n" +
				"[[package]]\nname = \"unused\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
		}, "src/main.rs", "use parent::Value;\nuse child::Value;\nfn main() {}\n", [3]string{"parent", "child", "unused"}, nil},
		"composer": {map[string]string{
			"composer.json": `{"require": {"parent/parent": "1.0.0", "child/child": "1.0.0", "unused/unused": "1.0.0"}}`,
			"index.php":     "<?php\nuse Parent\\Client;\n",
			"composer.lock": `{"packages": [
{"name": "parent/parent", "version": "1.0.0", "require": {"child/child": "^1"}, "autoload": {"psr-4": {"Parent\\": "src/"}}},
{"name": "child/child", "version": "1.0.0", "autoload": {"psr-4": {"Child\\": "src/"}}},
{"name": "unused/unused", "version": "1.0.0", "autoload": {"psr-4": {"Acme\\Unused\\": "src/"}}}], "packages-dev": []}`,
		}, "index.php", "<?php\nuse Parent\\Client;\nuse Child\\Other;\n", [3]string{"parent/parent", "child/child", "unused/unused"}, nil},
		"gem": {map[string]string{
			"Gemfile": "source 'https://rubygems.org'\ngem 'parent'\ngem 'child'\ngem 'unused'\n",
			"app.rb":  "require 'parent'\n",
			"Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    child (1.0.0)\n    parent (1.0.0)\n      child (~> 1)\n    unused (1.0.0)\n\n" +
				"PLATFORMS\n  ruby\n\nDEPENDENCIES\n  child\n  parent\n  unused\n",
		}, "app.rb", "require 'parent'\nrequire 'child'\n", [3]string{"parent", "child", "unused"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			unused := judgment.NotReachable
			if name == "yarn classic" || name == "yarn berry" || name == "gem" {
				unused = "" // the generated SBOM has no dependency graph
			}
			check := func(step string, dependents ports.PackageDependents, want ...judgment.ReachabilityState) {
				t.Helper()
				got := importVerdicts(t, tc.files, dependents)
				for i, name := range tc.names {
					if got[name] != want[i] {
						t.Errorf("%s: %s is %q, want %q", step, name, got[name], want[i])
					}
				}
			}
			check("with the lock file", lockdeps.Reader{}, judgment.Reachable, "", unused)
			check("without a reader", nil, judgment.Reachable, "", "")
			check("with a failing reader", failingDependents{}, judgment.Reachable, "", "")
			tc.files[tc.source] = tc.imports
			check("with an import of child", lockdeps.Reader{}, judgment.Reachable, judgment.Reachable, unused)
			if tc.without != nil {
				for file, body := range tc.without {
					if tc.files[file] = body; body == "" {
						delete(tc.files, file)
					}
				}
				check("without edges", lockdeps.Reader{}, judgment.Reachable, judgment.Reachable, "")
			}
		})
	}
}

// subjectRecorder keeps the subjects that a scan hands to a recorder.
type subjectRecorder struct{ subjects []ports.ReachabilitySubject }

func (r *subjectRecorder) Record(_ context.Context, _ shared.ID, _ string, subjects []ports.ReachabilitySubject) (int, error) {
	r.subjects = append(r.subjects, subjects...)
	return 0, nil
}

func (r *subjectRecorder) RecordWithSBOM(ctx context.Context, engagementID shared.ID, dir string, _ *sbom.SBOM, subjects []ports.ReachabilitySubject) (int, error) {
	return r.Record(ctx, engagementID, dir, subjects)
}

// Every recorder that can give a negative verdict has to know which packages others use.
func TestRecordersKnowWhichPackagesOthersUse(t *testing.T) {
	const python = "[[package]]\nname = \"parent\"\nversion = \"1.0\"\nsource = { registry = \"x\" }\ndependencies = [\n    { name = \"child\" },\n]\n\n" +
		"[[package]]\nname = \"child\"\nversion = \"1.0\"\nsource = { registry = \"x\" }\n\n[[package]]\nname = \"unused\"\nversion = \"1.0\"\nsource = { registry = \"x\" }\n"
	const javascript = `{"lockfileVersion": 3, "packages": {"": {},
"node_modules/parent": {"version": "1.0.0", "dependencies": {"child": "1.0.0"}},
"node_modules/child": {"version": "1.0.0"}, "node_modules/unused": {"version": "1.0.0"}}}`
	pypi := map[string]string{"pyproject.toml": "[project]\nname = \"app\"\n", "uv.lock": python}
	npm := map[string]string{"package.json": `{"name": "app"}`, "package-lock.json": javascript}
	for name, tc := range map[string]struct {
		files  map[string]string
		source everyComponent
		set    func(*Service, *subjectRecorder)
		used   []string
	}{
		"python tier 1":     {pypi, everyComponent{}, func(s *Service, r *subjectRecorder) { s.SetPyReachability(r) }, []string{"child"}},
		"python tier 2":     {pypi, everyComponent{}, func(s *Service, r *subjectRecorder) { s.SetPySymbolReachability(r) }, []string{"child"}},
		"javascript tier 1": {npm, everyComponent{}, func(s *Service, r *subjectRecorder) { s.SetJSReachability(r) }, []string{"child"}},
		"javascript tier 2": {npm, everyComponent{}, func(s *Service, r *subjectRecorder) { s.SetJSSymbolReachability(r) }, []string{"child"}},
		"call graph":        {npm, everyComponent{}, func(s *Service, r *subjectRecorder) { s.SetReachability(r) }, []string{"child"}},
		"other version": {pypi, everyComponent{version: "v1.0"}, func(s *Service, r *subjectRecorder) { s.SetPyReachability(r) },
			[]string{"child", "parent", "unused"}},
		"version that is not locked": {map[string]string{"pyproject.toml": "[project]\nname = \"app\"\n", "uv.lock": python, "deploy/requirements.txt": "parent==2.0\n"},
			everyComponent{}, func(s *Service, r *subjectRecorder) { s.SetPyReachability(r) }, []string{"child", "parent", "unused"}},
		"locked version in another file": {map[string]string{"pyproject.toml": "[project]\nname = \"app\"\n", "uv.lock": python, "deploy/requirements.txt": "parent==1.0\n"},
			everyComponent{}, func(s *Service, r *subjectRecorder) { s.SetPyReachability(r) }, []string{"child", "parent", "unused"}},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := &subjectRecorder{}
			svc := dependentsService(t, tc.files, lockdeps.Reader{}, tc.source)
			tc.set(svc, recorder)
			scan, err := svc.ScanWithOptions(t.Context(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeVulnerabilities})
			if err != nil {
				t.Fatal(err)
			}
			names := map[shared.ID]string{}
			for _, f := range scan.Findings {
				for _, v := range scan.Vulnerabilities {
					if vulnDedupKey(v) == f.DedupKey {
						names[f.ID] = v.Component
					}
				}
			}
			used, seen := map[string]bool{}, map[string]bool{}
			for _, subject := range recorder.subjects {
				seen[names[subject.FindingID]] = true
				if subject.UsedByPackages {
					used[names[subject.FindingID]] = true
				}
			}
			if len(seen) != 3 {
				t.Fatalf("subjects = %v, want three packages", seen)
			}
			if got := slices.Sorted(maps.Keys(used)); !slices.Equal(got, tc.used) {
				t.Fatalf("used = %q, want %q", got, tc.used)
			}
		})
	}
}

type completeDependents struct{}

func (completeDependents) Dependents(context.Context, string, string, *int64) (ports.DependentPackages, error) {
	return ports.DependentPackages{Normalize: func(s string) string { return s }, Complete: true,
		Locked: map[string]bool{"parent@1": true, "child@1": true, "unused@1": true}}, nil
}

func TestPackageUseRequiresGraphAndHonorsSBOMEdges(t *testing.T) {
	components := []sbom.Component{
		{Name: "parent", Version: "1", PURL: "pkg:pypi/parent@1", DependencyRef: "parent-ref"},
		{Name: "child", Version: "1", PURL: "pkg:pypi/child@1", DependencyRef: "child-ref"},
		{Name: "unused", Version: "1", PURL: "pkg:pypi/unused@1", DependencyRef: "unused-ref"},
	}
	vulns := []vulnerability.Vulnerability{}
	findings := []finding.Finding{}
	for _, c := range components {
		v := vulnerability.Vulnerability{ID: c.Name, Source: "test", Component: c.Name, Version: c.Version, PackagePURL: c.PURL}
		vulns = append(vulns, v)
		findings = append(findings, finding.Finding{ID: shared.ID(c.Name), DedupKey: vulnDedupKey(v)})
	}
	for name, tc := range map[string]struct {
		edges         []sbom.Dependency
		child, unused bool
	}{
		"no graph":            {nil, true, true},
		"unrelated ecosystem": {[]sbom.Dependency{{Ref: "pkg:npm/a@1", DependsOn: []string{"pkg:npm/b@1"}}}, true, true},
		"external parent":     {[]sbom.Dependency{{Ref: "parent-ref", DependsOn: []string{"child-ref"}}}, true, false},
		"unknown parent":      {[]sbom.Dependency{{Ref: "missing-ref", DependsOn: []string{"child-ref"}}}, true, false},
		"project parent":      {[]sbom.Dependency{{Ref: "app", ProjectRoot: true, DependsOn: []string{"child-ref"}}}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := &Service{packageDependents: completeDependents{}, packageMentions: fixedMentions{complete: true}}
			use := s.packageUseIn(t.Context(), "", findings, vulns, &sbom.SBOM{Components: components, Dependencies: tc.edges})
			subjects := use.mark([]ports.ReachabilitySubject{{FindingID: "child"}, {FindingID: "unused"}})
			if subjects[0].UsedByPackages != tc.child || subjects[1].UsedByPackages != tc.unused {
				t.Fatalf("child, unused = %v, %v; want %v, %v", subjects[0].UsedByPackages, subjects[1].UsedByPackages, tc.child, tc.unused)
			}
		})
	}
}

func TestReachabilitySubjectsHonorKnownEcosystem(t *testing.T) {
	doc := &sbom.SBOM{}
	for _, eco := range []string{"pypi", "npm", "cargo", "composer", "gem"} {
		doc.Components = append(doc.Components, sbom.Component{Name: "shared", Version: "1", PURL: "pkg:" + eco + "/shared@1"})
	}
	builders := map[string]func([]finding.Finding, []vulnerability.Vulnerability, *sbom.SBOM) []ports.ReachabilitySubject{
		"pypi": pyReachabilitySubjects,
		"npm":  jsReachabilitySubjects,
		"cargo": func(f []finding.Finding, v []vulnerability.Vulnerability, d *sbom.SBOM) []ports.ReachabilitySubject {
			return ecosystemReachabilitySubjects(f, v, d, "pkg:cargo/")
		},
		"composer": func(f []finding.Finding, v []vulnerability.Vulnerability, d *sbom.SBOM) []ports.ReachabilitySubject {
			return ecosystemReachabilitySubjects(f, v, d, "pkg:composer/")
		},
		"gem": func(f []finding.Finding, v []vulnerability.Vulnerability, d *sbom.SBOM) []ports.ReachabilitySubject {
			return ecosystemReachabilitySubjects(f, v, d, "pkg:gem/")
		},
	}
	for eco, builder := range builders {
		for _, actual := range []string{"pypi", "npm", "cargo", "composer", "gem", ""} {
			v := vulnerability.Vulnerability{ID: "test", Component: "shared", Version: "1"}
			if actual != "" {
				v.PackagePURL = "pkg:" + actual + "/shared@1"
			}
			f := finding.Finding{ID: "finding", DedupKey: vulnDedupKey(v)}
			got := builder([]finding.Finding{f}, []vulnerability.Vulnerability{v}, doc)
			for _, incomplete := range []*sbom.SBOM{nil, {}} {
				missing := builder([]finding.Finding{f}, []vulnerability.Vulnerability{v}, incomplete)
				if actual == eco {
					if len(missing) != 1 || missing[0].FindingID != f.ID || len(missing[0].Symbols) != 0 {
						t.Errorf("%s: missing inventory should retain only the finding ID, got %v", eco, missing)
					}
				} else if len(missing) != 0 {
					t.Errorf("%s: unexpected subjects for %q without inventory: %v", eco, actual, missing)
				}
			}
			if (len(got) > 0) != (actual == "" || actual == eco) {
				t.Errorf("%s builder, %s vulnerability: %v", eco, actual, got)
			}
		}
	}
}

func TestPackageUseKeepsEcosystemsSeparate(t *testing.T) {
	v := vulnerability.Vulnerability{ID: "test", Component: "unused", Version: "1", PackagePURL: "pkg:pypi/unused@1"}
	f := finding.Finding{ID: "finding", DedupKey: vulnDedupKey(v)}
	doc := &sbom.SBOM{Components: []sbom.Component{
		{Name: "unused", Version: "1", PURL: v.PackagePURL},
		{Name: "unused", Version: "1", PURL: "pkg:npm/unused@1"},
	}, Dependencies: []sbom.Dependency{{Ref: "root", ProjectRoot: true, DependsOn: []string{v.PackagePURL}}}}
	use := (&Service{packageDependents: completeDependents{}, packageMentions: fixedMentions{complete: true}}).packageUseIn(t.Context(), "", []finding.Finding{f}, []vulnerability.Vulnerability{v}, doc)
	if use.mark([]ports.ReachabilitySubject{{FindingID: f.ID}})[0].UsedByPackages {
		t.Fatal("unrelated npm component hid PyPI verdict")
	}
}

func TestGraphWithKnownUnusedPackageAcrossEcosystems(t *testing.T) {
	for _, eco := range []string{"pypi", "npm", "cargo", "composer", "gem"} {
		t.Run(eco, func(t *testing.T) {
			v := vulnerability.Vulnerability{ID: "test", Component: "unused", Version: "1", PackagePURL: "pkg:" + eco + "/unused@1"}
			f := finding.Finding{ID: "finding", DedupKey: vulnDedupKey(v)}
			doc := &sbom.SBOM{Components: []sbom.Component{{Name: "unused", Version: "1", PURL: v.PackagePURL}}, Dependencies: []sbom.Dependency{{Ref: "root", ProjectRoot: true, DependsOn: []string{v.PackagePURL}}}}
			use := (&Service{packageDependents: completeDependents{}, packageMentions: fixedMentions{complete: true}}).packageUseIn(t.Context(), "", []finding.Finding{f}, []vulnerability.Vulnerability{v}, doc)
			if use.mark([]ports.ReachabilitySubject{{FindingID: f.ID}})[0].UsedByPackages {
				t.Fatal("unused " + strings.ToUpper(eco) + " package marked used")
			}
		})
	}
}

// named runs without an import in first-party source, because a command or a setting names it. unused does not run.
func TestAPackageThatACommandOrASettingNames(t *testing.T) {
	poetry := func(name string) map[string]string {
		return map[string]string{
			"pyproject.toml": "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"" + name + "\", \"unused\", \"lib\"]\n",
			"app.py":         "import os\n",
			"poetry.lock": "[[package]]\nname = \"" + name + "\"\nversion = \"1.0\"\n\n[[package]]\nname = \"unused\"\nversion = \"1.0\"\n\n" +
				"[package.dependencies]\nlib = \"*\"\n\n[[package]]\nname = \"lib\"\nversion = \"1.0\"\n",
		}
	}
	npm := func(name, bin, scripts string) map[string]string {
		return map[string]string{
			"package.json": `{"name": "app", "scripts": ` + scripts + `, "dependencies": {"` + name + `": "1.0.0", "unused": "1.0.0"}}`,
			"index.js":     "console.log(1);\n",
			"package-lock.json": `{"name": "app", "lockfileVersion": 3, "packages": {
"": {"name": "app", "dependencies": {"` + name + `": "1.0.0", "unused": "1.0.0"}},
"node_modules/` + name + `": {"version": "1.0.0", "bin": ` + bin + `},
"node_modules/unused": {"version": "1.0.0"}}}`,
		}
	}
	for name, tc := range map[string]struct {
		files         map[string]string
		file, content string
		named         string
	}{
		"container command":  {poetry("gunicorn"), "Dockerfile", "CMD [\"gunicorn\", \"app:app\"]\n", "gunicorn"},
		"procfile":           {poetry("uvicorn"), "Procfile", "web: uvicorn app:app\n", "uvicorn"},
		"unit file":          {poetry("gunicorn"), "deploy/app.service", "[Service]\nExecStart=/srv/venv/bin/gunicorn app:app\n", "gunicorn"},
		"django setting":     {poetry("django-cors-headers"), "settings.py", "INSTALLED_APPS = [\"corsheaders\"]\n", "django-cors-headers"},
		"django image field": {poetry("pillow"), "", "", "pillow"},
		"django hasher":      {poetry("argon2-cffi"), "settings.py", "PASSWORD_HASHERS = [\"django.contrib.auth.hashers.Argon2PasswordHasher\"]\n", "argon2-cffi"},
		"celery setting":     {poetry("django-celery-beat"), "app/celery.py", "SCHEDULER = \"django_celery_beat.schedulers:DatabaseScheduler\"\n", "django-celery-beat"},
		"pytest plugin":      {poetry("pytest-asyncio"), "", "", "pytest-asyncio"},
		"ci command":         {poetry("uvicorn"), ".github/workflows/test.yml", "run: uvicorn app:app\n", "uvicorn"},
		"logging class":      {poetry("python-json-logger"), "logging.py", "CLASS = 'pythonjsonlogger.jsonlogger.JsonFormatter'\n", "python-json-logger"},
		"escaped command":    {npm("next", `{"next":"next"}`, `{"start":"n\u0065xt start"}`), "", "", "next"},
		"npm serve":          {npm("pm2", `{"pm2":"bin/pm2"}`, `{"serve":"pm2 start app.js"}`), "", "", "pm2"},
		"scoped cli":         {npm("@angular/cli", `{"ng":"bin/ng"}`, `{"build":"ng build"}`), "", "", "@angular/cli"},
		"npm script":         {npm("next", `{"next": "dist/bin/next"}`, `{"start": "next start"}`), "", "", "next"},
		"other program":      {npm("typescript", `{"tsc": "bin/tsc"}`, `{"build": "tsc -p ."}`), "", "", "typescript"},
	} {
		t.Run(name, func(t *testing.T) {
			files := maps.Clone(tc.files)
			if tc.file != "" {
				if got := importVerdicts(t, files, lockdeps.Reader{}); got[tc.named] != judgment.NotReachable {
					t.Errorf("without %s: %s is %q, want %q", tc.file, tc.named, got[tc.named], judgment.NotReachable)
				}
				files[tc.file] = tc.content
			}
			got := importVerdicts(t, files, lockdeps.Reader{})
			if got[tc.named] != "" || got["unused"] != judgment.NotReachable {
				t.Errorf("%s is %q and unused is %q, want no verdict and %q", tc.named, got[tc.named], got["unused"], judgment.NotReachable)
			}
		})
	}

	t.Run("incomplete coverage preserves positive imports", func(t *testing.T) {
		files := poetry("gunicorn")
		files["app.py"] = "import gunicorn\n"
		files["setup.cfg"] = strings.Repeat(" ", (4<<20)+1)
		got := importVerdicts(t, files, lockdeps.Reader{})
		if got["gunicorn"] != judgment.Reachable || got["unused"] != "" {
			t.Fatalf("incomplete mention search: %v", got)
		}
	})
}

// left-pad is declared, and no module imports it.
func TestDocumentsAndStyleSheets(t *testing.T) {
	const pad = `import pad from 'left-pad'`
	for name, tc := range map[string]struct {
		file, content string
		want          judgment.ReachabilityState
		imports       string // instead of the file
	}{
		"readme":                   {"README.md", "# App\n\nRun `npm start`.\n", judgment.NotReachable, ""},
		"readme with a sample":     {"README.md", "```js\nimport app from 'app'\n```\n", judgment.NotReachable, ""},
		"page with its script":     {"index.html", `<script type="module" src="/src/index.js"></script>`, judgment.NotReachable, ""},
		"page with a CDN script":   {"index.html", `<script src="https://cdn.example.com/x.js"></script>`, judgment.NotReachable, ""},
		"imported style sheet":     {"src/app.css", "a { color: red }\n", judgment.NotReachable, ""},
		"page in build output":     {"dist/index.html", "<p>x</p>", judgment.NotReachable, ""},
		"changelog":                {"CHANGELOG.md", "- bump left-pad\n", judgment.NotReachable, ""},
		"readme with an import":    {"docs/a.md", pad + "\n", "", ""},
		"nested sample":            {"docs/a.md", "- x\n\n    ```jsx\n    " + pad + "\n    ```\n", "", ""},
		"script in Markdown":       {"docs/a.md", "<script setup>\n" + pad + "\n</script>\n", "", ""},
		"split dynamic import":     {"index.html", "<script type=module>import\n('left' + '-pad')</script>", "", ""},
		"commented require":        {"index.html", "<script>require /* load */ ('left' + '-pad')</script>", "", ""},
		"news dynamic call":        {"news.md", "import('left' + '-pad')", "", ""},
		"news require":             {"news.md", "require('left-pad')", "", ""},
		"computed import":          {"index.html", `<script>import('left' + '-pad')</script>`, "", ""},
		"continued style":          {"src/app.css", "@import \"left\\\n-pad/x.css\";", "", ""},
		"invalid fence":            {"news.md", "```foo`bar\n" + pad + "\n```\n", "", ""},
		"long fence":               {"news.md", "````js\n```\n" + pad + "\n````\n", judgment.NotReachable, ""},
		"news with a tab":          {"docs/news.md", "import\tpad from 'left-pad'\n", "", ""},
		"news in UTF-16":           {"docs/news.md", "\xff\xfei\x00", "", ""},
		"news with a null":         {"docs/news.md", "- x\x00\n", "", ""},
		"page with a late null":    {"index.html", strings.Repeat(" ", 1<<16) + "\x00", "", ""},
		"data with a null":         {"src/a.jsonc", "{}\x00", "", ""},
		"page in an environment":   {"a.txt", "", "", "../.venv/page.html"},
		"HTML entity":              {"index.html", `<script src="/node_modules/left&#45;pad/index.js"></script>`, "", ""},
		"escaped import map":       {"index.html", `<script type="importmap">{"imports":{"x":"/left\u002dpad/index.js"}}</script>`, "", ""},
		"escaped style":            {"src/app.css", `@import "left\2d pad/x.css";`, "", ""},
		"encoded URL":              {"index.htm", `<script src="/left%2Dpad/x.js"></script>`, "", ""},
		"require in page":          {"index.html", `<script>require('left-pad')</script>`, "", ""},
		"license":                  {"LICENSE.md", "left-pad", judgment.NotReachable, ""},
		"inline module":            {"index.html", `<script type="module">` + pad + `</script>`, "", ""},
		"import map":               {"index.html", `<script type="importmap">{"imports": {"p": "/lib/left-pad.js"}}</script>`, "", ""},
		"file from node_modules":   {"index.html", `<script src="node_modules/left-pad/index.js"></script>`, "", ""},
		"template tag":             {"index.html", `<link rel="stylesheet" href="{% static 'left-pad/dist/x.css' %}">`, "", ""},
		"noscript":                 {"index.html", `<noscript><link rel="stylesheet" href="/lib/left-pad.min.css"></noscript>`, "", ""},
		"style sheet":              {"src/app.css", `@import "left-pad/x.css";`, "", ""},
		"open comment in Sass":     {"src/app.sass", "/* Main\n@use \"left-pad/x\"\n", "", ""},
		"style sheet with a tilde": {"src/app.less", `@import (inline) url(~left-pad/x);`, "", ""},
		"page in UTF-16":           {"index.html", "\xff\xfe<\x00p\x00>\x00", "", ""},
		"module in build output":   {"dist/index.html", `<script type="module">` + pad + `</script>`, "", ""},
		"MDX":                      {"docs/a.mdx", "# x\n", "", ""},
		"parenthesis over lines":   {"src/app.css", "@import url(\n  node_modules/left-pad/x.css\n);", "", ""},
		"page with a null":         {"index.html", "<p>\x00</p>", "", ""},
		"style sheet with a null":  {"src/app.css", "a {}\x00", "", ""},
		"page in venv":             {".venv/page.html", "left-pad", "", ""},
		"excluded style":           {".yarn/theme.css", "@import 'left-pad';", "", ""},
		"page in vendor":           {"vendor/x/index.html", `<script type="module">` + pad + `</script>`, "", ""},
		"page in a cache":          {".yarn/x.html", `<script type="module">` + pad + `</script>`, "", ""},
		"readme in vendor":         {"vendor/x/README.md", "# x\n", judgment.NotReachable, ""},
		"news with a script":       {"docs/news.md", "<script setup>\n" + pad + "\n</script>\n", "", ""},
		"news with an import":      {"docs/news.md", pad + "\n", "", ""},
		"news with a sample":       {"docs/news.md", "```js\n" + pad + "\n```\n", judgment.NotReachable, ""},
		"imported picture":         {"src/logo.svg", "<svg></svg>", judgment.NotReachable, ""},
		"picture with a script":    {"src/logo.svg", `<svg><script href="/node_modules/left-pad/x.js"/></svg>`, "", ""},
		"imported photo":           {"src/a.png", "\x89PNG\x00left-pad", judgment.NotReachable, ""},
		"missing style sheet":      {"a.txt", "", "", "./generated.css"},
		"missing data":             {"a.txt", "", judgment.NotReachable, "./generated.json"},
		"style sheet in vendor":    {"vendor/theme.css", `@import "left-pad/x.css";`, "", "../vendor/theme.css"},
		"style sheet in output":    {"dist/theme.css", "a {}", judgment.NotReachable, "../dist/theme.css"},
		"WebAssembly":              {"src/a.wasm", "\x00asm", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				"package.json": `{"name": "app", "dependencies": {"left-pad": "1.0.0", "unused": "1.0.0"}}`,
				"src/index.js": "console.log(1);\n",
				"package-lock.json": `{"name": "app", "lockfileVersion": 3, "packages": {
"": {"name": "app", "dependencies": {"left-pad": "1.0.0", "unused": "1.0.0"}}, "node_modules/left-pad": {"version": "1.0.0"}, "node_modules/unused": {"version":"1.0.0"}}}`,
				tc.file: tc.content,
			}
			if name == "page in an environment" {
				files[".venv/pyvenv.cfg"], files[".venv/page.html"] = "home = /usr/bin\n", `<script type="module">`+pad+`</script>`
			}
			if name == "page in venv" {
				files[".venv/pyvenv.cfg"] = "home = /usr/bin"
			}
			if rest, ok := strings.CutPrefix(tc.file, "src/"); ok {
				files["src/index.js"] = "import './" + rest + "';\n"
			}
			if tc.imports != "" {
				files["src/index.js"] = "import '" + tc.imports + "';\n"
			}
			verdicts := importVerdicts(t, files, lockdeps.Reader{})
			switch name {
			case "HTML entity", "escaped import map", "escaped style", "encoded URL", "require in page", "continued style", "inline module", "import map", "style sheet", "license", "changelog":
				if verdicts["unused"] != judgment.NotReachable {
					t.Errorf("unrelated package lost verdict: %v", verdicts)
				}
			}
			if name == "inline module" {
				files["src/index.js"] = "import pad from 'left-pad'; pad();\n"
				if got := importVerdicts(t, files, lockdeps.Reader{})["left-pad"]; got != judgment.Reachable {
					t.Errorf("direct import lost positive verdict: %q", got)
				}
			}
			if got := verdicts["left-pad"]; got != tc.want {
				t.Errorf("left-pad is %q, want %q", got, tc.want)
			}
		})
	}
}

// deep is locked and not declared, because only parent needs it. It gets no verdict, and the others keep theirs.
func TestATransitiveFindingLeavesTheOtherVerdicts(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		names [3]string // parent, unused, deep
	}{
		"poetry": {map[string]string{
			"pyproject.toml": "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"parent\", \"unused\"]\n",
			"app.py":         "import parent\n",
			"poetry.lock": "[[package]]\nname = \"parent\"\nversion = \"1.0\"\n\n[package.dependencies]\ndeep = \"*\"\n\n" +
				"[[package]]\nname = \"deep\"\nversion = \"1.0\"\n\n[[package]]\nname = \"unused\"\nversion = \"1.0\"\n",
		}, [3]string{"parent", "unused", "deep"}},
		"cargo": {map[string]string{
			"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nparent = \"1\"\nunused = \"1\"\n",
			"src/main.rs": "use parent::Value;\nfn main() {}\n",
			"Cargo.lock": "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"parent\",\n \"unused\",\n]\n\n" +
				"[[package]]\nname = \"deep\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n\n" +
				"[[package]]\nname = \"parent\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\ndependencies = [\n \"deep\",\n]\n\n" +
				"[[package]]\nname = \"unused\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n",
		}, [3]string{"parent", "unused", "deep"}},
		"composer": {map[string]string{
			"composer.json": `{"require": {"parent/parent": "1.0.0", "unused/unused": "1.0.0"}}`,
			"index.php":     "<?php\nuse Parent\\Client;\n",
			"composer.lock": `{"packages": [
{"name": "parent/parent", "version": "1.0.0", "require": {"deep/deep": "^1"}, "autoload": {"psr-4": {"Parent\\": "src/"}}},
{"name": "deep/deep", "version": "1.0.0", "autoload": {"psr-4": {"Deep\\": "src/"}}},
{"name": "unused/unused", "version": "1.0.0", "autoload": {"psr-4": {"Acme\\Unused\\": "src/"}}}], "packages-dev": []}`,
		}, [3]string{"parent/parent", "unused/unused", "deep/deep"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := importVerdicts(t, tc.files, lockdeps.Reader{})
			for i, want := range []judgment.ReachabilityState{judgment.Reachable, judgment.NotReachable, ""} {
				if got[tc.names[i]] != want {
					t.Errorf("%s is %q, want %q", tc.names[i], got[tc.names[i]], want)
				}
			}
		})
	}
}

// A verdict of an earlier scan does not outlive what supported it.
func TestALaterScanWithdrawsANegative(t *testing.T) {
	files := map[string]string{
		"pyproject.toml": "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"parent\", \"unused\"]\n",
		"app.py":         "import parent\n",
		"poetry.lock": "[[package]]\nname = \"parent\"\nversion = \"1.0\"\n\n[package.dependencies]\nlib = \"*\"\n\n" +
			"[[package]]\nname = \"lib\"\nversion = \"1.0\"\n\n[[package]]\nname = \"unused\"\nversion = \"1.0\"\n",
	}
	t.Run("finding remains after inventory loses its component", func(t *testing.T) {
		source := staticVuln{{Source: "static", AdvisoryID: "CVE-2026-0001", Component: "unused", Version: "1.0",
			PackagePURL: "pkg:pypi/unused@1.0", Severity: shared.SeverityHigh}}
		if got := scanImportVerdicts(t, files, lockdeps.Reader{}, source); got["unused"] != judgment.NotReachable {
			t.Fatalf("initial verdicts: %v", got)
		}
		missing := map[string]string{"poetry.lock": strings.Replace(files["poetry.lock"], "unused", "other", 1)}
		if got := scanImportVerdicts(t, files, lockdeps.Reader{}, source, missing); got["unused"] != "" {
			t.Errorf("stale verdicts: %v", got)
		}
	})
	dynamic := map[string]string{"app.py": "import parent\nimport importlib\nimportlib.import_module(name)\n"}
	usedByParent := map[string]string{"poetry.lock": strings.Replace(files["poetry.lock"], "lib = \"*\"\n", "lib = \"*\"\nunused = \"*\"\n", 1)}
	for name, tc := range map[string]struct {
		later []map[string]string
		want  judgment.ReachabilityState
	}{
		"one scan":          {nil, judgment.NotReachable},
		"the same again":    {[]map[string]string{nil, nil}, judgment.NotReachable},
		"dynamic import":    {[]map[string]string{dynamic}, ""},
		"used by a package": {[]map[string]string{usedByParent}, ""},
		"proven again":      {[]map[string]string{dynamic, dynamic, files}, judgment.NotReachable},
		"imported":          {[]map[string]string{{"app.py": "import parent, unused\n"}}, judgment.Reachable},
	} {
		t.Run(name, func(t *testing.T) {
			got := importVerdicts(t, files, lockdeps.Reader{}, tc.later...)
			if got["unused"] != tc.want || got["parent"] != judgment.Reachable {
				t.Errorf("unused is %q and parent is %q, want %q and %q", got["unused"], got["parent"], tc.want, judgment.Reachable)
			}
		})
	}
}

func TestSharedPythonImportPreservesBothPossibleOwners(t *testing.T) {
	files := map[string]string{
		"pyproject.toml": "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"serial\", \"pyserial\"]\n",
		"app.py":         "import serial\n",
		"poetry.lock": "[[package]]\nname = \"serial\"\nversion = \"1.0\"\n\n[package.dependencies]\ndeep = \"*\"\n\n" +
			"[[package]]\nname = \"deep\"\nversion = \"1.0\"\n\n[[package]]\nname = \"pyserial\"\nversion = \"1.0\"\n",
	}
	got := importVerdicts(t, files, lockdeps.Reader{})
	if got["pyserial"] != judgment.Reachable || got["serial"] != judgment.Reachable || got["deep"] != "" {
		t.Fatalf("ambiguous module with a transitive dependency: %v", got)
	}
}

// quiet is declared, and nothing names it.
func TestAPythonImportWithAnUnknownOwner(t *testing.T) {
	const quiet = judgment.NotReachable
	for name, tc := range map[string]struct {
		dist, file, source string
		more               string // another module of the project
		want, quiet        judgment.ReachabilityState
	}{
		"known name":                {"attrs", "app.py", "import attr\n", "", judgment.Reachable, quiet},
		"another known name":        {"GitPython", "app.py", "from git import Repo\n", "", judgment.Reachable, quiet},
		"unknown name":              {"odd-dist", "app.py", "import surprise\n", "", "", ""},
		"dynamic unknown name":      {"odd-dist", "app.py", "import importlib\nimportlib.import_module('surprise')\n", "", "", ""},
		"name without python":       {"python-surprise", "app.py", "import surprise\n", "", "", quiet},
		"shared namespace":          {"google-cloud-surprise", "app.py", "from google.cloud import surprise\n", "", "", quiet},
		"legacy module":             {"odd-dist", "app.py", "import urllib2\n", "", "", ""},
		"recent module":             {"odd-dist", "app.py", "import tomllib\n", "", "", ""},
		"case sensitive":            {"odd-dist", "app.py", "import OS\n", "", "", ""},
		"standard library":          {"odd-dist", "app.py", "import os, sys, json\nfrom __future__ import annotations\n", "", quiet, quiet},
		"namespace caller":          {"python-surprise", "app/main.py", "import surprise\n", "app/surprise.py", "", quiet},
		"module of the project":     {"odd-dist", "app.py", "import surprise\n", "surprise/__init__.py", quiet, quiet},
		"ancestor outside package":  {"python-surprise", "app/main.py", "import surprise\n", "surprise.py", "", quiet},
		"ancestor outside script":   {"python-surprise", "app/main.py", "import surprise\n", "surprise.py", "", quiet},
		"unconfigured src":          {"odd-dist", "main.py", "import surprise\n", "src/surprise/__init__.py", "", ""},
		"module elsewhere":          {"odd-dist", "svc/app.py", "import surprise\n", "tools/surprise.py", "", ""},
		"same name in the package":  {"odd-dist", "app/main.py", "import surprise\n", "app/surprise.py", "", ""},
		"example in a docstring":    {"odd-dist", "app.py", "\"\"\"\nimport surprise\n\"\"\"\nimport os\n", "", quiet, quiet},
		"undeclared and well known": {"odd-dist", "app.py", "import tomli\n", "", "", ""},
		"sibling lock":              {"odd-dist", "app.py", "import sibling\n", "", "", ""},
		"locked":                    {"odd-dist", "app.py", "import lib\n", "", "", ""},
		"known name, other owner":   {"odd-dist", "app.py", "import cv2\n", "", "", ""},
		"variant of a known owner":  {"opencv-contrib-python-headless", "app.py", "import cv2\n", "", judgment.Reachable, quiet},
		"part of the old library":   {"setuptools", "app.py", "from distutils.util import strtobool\n", "", "", ""},
		"directory of the name":     {"odd-dist", "surprise/train.py", "from surprise import SVD\n", "", "", ""},
		"lazy import":               {"odd-dist", "app.py", "lazy import surprise\n", "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			lock := ""
			for _, dist := range []string{tc.dist, "quiet"} {
				lock += "[[package]]\nname = \"" + dist + "\"\nversion = \"1.0\"\n\n[package.dependencies]\nlib = \"*\"\n\n"
			}
			files := map[string]string{
				"pyproject.toml": "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"" + tc.dist + "\", \"quiet\"]\n",
				"poetry.lock":    lock + "[[package]]\nname = \"lib\"\nversion = \"1.0\"\n",
				tc.file:          tc.source,
			}
			if tc.more != "" {
				files[tc.more] = ""
			}
			if name == "sibling lock" {
				files["other/poetry.lock"] = "[[package]]\nname = \"sibling\"\nversion = \"1.0\"\n"
			}
			if name == "same name in the package" || name == "ancestor outside package" {
				files["app/__init__.py"] = ""
			}
			got := importVerdicts(t, files, lockdeps.Reader{})
			var verdict judgment.ReachabilityState
			for dist, state := range got {
				if strings.EqualFold(dist, tc.dist) {
					verdict = state
				}
			}
			if verdict != tc.want || got["quiet"] != tc.quiet {
				t.Errorf("%s is %q and quiet is %q, want %q and %q", tc.dist, verdict, got["quiet"], tc.want, tc.quiet)
			}
		})
	}
}

func TestSymbolSubjectsRejectDifferentKnownEcosystem(t *testing.T) {
	doc := &sbom.SBOM{}
	for _, eco := range []string{"pypi", "npm", "cargo", "composer", "gem"} {
		doc.Components = append(doc.Components, sbom.Component{Name: "shared", Version: "1", PURL: "pkg:" + eco + "/shared@1"})
	}
	builders := map[string]func([]finding.Finding, []vulnerability.Vulnerability, *sbom.SBOM) []ports.ReachabilitySubject{
		"pypi":  pySymbolReachabilitySubjects,
		"npm":   jsSymbolReachabilitySubjects,
		"cargo": rustSymbolReachabilitySubjects,
		"composer": func(f []finding.Finding, v []vulnerability.Vulnerability, d *sbom.SBOM) []ports.ReachabilitySubject {
			return sourceSymbolReachabilitySubjects(f, v, d, "pkg:composer/")
		},
		"gem": func(f []finding.Finding, v []vulnerability.Vulnerability, d *sbom.SBOM) []ports.ReachabilitySubject {
			return sourceSymbolReachabilitySubjects(f, v, d, "pkg:gem/")
		},
	}
	for eco, builder := range builders {
		for _, actual := range []string{"pypi", "npm", "cargo", "composer", "gem"} {
			if actual == eco {
				continue
			}
			v := vulnerability.Vulnerability{ID: "test", Component: "shared", Version: "1", PackagePURL: "pkg:" + actual + "/shared@1", AffectedSymbols: []string{"shared.run"}}
			f := finding.Finding{ID: "finding", DedupKey: vulnDedupKey(v)}
			if got := builder([]finding.Finding{f}, []vulnerability.Vulnerability{v}, doc); len(got) != 0 {
				t.Errorf("%s symbol builder accepted %s vulnerability: %v", eco, actual, got)
			}
		}
	}
}

func TestMissingExactComponentCannotGiveNegative(t *testing.T) {
	v := vulnerability.Vulnerability{ID: "test", Component: "unused", Version: "1", PackagePURL: "pkg:pypi/unused@1?source=other"}
	f := finding.Finding{ID: "finding", DedupKey: vulnDedupKey(v)}
	purl := "pkg:pypi/unused@1"
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: "unused", Version: "1", PURL: purl}}, Dependencies: []sbom.Dependency{{Ref: "root", ProjectRoot: true, DependsOn: []string{purl}}}}
	use := (&Service{packageDependents: completeDependents{}, packageMentions: fixedMentions{complete: true}}).packageUseIn(t.Context(), "", []finding.Finding{f}, []vulnerability.Vulnerability{v}, doc)
	if !use.mark([]ports.ReachabilitySubject{{FindingID: f.ID}})[0].UsedByPackages {
		t.Fatal("missing exact component allowed a negative verdict")
	}
}

type cargoProjectDependents struct{ local map[[2]string]bool }

func (r cargoProjectDependents) Dependents(context.Context, string, string, *int64) (ports.DependentPackages, error) {
	return ports.DependentPackages{Normalize: func(s string) string { return s }, Complete: true, LocalCrates: r.local,
		Locked: map[string]bool{"app@1": true, "app@2": true, "unused@1": true}}, nil
}

func TestOnlyProvenCargoProjectEdgesAreIgnored(t *testing.T) {
	v := vulnerability.Vulnerability{ID: "test", Component: "unused", Version: "1", PackagePURL: "pkg:cargo/unused@1"}
	f := finding.Finding{ID: "finding", DedupKey: vulnDedupKey(v)}
	for _, tc := range []struct {
		name, version string
		local         map[[2]string]bool
		used          bool
	}{
		{"local package", "1", map[[2]string]bool{{"app", "1"}: true}, false},
		{"other version", "2", map[[2]string]bool{{"app", "1"}: true}, true},
		{"ambiguous identity", "1", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := "pkg:cargo/app@" + tc.version
			doc := &sbom.SBOM{Components: []sbom.Component{{Name: "app", Version: tc.version, PURL: parent}, {Name: "unused", Version: "1", PURL: v.PackagePURL}}, Dependencies: []sbom.Dependency{{Ref: parent, DependsOn: []string{v.PackagePURL}}}}
			use := (&Service{packageDependents: cargoProjectDependents{tc.local}}).packageUseIn(t.Context(), "", []finding.Finding{f}, []vulnerability.Vulnerability{v}, doc)
			if got := use.mark([]ports.ReachabilitySubject{{FindingID: f.ID}})[0].UsedByPackages; got != tc.used {
				t.Fatalf("used = %v, want %v", got, tc.used)
			}
		})
	}
}

type fixedMentions struct {
	mentioned map[string]bool
	complete  bool
	err       error
}

func (f fixedMentions) Mentioned(context.Context, string, map[string][]string) (map[string]bool, bool, error) {
	return f.mentioned, f.complete, f.err
}

// Only a complete search that finds nothing leaves a package unused.
func TestMentionedPackages(t *testing.T) {
	named := map[string][]string{"pkg:pypi/a@1": {"a"}, "pkg:pypi/b@1": {"b"}, "pkg:pypi/c@1": {"c", ""}}
	all := map[string]bool{"pkg:pypi/a@1": true, "pkg:pypi/b@1": true, "pkg:pypi/c@1": true}
	for name, tc := range map[string]struct {
		mentions ports.PackageMentions
		want     map[string]bool
	}{
		"complete":   {fixedMentions{map[string]bool{"pkg:pypi/a@1": true}, true, nil}, map[string]bool{"pkg:pypi/a@1": true, "pkg:pypi/c@1": true}},
		"incomplete": {fixedMentions{nil, false, nil}, all},
		"failed":     {fixedMentions{nil, true, errors.New("no such directory")}, all},
		"no search":  {nil, all},
	} {
		used := (&Service{packageMentions: tc.mentions}).mentionedPackages(t.Context(), "", named)
		if !maps.Equal(used, tc.want) {
			t.Errorf("%s: used = %v, want %v", name, used, tc.want)
		}
	}
	// Two ecosystems have a package of the same name, and the advisory does not say which one it is about.
	v := vulnerability.Vulnerability{ID: "test", Component: "tool", Version: "1"}
	f := finding.Finding{ID: "finding", DedupKey: vulnDedupKey(v)}
	npm, pypi := "pkg:npm/tool@1", "pkg:pypi/tool@1"
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: "tool", Version: "1", PURL: npm}, {Name: "tool", Version: "1", PURL: pypi}},
		Dependencies: []sbom.Dependency{{Ref: "root", ProjectRoot: true, DependsOn: []string{npm, pypi}}}}
	for _, mentioned := range []string{npm, pypi, ""} {
		s := &Service{packageDependents: toolDependents{}, packageMentions: fixedMentions{map[string]bool{mentioned: true}, true, nil}}
		use := s.packageUseIn(t.Context(), "", []finding.Finding{f}, []vulnerability.Vulnerability{v}, doc)
		if got := use.mark([]ports.ReachabilitySubject{{FindingID: f.ID}})[0].UsedByPackages; got != (mentioned != "") {
			t.Errorf("mentioned %q: used = %v", mentioned, got)
		}
	}
}

type toolDependents struct{}

func (toolDependents) Dependents(context.Context, string, string, *int64) (ports.DependentPackages, error) {
	return ports.DependentPackages{Normalize: func(s string) string { return s }, Complete: true, Locked: map[string]bool{"tool@1": true}}, nil
}

// The name of the project in its own lock file explains no import.
func TestAProjectWithTheNameOfAModule(t *testing.T) {
	for _, name := range []string{"surprise", "svc"} {
		entry := func(name, rest string) string {
			return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0\"\n" + rest + "\n"
		}
		const registry = "source = { registry = \"https://pypi.org/simple\" }\n"
		got := importVerdicts(t, map[string]string{
			"pyproject.toml": "[project]\nname = \"" + name + "\"\nversion = \"1.0\"\ndependencies = [\"scikit-odd\", \"quiet\"]\n",
			"uv.lock": "version = 1\n\n" + entry(name, "source = { virtual = \".\" }\ndependencies = [\n    { name = \"scikit-odd\" },\n    { name = \"quiet\" },\n]\n") +
				entry("scikit-odd", registry+"dependencies = [\n    { name = \"lib\" },\n]\n") + entry("quiet", registry) + entry("lib", registry),
			"main.py": "import surprise\n",
		}, lockdeps.Reader{})
		if got["scikit-odd"] != "" || got["quiet"] != "" {
			t.Errorf("project %s: verdicts = %v, want none", name, got)
		}
	}
}

// Source can use a package under a name that differs from its own. The control package quiet is never used.
func TestAPackageWithAnotherNameInSource(t *testing.T) {
	const quiet = judgment.NotReachable
	php := func(name, autoload, source string) map[string]string {
		entry := func(name, autoload string) string {
			return `{"name": "` + name + `", "version": "1.0.0", "require": {"acme/lib": "^1"}, "autoload": ` + autoload + `}`
		}
		return map[string]string{
			"composer.json": `{"require": {"` + name + `": "1.0.0", "acme/quiet": "1.0.0", "acme/lib": "1.0.0"}}`,
			"composer.lock": `{"packages": [` + entry(name, autoload) + `, ` + entry("acme/quiet", `{"psr-4": {"Quiet\\": "src/"}}`) + `,
{"name": "acme/lib", "version": "1.0.0", "autoload": {"psr-4": {"Lib\\": "src/"}}}], "packages-dev": []}`,
			"index.php": "<?php\n" + source,
		}
	}
	rust := func(name, source string) map[string]string {
		entry := func(name, rest string) string {
			return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n" + rest + "\n"
		}
		return map[string]string{
			"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n" + name + " = \"1\"\nquiet = \"1\"\nlib = \"1\"\n",
			"src/main.rs": source,
			"Cargo.lock": "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"lib\",\n \"" + name + "\",\n \"quiet\",\n]\n\n" +
				entry("lib", "") + entry(name, "dependencies = [\n \"lib\",\n]\n") + entry("quiet", "dependencies = [\n \"lib\",\n]\n"),
		}
	}
	const dotenv = `{"psr-4": {"Dotenv\\": "src/"}}`
	for name, tc := range map[string]struct {
		files       map[string]string
		pkg         string
		want, quiet judgment.ReachabilityState
		more        string // another file, as name:content
	}{
		"PHP namespace":          {php("vlucas/phpdotenv", dotenv, "use Dotenv\\Dotenv;\n"), "vlucas/phpdotenv", "", quiet, ""},
		"PHP namespace alias":    {php("vlucas/phpdotenv", dotenv, "namespace Demo;\nuse Other\\Thing;\nuse Dotenv as Env;\nnew Env\\Factory();\n"), "vlucas/phpdotenv", "", quiet, ""},
		"PHP mixed files":        {php("vlucas/phpdotenv", `{"files":["bootstrap.php"],"psr-4":{"Other\\":"src/"}}`, "use Some\\Thing;\n"), "vlucas/phpdotenv", "", quiet, ""},
		"PHP without use":        {php("vlucas/phpdotenv", dotenv, "use Other\\Thing;\n$env = Dotenv\\Dotenv::createImmutable(__DIR__);\n"), "vlucas/phpdotenv", "", quiet, ""},
		"PHP class in a string":  {php("vlucas/phpdotenv", dotenv, "use Other\\Thing;\n$class = 'Dotenv\\\\Dotenv';\n"), "vlucas/phpdotenv", "", quiet, ""},
		"PHP list of names":      {php("vlucas/phpdotenv", dotenv, "use Other\\Thing, Dotenv\\Dotenv;\n"), "vlucas/phpdotenv", "", quiet, ""},
		"PHP name in YAML":       {php("vlucas/phpdotenv", dotenv, "use Other\\Thing;\n"), "vlucas/phpdotenv", "", quiet, "config/services.yaml:services:\n  Dotenv\\Dotenv: ~\n"},
		"PHP script":             {php("vlucas/phpdotenv", dotenv, "use Other\\Thing;\n"), "vlucas/phpdotenv", "", quiet, "bin/console:#!/usr/bin/env php\n<?php\nuse Dotenv\\Dotenv;\n"},
		"PHP class map":          {php("tecnickcom/tcpdf", `{"classmap": ["tcpdf.php"]}`, "use Other\\Thing;\n$pdf = new TCPDF();\n"), "tecnickcom/tcpdf", "", quiet, ""},
		"unused PHP package":     {php("vlucas/phpdotenv", dotenv, "use Other\\Thing;\n"), "vlucas/phpdotenv", quiet, quiet, ""},
		"prelude package key":    {rust("Vec", "use Vec::item;\nfn main() { item(); Vec::new().push(1u8); }\n"), "vec", "", "", ""},
		"case-sensitive prelude": {rust("vec", "use vec::item;\nfn main() { Vec::new().push(1u8); }\n"), "vec", judgment.Reachable, "", ""},
		"ambiguous prelude":      {rust("md-5", "use lib::helper;\nfn main() { Vec::new().push(1u8); }\n"), "md-5", "", "", ""},
		"explicit standard type": {rust("md-5", "use lib::helper;\nuse std::vec::Vec; fn main() { Vec::new().push(1u8); }\n"), "md-5", quiet, quiet, ""},
		"uppercase after glob":   {rust("md-5", "use lib::helper;\nuse std::io::*;\nfn main() { MD5::compute(b); }\n"), "md-5", "", "", ""},
		"capital expression":     {rust("md-5", "use lib::helper;\nfn main() { MD5::Md5::new(); }\n"), "md-5", "", "", ""},
		"capital attribute":      {rust("md-5", "use lib::helper;\n#[serde(with = \"MD5::serde\")] struct A;\n"), "md-5", "", "", ""},
		"capital library":        {rust("md-5", "use MD5::Md5;\nfn main() {}\n"), "md-5", "", "", ""},
		"type arguments":         {rust("md-5", "use std::env;\nfn main() { env::args().collect::<Vec<_>>(); }\n"), "md-5", quiet, quiet, ""},
		"library of a crate":     {rust("md-5", "use md5::Md5;\nfn main() {}\n"), "md-5", "", "", ""},
		"crate with a capital":   {rust("IOKit-sys", "extern crate IOKit_sys;\nmod util;\nfn main() { IOKit_sys::a(); }\n"), "IOKit-sys", judgment.Reachable, quiet, ""},
		"another library":        {rust("rust-ini", "fn main() { ini::Ini::load_from_file(\"a\"); }\n"), "rust-ini", "", "", ""},
		"unused crate":           {rust("md-5", "use lib::helper;\nmod util;\nfn main() { util::run(); }\n"), "md-5", quiet, quiet, ""},
		"crate of its own name":  {rust("md-5", "use md_5::Md5;\nfn main() {}\n"), "md-5", judgment.Reachable, quiet, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if file, body, ok := strings.Cut(tc.more, ":"); ok {
				tc.files[file] = body
			}
			got := importVerdicts(t, tc.files, lockdeps.Reader{})
			control := got["quiet"]
			if tc.files["composer.json"] != "" {
				control = got["acme/quiet"]
			}
			if got[tc.pkg] != tc.want || control != tc.quiet {
				t.Errorf("%s is %q and quiet is %q, want %q and %q", tc.pkg, got[tc.pkg], control, tc.want, tc.quiet)
			}
		})
	}
}
