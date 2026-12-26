package sca

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/lockdeps"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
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

func (failingDependents) Dependents(context.Context, string, string) (ports.DependentPackages, error) {
	return ports.DependentPackages{}, errors.New("unreadable")
}

// dependentsService returns a service that scans files.
func dependentsService(t *testing.T, files map[string]string, dependents ports.PackageDependents, source ports.DetectionSource) *Service {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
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
	return svc
}

// importVerdicts scans files with the production provers, and returns the verdict of each package.
func importVerdicts(t *testing.T, files map[string]string, dependents ports.PackageDependents) map[string]judgment.ReachabilityState {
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
	svc := dependentsService(t, files, dependents, everyComponent{})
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
	javascript, err := jsreach.NewRecorder(jsimports.New(), jsresolve.NewResolver(), judgments, dependentsAudit{}, clock)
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
	scan, err := svc.ScanWithOptions(t.Context(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeVulnerabilities})
	must(err)
	packages := map[shared.ID]string{}
	for _, f := range scan.Findings {
		for _, v := range scan.Vulnerabilities {
			if vulnDedupKey(v) == f.DedupKey {
				packages[f.ID] = v.Component
			}
		}
	}
	recorded, err := store.ListByEngagement(t.Context(), "e1")
	must(err)
	verdicts := map[string]judgment.ReachabilityState{}
	for _, j := range recorded {
		if claim, ok := j.Claim.(judgment.ReachabilityClaim); ok {
			verdicts[packages[j.SubjectID]] = claim.Reachable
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
			"poetry.lock": "[[package]]\nname = \"parent\"\nversion = \"1.0\"\n\n[package.dependencies]\nchild = \"*\"\n\n" +
				"[[package]]\nname = \"child\"\nversion = \"1.0\"\n\n[[package]]\nname = \"unused\"\nversion = \"1.0\"\n",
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
			if name == "yarn classic" {
				unused = "" // the file does not say which peers a package has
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
			everyComponent{}, func(s *Service, r *subjectRecorder) { s.SetPyReachability(r) }, []string{"child"}},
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
