package sca

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
type everyComponent struct{}

func (everyComponent) Name() string { return "every-component" }

func (everyComponent) Scan(_ context.Context, doc *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	var out []vulnerability.RawFinding
	for i, c := range doc.Components {
		if c.Name == "app" {
			continue
		}
		out = append(out, vulnerability.RawFinding{
			Source: "every-component", AdvisoryID: fmt.Sprintf("CVE-2026-%04d", i), Component: c.Name, Version: c.Version,
			PackagePURL: c.PURL, Severity: shared.SeverityHigh,
		})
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

// importVerdicts scans files with the production provers, and returns the verdict of each package.
func importVerdicts(t *testing.T, files map[string]string, dependents ports.PackageDependents) map[string]judgment.ReachabilityState {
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
	registry, err := ownsbom.DefaultRegistry()
	must(err)
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil,
		ports.Provenance{}, clock, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: dir}, &fakeDetector{}, registry, []ports.DetectionSource{everyComponent{}}, nil, fakeLic{}, nil,
	)
	if dependents != nil {
		svc.SetPackageDependents(dependents)
	}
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
			check := func(step string, dependents ports.PackageDependents, want ...judgment.ReachabilityState) {
				t.Helper()
				got := importVerdicts(t, tc.files, dependents)
				for i, name := range tc.names {
					if got[name] != want[i] {
						t.Errorf("%s: %s is %q, want %q", step, name, got[name], want[i])
					}
				}
			}
			check("with the lock file", lockdeps.Reader{}, judgment.Reachable, "", judgment.NotReachable)
			check("without a reader", nil, judgment.Reachable, "", "")
			check("with a failing reader", failingDependents{}, judgment.Reachable, "", "")
			tc.files[tc.source] = tc.imports
			check("with an import of child", lockdeps.Reader{}, judgment.Reachable, judgment.Reachable, judgment.NotReachable)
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
