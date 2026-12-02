package jsresolve

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/jsresolution"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// The project behind aliasRealProjects: a root and two workspaces.
//
//	root       ms 2.0.0, debug 4.3.4 (which brings its own ms 2.1.2), @types/ms 0.7.34
//	@repo/lib  ms 2.0.0, "msalias": "npm:ms@2.1.3" (npm project only: also "tsms": "npm:@types/ms@2.1.0")
//	@repo/app  ms 2.1.3, @types/ms 2.1.0
//
// So @repo/lib installs the package ms twice, 2.0.0 under its own name and 2.1.3 under the alias, and
// `import "msalias"` must not be answered with the version of `import "ms"`.

const (
	aliasLibImporter = "packages/lib/src/index.ts"
	aliasAppImporter = "packages/app/src/index.ts"
)

func aliasProjectDir(t *testing.T, project aliasRealProject) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range project.manifests {
		writeFile(t, r2bJoin(root, name), content)
	}
	writeFile(t, r2bJoin(root, project.lockfile), project.lock)
	return root
}

// aliasStaticSBOM lists every version the project installs, as a list written by hand.
func aliasStaticSBOM() *sbom.SBOM {
	return docWith(
		"pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.2", "pkg:npm/ms@2.1.3",
		"pkg:npm/%40types/ms@0.7.34", "pkg:npm/%40types/ms@2.1.0",
		"pkg:npm/debug@4.3.4",
	)
}

// aliasOwnedSBOM is the SBOM the repository's own parser emits for the same lockfile.
func aliasOwnedSBOM(t *testing.T, tool, root string, project aliasRealProject) *sbom.SBOM {
	t.Helper()
	var parser interface {
		Parse(context.Context, ownsbom.ParseInput) ([]sbom.Component, []sbom.Dependency, error)
	}
	switch tool {
	case "npm":
		parser = ownsbom.NPM{}
	case "pnpm8", "pnpm9":
		parser = ownsbom.Pnpm{}
	case "yarn":
		parser = ownsbom.Yarn{}
	default:
		t.Fatalf("no owned parser for %s", tool)
	}
	path := r2bJoin(root, project.lockfile)
	components, _, err := parser.Parse(context.Background(), ownsbom.ParseInput{Dir: root, Root: root, Path: path, Content: []byte(project.lock)})
	if err != nil {
		t.Fatalf("owned %s parser: %v", tool, err)
	}
	return &sbom.SBOM{Components: components}
}

func aliasResolve(t *testing.T, root, importer, specifier string, doc *sbom.SBOM) jsresolution.ImportResolution {
	t.Helper()
	result, err := NewResolver().Resolve(context.Background(), root, graphFrom(importer, specifier), doc)
	if err != nil {
		t.Fatalf("resolve %s from %s: %v", specifier, importer, err)
	}
	return resolutionsBySpecifier(result.Imports)[specifier]
}

func aliasWantComponent(t *testing.T, got jsresolution.ImportResolution, name, version string) {
	t.Helper()
	if got.Status != jsresolution.StatusComponent || got.Package.Name != name || got.Package.Version != version {
		t.Fatalf("%s: status %q package %s@%s (candidates %+v), want the component %s@%s",
			got.Specifier, got.Status, got.Package.Name, got.Package.Version, got.Candidates, name, version)
	}
}

// aliasWantAmbiguous requires that no version was selected AND that the plain copy was not chosen for it.
func aliasWantAmbiguous(t *testing.T, got jsresolution.ImportResolution, notVersion string) {
	t.Helper()
	if got.Status == jsresolution.StatusComponent && got.Package.Version == notVersion {
		t.Fatalf("%s resolved to %s@%s, the version of the importer's own copy, which the lockfile does not record for the alias",
			got.Specifier, got.Package.Name, got.Package.Version)
	}
	if got.Status != jsresolution.StatusAmbiguous {
		t.Fatalf("%s: status %q package %s@%s, want ambiguous because the lockfile gives no version for this alias",
			got.Specifier, got.Status, got.Package.Name, got.Package.Version)
	}
}

// With npm's own lockfile the alias key carries the package it installs and its version, and the import is
// resolved to that version, not to the importer's separate copy installed under the package's own name.
func TestAliasedImportTakesTheVersionItsOwnNPMLockEntryRecords(t *testing.T) {
	t.Parallel()

	project := aliasRealProjects["npm"]
	root := aliasProjectDir(t, project)
	for _, test := range []struct {
		name string
		doc  *sbom.SBOM
	}{
		{"an SBOM written by hand", aliasStaticSBOM()},
		{"the SBOM the owned npm parser emits", aliasOwnedSBOM(t, "npm", root, project)},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			aliasWantComponent(t, aliasResolve(t, root, aliasLibImporter, "msalias", test.doc), "ms", "2.1.3")
			aliasWantComponent(t, aliasResolve(t, root, aliasLibImporter, "tsms", test.doc), "@types/ms", "2.1.0")
			// The importer's own copy and the other workspaces are not disturbed.
			aliasWantComponent(t, aliasResolve(t, root, aliasLibImporter, "ms", test.doc), "ms", "2.0.0")
			aliasWantComponent(t, aliasResolve(t, root, aliasAppImporter, "ms", test.doc), "ms", "2.1.3")
			aliasWantComponent(t, aliasResolve(t, root, "src/index.ts", "ms", test.doc), "ms", "2.0.0")
		})
	}
}

// pnpm and Yarn write an alias in a form this resolver does not read as evidence. Before the fix the import of
// the alias took the version of the importer's own copy (2.0.0) without any signal; now it stays ambiguous.
func TestAliasedImportIsAmbiguousWhereTheLockfileGivesNoAliasEvidence(t *testing.T) {
	t.Parallel()

	for _, tool := range []string{"pnpm8", "pnpm9", "yarn"} {
		tool := tool
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			project := aliasRealProjects[tool]
			root := aliasProjectDir(t, project)
			for name, doc := range map[string]*sbom.SBOM{
				"an SBOM written by hand":         aliasStaticSBOM(),
				"the SBOM the owned parser emits": aliasOwnedSBOM(t, tool, root, project),
			} {
				t.Run(name, func(t *testing.T) {
					got := aliasResolve(t, root, aliasLibImporter, "msalias", doc)
					aliasWantAmbiguous(t, got, "2.0.0")
					if len(got.Candidates) < 2 {
						t.Fatalf("msalias: %d candidates, want every version of ms the SBOM lists", len(got.Candidates))
					}
				})
			}
		})
	}

	// The dependency installed under the package's own name keeps its selection where the lockfile is read.
	for _, tool := range []string{"pnpm8", "yarn"} {
		tool := tool
		t.Run(tool+" keeps the plain copy", func(t *testing.T) {
			t.Parallel()
			root := aliasProjectDir(t, aliasRealProjects[tool])
			aliasWantComponent(t, aliasResolve(t, root, aliasLibImporter, "ms", aliasStaticSBOM()), "ms", "2.0.0")
			aliasWantComponent(t, aliasResolve(t, root, aliasAppImporter, "ms", aliasStaticSBOM()), "ms", "2.1.3")
		})
	}
}

// mutateNPMLock applies edit to the decoded `packages` map of the real npm lockfile and writes it back.
func mutateNPMLock(t *testing.T, edit func(packages map[string]map[string]any)) string {
	t.Helper()
	project := aliasRealProjects["npm"]
	var lock struct {
		Name            string                    `json:"name,omitempty"`
		Version         string                    `json:"version,omitempty"`
		LockfileVersion int                       `json:"lockfileVersion"`
		Requires        bool                      `json:"requires,omitempty"`
		Packages        map[string]map[string]any `json:"packages"`
	}
	if err := json.Unmarshal([]byte(project.lock), &lock); err != nil {
		t.Fatalf("decode the npm fixture: %v", err)
	}
	edit(lock.Packages)
	data, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	root := aliasProjectDir(t, project)
	writeFile(t, r2bJoin(root, project.lockfile), string(data))
	return root
}

// Hand-edited copies of the real npm lockfile, for states npm does not write by itself: a lockfile that
// disagrees with the manifest. In each of them the importer's alias has no trustworthy record, so the import
// is ambiguous and never the version of the importer's own `ms`.
func TestAliasedImportWithoutATrustworthyNPMRecordIsAmbiguous(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		edit func(packages map[string]map[string]any)
	}{
		{"the entry installs another package than the declaration names", func(p map[string]map[string]any) {
			requireNPMEntry(t, p, "node_modules/msalias")["name"] = "mss"
		}},
		{"the entry is missing", func(p map[string]map[string]any) {
			requireNPMEntry(t, p, "node_modules/msalias")
			delete(p, "node_modules/msalias")
		}},
		{"the entry has no resolved version", func(p map[string]map[string]any) {
			requireNPMEntry(t, p, "node_modules/msalias")["version"] = "latest"
		}},
		{"only an outer importer records the alias", func(p map[string]map[string]any) {
			// packages/lib no longer lists the alias, while the root does and installs a DIFFERENT version of ms
			// under the same key. The root's key is not the importer's alias, even though it is spelled the same.
			lib := requireNPMEntry(t, p, "packages/lib")
			dependencies, _ := lib["dependencies"].(map[string]any)
			delete(dependencies, "msalias")
			root := requireNPMEntry(t, p, "")
			rootDependencies, _ := root["dependencies"].(map[string]any)
			rootDependencies["msalias"] = "npm:ms@2.0.0"
			alias := requireNPMEntry(t, p, "node_modules/msalias")
			alias["version"] = "2.0.0"
		}},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			root := mutateNPMLock(t, test.edit)
			got := aliasResolve(t, root, aliasLibImporter, "msalias", aliasStaticSBOM())
			aliasWantAmbiguous(t, got, "2.0.0")
		})
	}
}

// npm writes a "name" on an entry whose folder differs from the package name. One that equals its own key says
// nothing about an alias, and the dependency stays an ordinary one.
func TestNPMEntryWhoseNameEqualsItsKeyIsNotAnAlias(t *testing.T) {
	t.Parallel()

	root := mutateNPMLock(t, func(p map[string]map[string]any) {
		requireNPMEntry(t, p, "node_modules/ms")["name"] = "ms"
	})
	aliasWantComponent(t, aliasResolve(t, root, aliasLibImporter, "ms", aliasStaticSBOM()), "ms", "2.0.0")
	aliasWantComponent(t, aliasResolve(t, root, aliasLibImporter, "msalias", aliasStaticSBOM()), "ms", "2.1.3")
}

// A lockfile that installs the key "ms" as another package, while the manifest declares the registry package
// ms, is inconsistent. The import is then ambiguous: it is neither the version recorded for that other
// package (a version that happens to exist for ms too) nor the version an outer importer resolves for ms.
func TestPlainImportOfAKeyTheImporterInstallsAsAnotherPackageIsAmbiguous(t *testing.T) {
	t.Parallel()

	root := mutateNPMLock(t, func(p map[string]map[string]any) {
		requireNPMEntry(t, p, "node_modules/ms")
		p["packages/lib/node_modules/ms"] = map[string]any{"name": "other", "version": "2.1.3"}
	})
	got := aliasResolve(t, root, aliasLibImporter, "ms", aliasStaticSBOM())
	aliasWantAmbiguous(t, got, "2.0.0")
	// Another importer is not affected.
	aliasWantComponent(t, aliasResolve(t, root, "src/index.ts", "ms", aliasStaticSBOM()), "ms", "2.0.0")
}

// The declaration's target is normalised, so the lockfile's spelling is compared in the same form.
func TestNPMAliasTargetIsComparedByNormalisedName(t *testing.T) {
	t.Parallel()

	root := mutateNPMLock(t, func(p map[string]map[string]any) {
		requireNPMEntry(t, p, "node_modules/msalias")["name"] = "MS"
	})
	aliasWantComponent(t, aliasResolve(t, root, aliasLibImporter, "msalias", aliasStaticSBOM()), "ms", "2.1.3")
}

func requireNPMEntry(t *testing.T, packages map[string]map[string]any, key string) map[string]any {
	t.Helper()
	entry, ok := packages[key]
	if !ok {
		t.Fatalf("the npm fixture has no %q entry, so this case would test nothing", key)
	}
	return entry
}

// An alias is not a version of a package spelled like the key, so it must not enter the map that answers
// "which version of package P does this importer resolve?".
func TestNPMReaderKeepsAnAliasOutOfThePackageVersions(t *testing.T) {
	t.Parallel()

	out := &importerResolutions{
		byImporter: map[string]map[string]string{},
		aliased:    map[string]map[string]jsresolution.PackageIdentity{},
	}
	if !parseNPMImporters([]byte(aliasRealProjects["npm"].lock), out) {
		t.Fatal("the real npm lockfile was not read")
	}
	lib := out.byImporter["packages/lib"]
	if _, leaked := lib["msalias"]; leaked {
		t.Errorf("byImporter[packages/lib] has the alias key: %v", lib)
	}
	if lib["ms"] != "2.0.0" {
		t.Errorf("byImporter[packages/lib][ms] = %q, want 2.0.0", lib["ms"])
	}
	want := map[string]jsresolution.PackageIdentity{
		"msalias": {Name: "ms", Version: "2.1.3"},
		"tsms":    {Name: "@types/ms", Version: "2.1.0"},
	}
	for key, identity := range want {
		if got := out.aliased["packages/lib"][key]; got != identity {
			t.Errorf("aliased[packages/lib][%s] = %+v, want %+v", key, got, identity)
		}
	}
	if len(out.aliased["packages/lib"]) != len(want) {
		t.Errorf("aliased[packages/lib] = %+v, want only %v", out.aliased["packages/lib"], want)
	}
}

// A lockfile whose only dependency is an alias still has to be read.
func TestNPMLockWithOnlyAnAliasIsStillRead(t *testing.T) {
	t.Parallel()

	const lock = `{
  "name": "solo", "lockfileVersion": 3,
  "packages": {
    "": {"name": "solo", "dependencies": {"msalias": "npm:ms@2.1.3"}},
    "node_modules/msalias": {"name": "ms", "version": "2.1.3"}
  }
}`
	// The alias map is not initialised here: recording an alias must not need the caller to have done it.
	out := &importerResolutions{byImporter: map[string]map[string]string{}}
	if !parseNPMImporters([]byte(lock), out) {
		t.Fatal("a lockfile with only an aliased dependency was reported as not interpretable")
	}
	if got := out.aliased["."]["msalias"]; got != (jsresolution.PackageIdentity{Name: "ms", Version: "2.1.3"}) {
		t.Fatalf("aliased[.][msalias] = %+v", got)
	}
	if strings.Contains(strings.Join(mapKeys(out.byImporter["."]), ","), "msalias") {
		t.Fatalf("the alias key entered byImporter: %v", out.byImporter["."])
	}
}

// An alias entry whose version is not a resolved one is no evidence and is not recorded.
func TestNPMAliasWithoutAResolvedVersionIsNotRecorded(t *testing.T) {
	t.Parallel()

	const lock = `{
  "name": "solo", "lockfileVersion": 3,
  "packages": {
    "": {"name": "solo", "dependencies": {"ms": "2.0.0", "msalias": "npm:ms@latest"}},
    "node_modules/ms": {"version": "2.0.0"},
    "node_modules/msalias": {"name": "ms", "version": "latest"}
  }
}`
	out := &importerResolutions{
		byImporter: map[string]map[string]string{},
		aliased:    map[string]map[string]jsresolution.PackageIdentity{},
	}
	if !parseNPMImporters([]byte(lock), out) {
		t.Fatal("the lockfile was not read")
	}
	if len(out.aliased) != 0 {
		t.Fatalf("an alias with the version %q was recorded: %+v", "latest", out.aliased)
	}
	if out.byImporter["."]["ms"] != "2.0.0" {
		t.Fatalf("the ordinary dependency was not read: %v", out.byImporter["."])
	}
}

func mapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
