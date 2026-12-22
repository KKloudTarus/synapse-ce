package ownsbom

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// pnpmToolingDocument locks pnpm, a config dependency and three versions that pnpmDocumentProjects can also
// use: as a direct dependency, with two peer snapshots, or with no path from an importer.
const pnpmToolingDocument = `---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies:
      config-kit: {specifier: 1.0.0, version: 1.0.0}
    packageManagerDependencies:
      pnpm: {specifier: 12.30.1, version: 12.30.1}
packages:
  config-kit@1.0.0: {}
  dev-kit@1.0.0: {}
  first-kit@1.0.0: {}
  orphan-kit@1.0.0: {}
  pnpm@12.30.1: {}
snapshots:
  config-kit@1.0.0: {}
  dev-kit@1.0.0: {}
  first-kit@1.0.0: {}
  orphan-kit@1.0.0: {}
  pnpm@12.30.1:
    dependencies: {first-kit: 1.0.0}
`

var pnpmDocumentProjects = map[string]string{
	"v9 workspace with peers": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
      member: {specifier: 'workspace:*', version: link:member}
    devDependencies:
      dev-kit: {specifier: ^1.0.0, version: 1.0.0(peer-kit@1.0.0)}
  member:
    dependencies:
      dev-kit: {specifier: ^1.0.0, version: 1.0.0(peer-kit@2.0.0)}
packages:
  dev-kit@1.0.0: {}
  first-kit@1.0.0: {}
  orphan-kit@1.0.0: {}
  peer-kit@1.0.0: {}
  peer-kit@2.0.0: {}
snapshots:
  dev-kit@1.0.0(peer-kit@1.0.0):
    dependencies: {peer-kit: 1.0.0}
  dev-kit@1.0.0(peer-kit@2.0.0):
    dependencies: {peer-kit: 2.0.0}
  first-kit@1.0.0: {}
  orphan-kit@1.0.0: {}
  peer-kit@1.0.0: {}
  peer-kit@2.0.0: {}
`,
	"v6": `lockfileVersion: '6.0'
dependencies:
  first-kit: {specifier: ^1.0.0, version: 1.0.0}
packages:
  /first-kit@1.0.0:
    dependencies: {second-kit: 1.0.0}
  /second-kit@1.0.0: {}
`,
	"v5": `lockfileVersion: 5.4
specifiers: {first-kit: ^1.0.0}
devDependencies:
  first-kit: 1.0.0
packages:
  /first-kit/1.0.0: {}
`,
}

// The project of a two-document lock gets the inventory of the same lock with one document.
func TestPnpmToolingDocumentLeavesProjectUnchanged(t *testing.T) {
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for name, project := range pnpmDocumentProjects {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"app","version":"1.0.0"}`)
			if err := os.Mkdir(filepath.Join(dir, "member"), 0o750); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(dir, "member", "package.json"), `{"name":"member","version":"1.0.0"}`)
			generate := func(lock string) *sbom.SBOM {
				mustWrite(t, filepath.Join(dir, "pnpm-lock.yaml"), lock)
				doc, err := registry.Generate(t.Context(), dir)
				if err != nil {
					t.Fatal(err)
				}
				return doc
			}
			one := generate(project)
			used := map[string]bool{}
			for _, c := range one.Components {
				used[c.PURL] = true
			}
			var want []string
			for _, purl := range []string{"pkg:npm/config-kit@1.0.0", "pkg:npm/dev-kit@1.0.0", "pkg:npm/first-kit@1.0.0", "pkg:npm/orphan-kit@1.0.0", "pkg:npm/pnpm@12.30.1"} {
				if !used[purl] {
					want = append(want, purl+" "+sbom.ScopeDevelopment)
				}
			}
			for form, lock := range map[string]string{
				"LF":   pnpmToolingDocument + "\n---\n" + project,
				"CRLF": strings.ReplaceAll(pnpmToolingDocument+"\n---\n"+project, "\n", "\r\n"),
			} {
				two := generate(lock)
				var tooling []string
				two.Components = slices.DeleteFunc(two.Components, func(c sbom.Component) bool {
					if used[c.PURL] {
						return false
					}
					tooling = append(tooling, c.PURL+" "+c.Scope)
					return true
				})
				if !slices.Equal(tooling, want) {
					t.Errorf("%s: tooling packages %v, want %v", form, tooling, want)
				}
				if !reflect.DeepEqual(two, one) {
					t.Errorf("%s: project inventory differs\n got %+v\nwant %+v", form, two, one)
				}
			}
		})
	}
}

// A lock that is not laid out the way pnpm writes it keeps the packages that could be read and is partial.
func TestPnpmUnknownLayoutIsPartial(t *testing.T) {
	project := pnpmDocumentProjects["v6"]
	const (
		noProject = "pnpm-lock.yaml does not end with the project's document, so the inventory can lack packages"
		notPnpm   = "pnpm-lock.yaml starts with a document that is not pnpm's own, so the inventory can lack packages"
		version   = "pnpm-lock.yaml has a lockfileVersion this parser does not know, so the inventory can lack packages"
		empty     = "pnpm-lock.yaml holds no document, so the inventory can lack packages"
	)
	tooling := []string{"config-kit", "dev-kit", "first-kit", "orphan-kit", "pnpm"}
	for _, tc := range []struct {
		name, lock, warning string
		components          []string
	}{
		{"tooling only", pnpmToolingDocument, noProject, tooling},
		{"tooling and an empty document", pnpmToolingDocument + "---\n", noProject, tooling},
		{"tooling and text", pnpmToolingDocument + "---\ntext\n", noProject, tooling},
		{"tooling and an unrelated mapping", pnpmToolingDocument + "---\nkey: value\n", noProject, tooling},
		{"tooling and a header alone", pnpmToolingDocument + "---\nlockfileVersion: '9.0'\n", noProject, tooling},
		{"tooling twice", pnpmToolingDocument + pnpmToolingDocument, noProject, tooling},
		{"project first", project + pnpmToolingDocument, noProject, nil},
		{"two projects", pnpmDocumentProjects["v5"] + "---\n" + project, notPnpm, []string{"first-kit", "second-kit"}},
		{"unknown project version", strings.Replace(project, "6.0", "99.0", 1), version, []string{"first-kit", "second-kit"}},
		{"unknown tooling version", strings.Replace(pnpmToolingDocument, "9.0", "99.0", 1) + "---\n" + project, version,
			[]string{"config-kit", "dev-kit", "first-kit", "orphan-kit", "pnpm", "second-kit"}},
		{"no version", strings.TrimPrefix(project, "lockfileVersion: '6.0'\n"), version, []string{"first-kit", "second-kit"}},
		{"version 13", "{\n\t\"lockfileVersion\": \"13.0\",\n\t\"projects\": {\".\": {\"dependencies\": {\"first-kit\": \"1.0.0\",},},},\n" +
			"\t\"packages\": {\n\t\t\"first-kit@1.0.0\": {},\n\t},\n}\n", version, []string{"first-kit"}},
		{"empty file", "", empty, nil},
		{"comment only", "# nothing\n", empty, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := generatePnpmLock(t, tc.lock)
			var names []string
			for _, c := range doc.Components {
				names = append(names, c.Name)
			}
			slices.Sort(names)
			if !doc.UnresolvedRequiredSelection || !slices.Contains(doc.Warnings, tc.warning) || !slices.Equal(names, tc.components) {
				t.Errorf("flag=%v warnings=%q components=%v, want %q and %v", doc.UnresolvedRequiredSelection, doc.Warnings, names, tc.warning, tc.components)
			}
		})
	}
}

func TestPnpmUnreadableDocumentFails(t *testing.T) {
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	project := pnpmDocumentProjects["v5"]
	for name, lock := range map[string]string{
		"broken last document":       pnpmToolingDocument + "---\n" + project + "  broken: [\n",
		"more than two documents":    pnpmToolingDocument + "---\n" + project + "---\n" + project,
		"many documents":             strings.Repeat("---\na: b\n", 10_000),
		"broken document at the end": pnpmToolingDocument + "---\n" + project + "---\n}\n",
	} {
		dir := t.TempDir()
		mustWrite(t, filepath.Join(dir, "pnpm-lock.yaml"), lock)
		if _, err := registry.Generate(t.Context(), dir); err == nil {
			t.Errorf("%s: the lock was accepted", name)
		}
		if _, err := PnpmProjectDocument([]byte(lock)); err == nil {
			t.Errorf("%s: a project document was returned", name)
		}
	}
}

// A required tarball of the tooling document is disclosed like one of the project.
func TestPnpmToolingRemoteSourceIsDisclosed(t *testing.T) {
	lock := strings.Replace(pnpmToolingDocument, "version: 1.0.0}", "version: '"+pnpmRemoteTarball+"'}", 1) + "---\n" + pnpmDocumentProjects["v5"]
	doc := generatePnpmLock(t, lock)
	if !doc.UnresolvedRequiredSelection || !slices.Equal(doc.Warnings, []string{pnpmRemoteNote("config-kit")}) {
		t.Errorf("flag=%v with %d warnings, want the config dependency disclosed", doc.UnresolvedRequiredSelection, len(doc.Warnings))
	}
}
