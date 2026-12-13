package licensefile

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

func TestUnrelatedLicenseAboveNestedLock(t *testing.T) {
	root := t.TempDir()
	lock := `{"lockfileVersion":3,"packages":{"node_modules/d":{"version":"1"}}}`
	writeFile(t, root, "app/package-lock.json", lock)
	writeFile(t, root, "packages/d/LICENSE", mitText)
	cs, _, err := ownsbom.NPM{}.Parse(t.Context(), ownsbom.ParseInput{Root: root, Path: filepath.Join(root, "app", "package-lock.json"), Content: []byte(lock)})
	if err != nil || len(cs) != 1 {
		t.Fatal(cs, err)
	}
	if n := New().Resolve(t.Context(), root, cs); n != 0 || len(cs[0].LicenseEvidence) != 0 || len(cs[0].Licenses) != 0 {
		t.Fatal("notice crossed lockfile roots")
	}
}

func TestInstalledLicenseOwnership(t *testing.T) {
	root := t.TempDir()
	lock := `{"lockfileVersion":3,"packages":{
		"node_modules/a":{"version":"1","license":"Apache-2.0"},
		"node_modules/a/node_modules/a":{"version":"2","license":"MIT"},
		"node_modules/b":{"version":"1"},
		"node_modules/c":{"version":"1"},
		"node_modules/d":{"version":"1"},
		"node_modules/e":{"version":"1"}
	}}`
	writeFile(t, root, "package-lock.json", lock)
	writeFile(t, root, "node_modules/a/LICENSE", mitText)
	writeFile(t, root, "node_modules/a/node_modules/a/package.json", `{"name":"a","version":"2","license":"MIT"}`)
	writeFile(t, root, "node_modules/a/node_modules/a/LICENSE", mitText)
	writeFile(t, root, "node_modules/b/package.json", `{"name":"b","version":"2","license":"ISC"}`)
	writeFile(t, root, "node_modules/b/LICENSE", mitText)
	writeFile(t, root, "node_modules/c/package.json", `{"name":"c","version":"1","license":"BSD-3-Clause"}`)
	writeFile(t, root, "packages/d/LICENSE", mitText)
	writeFile(t, root, "node_modules/e/node_modules/unrelated/LICENSE", mitText)
	writeFile(t, root, "unrelated/node_modules/e/package.json", `{"name":"e","version":"1","license":"ISC"}`)
	writeFile(t, root, "other/e/LICENSE", mitText)
	cs, _, err := ownsbom.NPM{}.Parse(context.Background(), ownsbom.ParseInput{Root: root, Path: filepath.Join(root, "package-lock.json"), Content: []byte(lock)})
	if err != nil || len(cs) != 6 {
		t.Fatal(cs, err)
	}
	if n := New().Resolve(context.Background(), root, cs); n != 2 {
		t.Fatalf("newly resolved %d, %+v", n, cs)
	}
	for _, c := range cs {
		switch c.Name + "@" + c.Version {
		case "a@1":
			if c.LicenseConfidence != "review" || len(c.Licenses) != 2 || len(c.LicenseEvidence) != 2 {
				t.Fatalf("lost disagreement %+v", c)
			}
		case "a@2":
			if c.LicenseConfidence == "review" || len(c.Licenses) != 1 || len(c.LicenseEvidence) != 3 {
				t.Fatalf("agreement %+v", c)
			}
		case "b@1", "e@1":
			if len(c.Licenses)+len(c.LicenseEvidence) != 0 {
				t.Fatalf("wrong owner %+v", c)
			}
		case "c@1":
			if len(c.LicenseEvidence) != 1 || c.LicenseEvidence[0].Path != "node_modules/c/package.json" || c.LicenseEvidence[0].Value != "BSD-3-Clause" {
				t.Fatalf("installed %+v", c)
			}
		case "d@1":
			if len(c.LicenseEvidence) != 1 || c.LicenseEvidence[0].Path != "packages/d/LICENSE" {
				t.Fatalf("file %+v", c)
			}
		default:
			t.Fatal(c)
		}
	}
}

func TestNPMAliasKeepsPackageIdentityAndSlot(t *testing.T) {
	root := t.TempDir()
	lock := `{"lockfileVersion":3,"packages":{
 "":{"name":"app","dependencies":{"alias":"npm:real@1.0.0"}},
 "node_modules/alias":{"name":"real","version":"1.0.0","license":"MIT"},
 "node_modules/bad":{"name":"../real","version":"1.0.0","license":"ISC"},
 "node_modules/badsuffix":{"name":"real/other","version":"1.0.0","license":"ISC"}
 }}`
	writeFile(t, root, "node_modules/alias/package.json", `{"name":"real","version":"1.0.0","license":"Apache-2.0"}`)
	cs, deps, err := ownsbom.NPM{}.Parse(t.Context(), ownsbom.ParseInput{Root: root, Path: filepath.Join(root, "package-lock.json"), Content: []byte(lock)})
	if err != nil || len(cs) != 1 || cs[0].PURL != "pkg:npm/real@1.0.0" || len(deps) != 1 || len(deps[0].DependsOn) != 1 || deps[0].DependsOn[0] != cs[0].PURL {
		t.Fatal(cs, deps, err)
	}
	New().Resolve(t.Context(), root, cs)
	c := cs[0]
	if len(c.Licenses) != 2 || c.LicenseConfidence != "review" || len(c.LicenseEvidence) != 2 || c.LicenseEvidence[1].Path != "node_modules/alias/package.json" {
		t.Fatalf("lost alias evidence %+v", c)
	}
}

func TestInstalledPackageCannotBorrowNPMNotice(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "node_modules/blue/LICENSE", mitText)
	for _, purl := range []string{"pkg:apk/alpine/blue@1", "pkg:rpm/linux/blue@1", "pkg:deb/debian/blue@1"} {
		cs := []sbom.Component{{Name: "blue", Version: "1", PURL: purl}}
		if n := New().Resolve(t.Context(), root, cs); n != 0 || len(cs[0].LicenseEvidence) != 0 || len(cs[0].Licenses) != 0 {
			t.Fatalf("unrelated notice %+v", cs)
		}
	}
}
