package licensefile

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// gplNotice is a license the default policy denies.
const gplNotice = "SPDX-License-Identifier: GPL-3.0-only\n"

// A license in a test or fixture folder of a Go module is listed, but like one in testdata it is not
// a license of the shipped module and cannot fail its policy.
func TestGoTestAndFixtureFolderNoticesStayEvidence(t *testing.T) {
	const name = "example.org/team/tool"
	for _, sub := range []string{
		"testdata", "example", "examples", "_examples", "demo", "test", "tests/fixtures",
		"tests", "fixture", "fixtures", "internal/test", "pkg/tests/data", "Tests",
	} {
		t.Run(sub, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
			writeFile(t, dir, "vendor/"+name+"/"+sub+"/LICENSE", gplNotice)
			cs := []sbom.Component{goModule(name, "v1.0.0")}
			New().Resolve(context.Background(), dir, cs)
			c := cs[0]
			if len(c.Licenses) != 1 || c.Licenses[0].SPDXID != "MIT" || c.LicenseConfidence != "declared" {
				t.Fatalf("licenses %+v confidence %q, want only the declared root MIT", c.Licenses, c.LicenseConfidence)
			}
			if e, ok := evidenceAt(c, "vendor/"+name+"/"+sub+"/LICENSE"); !ok || e.Value != "GPL-3.0-only" || e.Scope != sub {
				t.Fatalf("evidence %+v, want the GPL-3.0-only notice listed with scope %q", e, sub)
			}
			if cov := sbom.ComputeLicenseCoverage(cs); cov.Detected != 1 {
				t.Fatalf("coverage %+v, want the module covered by its root license", cov)
			}
		})
	}
}

// Without a root notice, a license in a test folder neither licenses the module nor makes it
// "licensed only in a subfolder".
func TestGoTestFolderNoticeDoesNotLicenseABareModule(t *testing.T) {
	const name = "example.org/team/bare"
	for _, sub := range []string{"test", "tests/fixtures", "fixture"} {
		dir := t.TempDir()
		writeFile(t, dir, "vendor/"+name+"/"+sub+"/LICENSE", mitText)
		cs := []sbom.Component{goModule(name, "v1.0.0")}
		if n := New().Resolve(context.Background(), dir, cs); n != 0 || len(cs[0].Licenses) != 0 || cs[0].UnknownReason == sbom.ReasonLicenseOnlyInSubfolder {
			t.Errorf("%s: resolved %d, module %+v, want no license and no subfolder reason", sub, n, cs[0])
		}
	}
}

// The build can need a package in a folder named like a test folder. vendor/modules.txt lists the packages it
// needs, so a license there is still a license of the shipped module.
func TestGoImportedTestPackageKeepsItsLicense(t *testing.T) {
	const name = "example.org/team/tool"
	for _, tc := range []struct {
		title, sub, packages string
		shipped              bool
	}{
		{"the package itself", "test", name + "\n" + name + "/test\n", true},
		{"a package below the folder", "tests", name + "/tests/helpers/http\n", true},
		{"files below the package", "test/assets", name + "/test\n", true},
		{"both folders on the path", "tests/fixtures", name + "/tests/fixtures\n", true},
		{"an example package", "example", name + "/example\n", true},
		{"fixtures below an imported package", "test/fixtures", name + "/test\n", false},
		{"another package of the module", "test", name + "\n" + name + "/pkg\n", false},
		{"a package with a longer name", "test", name + "/test-kit\n" + name + "/test.v2\n" + name + "/testing\n", false},
		{"a package of a nested module", "test", name + "\n# " + name + "/test/nested v1.0.0\n" + name + "/test/nested\n", false},
	} {
		t.Run(tc.title, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "vendor/modules.txt", "# "+name+" v1.0.0\n## explicit; go 1.22\n"+tc.packages)
			writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
			writeFile(t, dir, "vendor/"+name+"/"+tc.sub+"/LICENSE", gplNotice)
			cs := []sbom.Component{goModule(name, "v1.0.0"), goModule(name+"/test/nested", "v1.0.0")}
			New().Resolve(context.Background(), dir, cs)
			want := []string{"MIT"}
			if tc.shipped {
				want = append(want, "GPL-3.0-only")
			}
			var got []string
			for _, l := range cs[0].Licenses {
				got = append(got, l.SPDXID)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("licenses %q, want %q", got, want)
			}
			if e, ok := evidenceAt(cs[0], "vendor/"+name+"/"+tc.sub+"/LICENSE"); !ok || e.Scope != tc.sub {
				t.Fatalf("evidence %+v, want the notice listed with scope %q", e, tc.sub)
			}
		})
	}
}

// An unrecognized or unread notice in a test folder is listed, but it leaves no gap in the shipped code.
func TestGoUnrecognizedTestFolderNoticeIsNoGap(t *testing.T) {
	const name = "example.org/team/tool"
	for title, body := range map[string]string{
		"unknown text":        proprietaryText,
		"empty":               "",
		"over the size limit": strings.Repeat(mitText, maxLicenseBytes/len(mitText)+1),
	} {
		t.Run(title, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
			writeFile(t, dir, "vendor/"+name+"/tests/LICENSE", body)
			cs := []sbom.Component{goModule(name, "v1.0.0")}
			New().Resolve(context.Background(), dir, cs)
			c := cs[0]
			if e, ok := evidenceAt(c, "vendor/"+name+"/tests/LICENSE"); !ok || e.Value != unrecognizedLicense {
				t.Fatalf("evidence %+v, want the notice listed as %s", c.LicenseEvidence, unrecognizedLicense)
			}
			if len(c.Licenses) != 1 || c.LicenseConfidence != "declared" || !c.LicenseResolved() {
				t.Fatalf("component %+v, want the root MIT alone and no gap", c)
			}
		})
	}
}

// In one module, a notice of shipped code is still a license and one in a fixture folder is not.
func TestGoShippedNoticeNextToAFixtureFolder(t *testing.T) {
	const name = "example.org/team/tool"
	dir := t.TempDir()
	writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
	writeFile(t, dir, "vendor/"+name+"/fixtures/LICENSE", gplNotice)
	writeFile(t, dir, "vendor/"+name+"/internal/bundled/LICENSE", bsdText)
	cs := []sbom.Component{goModule(name, "v1.0.0")}
	New().Resolve(context.Background(), dir, cs)
	c := cs[0]
	if len(c.Licenses) != 2 || c.Licenses[0].SPDXID != "MIT" || c.Licenses[1].SPDXID != "BSD-3-Clause" || c.LicenseConfidence != "review" {
		t.Fatalf("licenses %+v confidence %q, want MIT and the BSD-3-Clause of internal/bundled for review", c.Licenses, c.LicenseConfidence)
	}
	if got, want := evidenceValues(c), []string{"=MIT", "internal/bundled=BSD-3-Clause", "fixtures=GPL-3.0-only"}; !slices.Equal(got, want) {
		t.Fatalf("evidence %q, want %q", got, want)
	}
}

// A vendored module whose own path ends in a test folder of its parent keeps all of its notices: the
// folder names count only below the root of the module that owns the notice.
func TestGoNestedModuleNamedTestKeepsItsLicenses(t *testing.T) {
	dir := t.TempDir()
	const parent, nested = "example.org/team/core", "example.org/team/core/test"
	writeFile(t, dir, "vendor/modules.txt", "# "+parent+" v1.0.0\n"+parent+"\n# "+nested+" v0.1.0\n"+nested+"\n")
	writeFile(t, dir, "vendor/"+parent+"/LICENSE", mitText)
	writeFile(t, dir, "vendor/"+nested+"/LICENSE", bsdText)
	writeFile(t, dir, "vendor/"+nested+"/internal/w/LICENSE", gplNotice)
	cs := []sbom.Component{goModule(parent, "v1.0.0"), goModule(nested, "v0.1.0")}
	New().Resolve(context.Background(), dir, cs)
	if len(cs[0].Licenses) != 1 || cs[0].Licenses[0].SPDXID != "MIT" || len(cs[0].LicenseEvidence) != 1 {
		t.Fatalf("parent took the nested module's notices %+v", cs[0])
	}
	if c := cs[1]; len(c.Licenses) != 2 || c.Licenses[0].SPDXID != "BSD-3-Clause" || c.Licenses[1].SPDXID != "GPL-3.0-only" {
		t.Fatalf("nested module %+v, want its root BSD-3-Clause and the GPL-3.0-only of internal/w", c)
	}
}

// Test folders are read last, so the byte budget goes to shipped code first.
func TestGoTestFolderNoticesAreReadLast(t *testing.T) {
	root, cs, notices := subfolderFixture(t, "tests", "x", "y")
	recordGoSubfolderNotices(context.Background(), root, cs, notices, 2*int64(len(mitText)))
	if got, want := evidenceValues(cs[0]), []string{"x=MIT", "y=MIT", "tests=" + unrecognizedLicense}; !slices.Equal(got, want) || !cs[0].LicenseResolved() {
		t.Fatalf("evidence %q resolved %v, want %q and no gap from the test folder", got, cs[0].LicenseResolved(), want)
	}
}

// A folder of shipped code keeps its license when its name only resembles a test folder, and a module
// whose own path names one is judged by the folders below its root.
func TestGoShippedFolderNoticesNamedLikeTestsStayLicenses(t *testing.T) {
	for _, tc := range []struct{ name, sub string }{
		{"example.org/team/tool", "testing"},
		{"example.org/team/tool", "testutil"},
		{"example.org/team/tool", "latest"},
		{"example.org/team/tool", "internal/contest"},
		{"example.org/team/tool", "spec"},
		{"example.org/test/tests", "internal/w"},
	} {
		t.Run(tc.name+"/"+tc.sub, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "vendor/"+tc.name+"/LICENSE", mitText)
			writeFile(t, dir, "vendor/"+tc.name+"/"+tc.sub+"/LICENSE", gplNotice)
			cs := []sbom.Component{goModule(tc.name, "v1.0.0")}
			New().Resolve(context.Background(), dir, cs)
			c := cs[0]
			if len(c.Licenses) != 2 || c.Licenses[0].SPDXID != "MIT" || c.Licenses[1].SPDXID != "GPL-3.0-only" || c.LicenseConfidence != "review" {
				t.Fatalf("licenses %+v confidence %q, want MIT and the folder's GPL-3.0-only for review", c.Licenses, c.LicenseConfidence)
			}
			if e, ok := evidenceAt(c, "vendor/"+tc.name+"/"+tc.sub+"/LICENSE"); !ok || e.Scope != tc.sub {
				t.Fatalf("evidence %+v, want the notice scoped to %q", e, tc.sub)
			}
		})
	}
}
