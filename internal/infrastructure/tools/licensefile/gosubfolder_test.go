package licensefile

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func goModule(name, version string) sbom.Component {
	return sbom.Component{Name: name, Version: version, PURL: "pkg:golang/" + name + "@" + version}
}

func evidenceAt(c sbom.Component, rel string) (sbom.LicenseEvidence, bool) {
	for _, e := range c.LicenseEvidence {
		if e.Path == rel {
			return e, true
		}
	}
	return sbom.LicenseEvidence{}, false
}

// A notice in a module subfolder is listed with its path and folder, apart from the root license.
func TestGoSubfolderNoticeIsScopedToItsFolder(t *testing.T) {
	dir := t.TempDir()
	const name = "example.org/team/cli"
	writeFile(t, dir, "vendor/modules.txt", "# "+name+" v1.2.0\n## explicit\n"+name+"\n")
	writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
	writeFile(t, dir, "vendor/"+name+"/internal/bundled/LICENSE", bsdText)
	cs := []sbom.Component{goModule(name, "v1.2.0")}
	if n := New().Resolve(context.Background(), dir, cs); n != 1 {
		t.Fatalf("resolved %d, want 1", n)
	}
	c := cs[0]
	if len(c.Licenses) != 2 || c.Licenses[0].SPDXID != "MIT" || c.Licenses[1].SPDXID != "BSD-3-Clause" {
		t.Fatalf("licenses %+v, want MIT first then the subfolder BSD-3-Clause", c.Licenses)
	}
	root, ok := evidenceAt(c, "vendor/"+name+"/LICENSE")
	if !ok || root.Scope != "" {
		t.Fatalf("root notice %+v, want unscoped", root)
	}
	sub, ok := evidenceAt(c, "vendor/"+name+"/internal/bundled/LICENSE")
	if !ok || sub.Scope != "internal/bundled" || sub.Value != "BSD-3-Clause" {
		t.Fatalf("subfolder notice %+v, want BSD-3-Clause scoped to internal/bundled", sub)
	}
	if c.LicenseConfidence != "review" {
		t.Fatalf("confidence %q, want review for a package with a folder-scoped notice", c.LicenseConfidence)
	}
}

// A module whose only notice sits in a subfolder stays unknown: the rest of its files carry no
// license, so coverage must not count it as resolved.
func TestGoSubfolderOnlyNoticeLeavesTheModuleUnknown(t *testing.T) {
	dir := t.TempDir()
	const name = "example.org/team/lib"
	writeFile(t, dir, "vendor/"+name+"/third_party/zlib/LICENSE", mitText)
	cs := []sbom.Component{goModule(name, "v0.4.0")}
	if n := New().Resolve(context.Background(), dir, cs); n != 0 {
		t.Fatalf("resolved %d, want 0", n)
	}
	c := cs[0]
	if len(c.Licenses) != 0 {
		t.Fatalf("subfolder notice became the module license %+v", c.Licenses)
	}
	if c.UnknownReason != sbom.ReasonLicenseOnlyInSubfolder {
		t.Fatalf("unknown reason %q, want %q", c.UnknownReason, sbom.ReasonLicenseOnlyInSubfolder)
	}
	e, ok := evidenceAt(c, "vendor/"+name+"/third_party/zlib/LICENSE")
	if !ok || e.Scope != "third_party/zlib" || e.Value != "MIT" {
		t.Fatalf("subfolder evidence %+v, want MIT scoped to third_party/zlib", e)
	}
	if cov := sbom.ComputeLicenseCoverage(cs); cov.Detected != 0 || cov.Unknown != 1 {
		t.Fatalf("coverage %+v counted a subfolder-only module as resolved", cov)
	}
}

// Test data, examples and folders the Go tool ignores never change the module's license.
func TestGoNonShippingFolderNoticesStayEvidence(t *testing.T) {
	for _, sub := range []string{"testdata", "testdata/fixtures", "examples/server", "example", "_examples/demo", ".github", "samples"} {
		t.Run(sub, func(t *testing.T) {
			dir := t.TempDir()
			const name = "example.org/team/tool"
			writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
			writeFile(t, dir, "vendor/"+name+"/"+sub+"/LICENSE", bsdText)
			cs := []sbom.Component{goModule(name, "v1.0.0")}
			New().Resolve(context.Background(), dir, cs)
			c := cs[0]
			if len(c.Licenses) != 1 || c.Licenses[0].SPDXID != "MIT" || c.LicenseConfidence == "review" {
				t.Fatalf("licenses %+v confidence %q, want only the root MIT", c.Licenses, c.LicenseConfidence)
			}
			e, ok := evidenceAt(c, "vendor/"+name+"/"+sub+"/LICENSE")
			if !ok || e.Scope != sub {
				t.Fatalf("evidence %+v, want the notice listed with scope %q", e, sub)
			}
		})
	}
	// Without a root notice, test data still does not make the module licensed or partial.
	dir := t.TempDir()
	const name = "example.org/team/bare"
	writeFile(t, dir, "vendor/"+name+"/testdata/LICENSE", mitText)
	cs := []sbom.Component{goModule(name, "v1.0.0")}
	New().Resolve(context.Background(), dir, cs)
	if len(cs[0].Licenses) != 0 || cs[0].UnknownReason == sbom.ReasonLicenseOnlyInSubfolder {
		t.Fatalf("test data notice changed the module %+v", cs[0])
	}
}

// A nested module listed in modules.txt keeps its own notices; its parent does not inherit them.
func TestGoSubfolderNoticeStopsAtANestedModule(t *testing.T) {
	dir := t.TempDir()
	const parent, nested, unlisted = "example.org/team/core", "example.org/team/core/v2", "example.org/team/core/plugin"
	writeFile(t, dir, "vendor/modules.txt", "# "+parent+" v1.0.0\n"+parent+"\n# "+nested+" v2.0.0\n"+nested+"\n# "+unlisted+" v0.1.0\n"+unlisted+"\n")
	writeFile(t, dir, "vendor/"+parent+"/LICENSE", mitText)
	writeFile(t, dir, "vendor/"+nested+"/LICENSE", bsdText)
	writeFile(t, dir, "vendor/"+unlisted+"/LICENSE", bsdText)
	cs := []sbom.Component{goModule(parent, "v1.0.0"), goModule(nested, "v2.0.0")}
	New().Resolve(context.Background(), dir, cs)
	if len(cs[0].Licenses) != 1 || cs[0].Licenses[0].SPDXID != "MIT" || len(cs[0].LicenseEvidence) != 1 {
		t.Fatalf("parent took a nested module's notice %+v", cs[0])
	}
	if len(cs[1].Licenses) != 1 || cs[1].Licenses[0].SPDXID != "BSD-3-Clause" {
		t.Fatalf("nested module lost its notice %+v", cs[1])
	}
}

func TestGoNoticeOwner(t *testing.T) {
	modules := map[string]int{"a.org/x": 0, "a.org/x/v2": 1, "a.org/dup": -1}
	for _, tc := range []struct {
		dir   string
		index int
		sub   string
		ok    bool
	}{
		{"a.org/x", 0, "", true},
		{"a.org/x/internal/z", 0, "internal/z", true},
		{"a.org/x/v2/sub", 1, "sub", true},
		{"a.org/dup/sub", 0, "", false},
		{"b.org/y/sub", 0, "", false},
	} {
		index, sub, ok := goNoticeOwner(modules, tc.dir)
		if index != tc.index || sub != tc.sub || ok != tc.ok {
			t.Errorf("goNoticeOwner(%q) = %d %q %v, want %d %q %v", tc.dir, index, sub, ok, tc.index, tc.sub, tc.ok)
		}
	}
}
