package licensefile

import (
	"context"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestGoNoticeOwnership(t *testing.T) {
	dir := t.TempDir()
	mod := func(name, version string) sbom.Component {
		return sbom.Component{Name: name, Version: version, PURL: "pkg:golang/" + name + "@" + version}
	}
	cs := []sbom.Component{
		mod("example.org/Team/core", "v1.0.0"),
		mod("example.org/other/core", "v1.0.0"),
		mod("example.org/Team/core/sub/v2", "v2.0.0"),
		mod("example.org/fork", "v1.0.0"),
		mod("example.org/fork", "v1.1.0"),
		mod("example.org/missing", "v1.0.0"),
		{Name: "core", PURL: "pkg:npm/core@1", Version: "1"},
	}
	for _, name := range []string{"example.org/Team/core", "example.org/Team/core/sub/v2", "example.org/fork@v1.1.0"} {
		writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
	}
	for _, name := range []string{"example.org/unrelated/core", "example.org/other/core/nested", "example.org/MISSING", "example.org/fork", "example.org/fork@v1.2.0"} {
		writeFile(t, dir, "vendor/"+name+"/COPYING", mitText)
	}
	if n := New().Resolve(context.Background(), dir, cs); n != 3 {
		t.Errorf("resolved %d, want 3", n)
	}
	for i, c := range cs {
		if i == 0 || i == 2 || i == 4 {
			if len(c.Licenses) != 1 || c.Licenses[0].SPDXID != "MIT" || c.LicenseSource != sbom.LicenseSourceLicenseFile || c.LicenseConfidencePct == 0 {
				t.Errorf("missing attribution %+v", c)
			}
		} else if len(c.Licenses) != 0 {
			t.Errorf("unexpected attribution %+v", c)
		}
	}
}

func TestGoNoticeVendorSelection(t *testing.T) {
	dir := t.TempDir()
	const name = "example.org/domain/core"
	writeFile(t, dir, "vendor/modules.txt", "# "+name+" v1.3.0\n## explicit\n"+name+"\n")
	writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
	cs := []sbom.Component{
		{Name: name, Version: "v1.0.0", PURL: "pkg:golang/" + name + "@v1.0.0"},
		{Name: name, Version: "v1.3.0", PURL: "pkg:golang/" + name + "@v1.3.0"},
	}
	if n := New().Resolve(context.Background(), dir, cs); n != 1 || len(cs[0].Licenses) != 0 || len(cs[1].Licenses) != 1 {
		t.Fatalf("versioned vendor records %+v", cs)
	}
	writeFile(t, dir, "vendor/modules.txt", "# "+name+" v1.3.0 => ../fork\n")
	cs[1].Licenses = nil
	if n := New().Resolve(context.Background(), dir, cs[1:]); n != 0 {
		t.Fatalf("attributed a replacement %+v", cs[1])
	}
}

func TestGoNoticeMultipleFiles(t *testing.T) {
	dir := t.TempDir()
	const name = "example.org/project/v2"
	writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
	writeFile(t, dir, "vendor/"+name+"/LICENSE.lib", strings.ReplaceAll(mitText, "Example", "Second publisher"))
	cs := []sbom.Component{{Name: name, Version: "v2.0.0", PURL: "pkg:golang/" + name + "@v2.0.0"}}
	if n := New().Resolve(context.Background(), dir, cs); n != 1 || len(cs[0].Licenses) != 1 || cs[0].Licenses[0].SPDXID != "MIT" {
		t.Fatalf("repeated ID %+v", cs)
	}
	if len(cs[0].LicenseEvidence) != 2 || cs[0].LicenseEvidence[0].Path != "vendor/"+name+"/LICENSE" || cs[0].LicenseEvidence[1].Path != "vendor/"+name+"/LICENSE.lib" {
		t.Fatalf("notice sources %+v", cs[0].LicenseEvidence)
	}
}

func TestGoNoticeDocumentationDoesNotLicenseCode(t *testing.T) {
	dir := t.TempDir()
	name := "example.org/team/tool"
	writeFile(t, dir, "vendor/"+name+"/LICENSE.docs", mitText)
	cs := []sbom.Component{{Name: name, Version: "v1.0.0", PURL: "pkg:golang/" + name + "@v1.0.0"}}
	if n := New().Resolve(context.Background(), dir, cs); n != 0 || len(cs[0].Licenses) != 0 || len(cs[0].LicenseEvidence) != 1 {
		t.Fatalf("documentation became code license %+v", cs)
	}
}

func TestGoNoticeMissingOrOversizedSelection(t *testing.T) {
	dir := t.TempDir()
	name := "example.org/team/tool"
	writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
	for _, body := range []string{"# example.org/unrelated v1.0.0\n", "# " + name + " v1.0.0\n# " + name + " v2.0.0\n", "# " + name + " v1.0.0\n" + strings.Repeat(" ", maxLicenseBytes)} {
		writeFile(t, dir, "vendor/modules.txt", body)
		cs := []sbom.Component{{Name: name, Version: "v1.0.0", PURL: "pkg:golang/" + name + "@v1.0.0"}}
		if n := New().Resolve(context.Background(), dir, cs); n != 0 || len(cs[0].Licenses) != 0 {
			t.Fatalf("unverified vendor selection %+v", cs)
		}
	}
}
