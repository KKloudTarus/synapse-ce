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

const bsdText = `Copyright (c) 2009 The Example Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
`

// Hyphenated notices beside a module's primary LICENSE name the bundled part they cover.
func TestGoNoticeHyphenatedScopedNotices(t *testing.T) {
	type want struct{ path, id, scope string }
	cases := []struct {
		name     string
		module   string
		files    map[string]string
		licenses []string
		evidence []want
	}{
		{
			name:     "sqlite vec extension",
			module:   "modernc.org/sqlite",
			files:    map[string]string{"LICENSE": bsdText, "LICENSE-SQLITE_VEC": mitText},
			licenses: []string{"BSD-3-Clause", "MIT"},
			evidence: []want{{"LICENSE", "BSD-3-Clause", ""}, {"LICENSE-SQLITE_VEC", "MIT", "SQLITE_VEC"}},
		},
		{
			name:     "dotted name, identical bytes",
			module:   "modernc.org/sqlite",
			files:    map[string]string{"LICENSE": bsdText, "LICENSE.SQLITE_VEC": mitText},
			licenses: []string{"BSD-3-Clause", "MIT"},
			evidence: []want{{"LICENSE", "BSD-3-Clause", ""}, {"LICENSE.SQLITE_VEC", "MIT", "SQLITE_VEC"}},
		},
		{
			name:     "repeated BSD grants keep every path once",
			module:   "modernc.org/memory",
			files:    map[string]string{"LICENSE": bsdText, "LICENSE-GO": bsdText, "LICENSE-MMAP-GO": bsdText},
			licenses: []string{"BSD-3-Clause"},
			evidence: []want{{"LICENSE", "BSD-3-Clause", ""}, {"LICENSE-GO", "BSD-3-Clause", "GO"}, {"LICENSE-MMAP-GO", "BSD-3-Clause", "MMAP-GO"}},
		},
		{
			name:     "artwork, documentation and aggregate notices",
			module:   "example.org/team/tool",
			files:    map[string]string{"LICENSE": bsdText, "LICENSE-LOGO": mitText, "LICENSE.docs": mitText, "LICENSE-3RD-PARTY.md": mitText},
			licenses: []string{"BSD-3-Clause"},
			evidence: []want{{"LICENSE", "BSD-3-Clause", ""}, {"LICENSE-3RD-PARTY.md", "MIT", ""}, {"LICENSE-LOGO", "MIT", ""}, {"LICENSE.docs", "MIT", ""}},
		},
		{
			name:     "aggregate notices with a longer name",
			module:   "example.org/team/tool",
			files:    map[string]string{"LICENSE": bsdText, "LICENSE-3RD-PARTY-LICENSES.md": mitText, "LICENSE-THIRD-PARTY-NOTICES.txt": mitText},
			licenses: []string{"BSD-3-Clause"},
			evidence: []want{{"LICENSE", "BSD-3-Clause", ""}, {"LICENSE-3RD-PARTY-LICENSES.md", "MIT", ""}, {"LICENSE-THIRD-PARTY-NOTICES.txt", "MIT", ""}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tc.files {
				writeFile(t, dir, "vendor/"+tc.module+"/"+name, body)
			}
			cs := []sbom.Component{{Name: tc.module, Version: "v1.0.0", PURL: "pkg:golang/" + tc.module + "@v1.0.0"}}
			if n := New().Resolve(context.Background(), dir, cs); n != 1 {
				t.Fatalf("resolved %d, want 1: %+v", n, cs)
			}
			var ids []string
			for _, l := range cs[0].Licenses {
				ids = append(ids, l.SPDXID)
			}
			if strings.Join(ids, ",") != strings.Join(tc.licenses, ",") {
				t.Errorf("licenses %v, want %v", ids, tc.licenses)
			}
			if len(cs[0].LicenseEvidence) != len(tc.evidence) {
				t.Fatalf("evidence %+v, want %+v", cs[0].LicenseEvidence, tc.evidence)
			}
			for i, w := range tc.evidence {
				got := cs[0].LicenseEvidence[i]
				if got.Path != "vendor/"+tc.module+"/"+w.path || got.Value != w.id || got.Scope != w.scope || got.StartLine == 0 || got.EndLine < got.StartLine {
					t.Errorf("evidence[%d] = %+v, want %+v", i, got, w)
				}
			}
		})
	}
}
