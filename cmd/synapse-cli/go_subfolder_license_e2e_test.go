package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const goSubfolderMIT = `MIT License

Copyright (c) 2024 Example

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`

const goSubfolderBSD = `Copyright (c) 2009 The Example Authors. All rights reserved.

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

// writeVendoredGoProject writes a Go project that vendors two modules: cli has a root MIT notice,
// a BSD-3-Clause notice for internal/bundled and another in testdata; lib has a notice only in
// third_party/zlib.
func writeVendoredGoProject(t *testing.T, dir string) {
	t.Helper()
	files := map[string]string{
		"go.mod": "module example.org/app\n\ngo 1.22\n\nrequire (\n\texample.org/team/cli v1.2.0\n\texample.org/team/lib v0.4.0\n)\n",
		"vendor/modules.txt": "# example.org/team/cli v1.2.0\n## explicit\nexample.org/team/cli\n" +
			"# example.org/team/lib v0.4.0\n## explicit\nexample.org/team/lib\n",
		"vendor/example.org/team/cli/x.go":                     "package x\n",
		"vendor/example.org/team/cli/LICENSE":                  goSubfolderMIT,
		"vendor/example.org/team/cli/internal/bundled/LICENSE": goSubfolderBSD,
		"vendor/example.org/team/cli/testdata/LICENSE":         goSubfolderBSD,
		"vendor/example.org/team/lib/x.go":                     "package x\n",
		"vendor/example.org/team/lib/third_party/zlib/LICENSE": goSubfolderMIT,
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Subfolder notices of vendored Go modules are listed with their folder, never replace the
// module's main license, and a module licensed only in a subfolder stays out of coverage.
func TestOfflineLicenseScanReportsGoSubfolderNotices(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	writeVendoredGoProject(t, project)

	out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--json")
	if code != 0 || len(out) == 0 {
		t.Fatalf("--json: exit %d, %d stdout bytes\nstderr: %.2000s", code, len(out), stderr)
	}
	var report struct {
		ComponentLicenses []struct {
			PURL          string `json:"purl"`
			License       string `json:"license"`
			UnknownReason string `json:"unknown_reason"`
			Notices       []struct {
				License, Path, Scope string
			} `json:"notices"`
		} `json:"component_licenses"`
		LicenseCoverage struct {
			Total, Detected, Unknown int
		} `json:"license_coverage"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json: %v", err)
	}
	var rows []string
	for _, r := range report.ComponentLicenses {
		var notices []string
		for _, n := range r.Notices {
			notices = append(notices, n.License+"@"+n.Path+"#"+n.Scope)
		}
		slices.Sort(notices)
		rows = append(rows, r.PURL+"|"+r.License+"|"+r.UnknownReason+"|"+strings.Join(notices, ","))
	}
	slices.Sort(rows)
	const cli, lib = "vendor/example.org/team/cli/", "vendor/example.org/team/lib/"
	want := []string{
		"pkg:golang/example.org/team/cli@v1.2.0|BSD-3-Clause||BSD-3-Clause@" + cli + "internal/bundled/LICENSE#internal/bundled,BSD-3-Clause@" + cli + "testdata/LICENSE#testdata",
		"pkg:golang/example.org/team/cli@v1.2.0|MIT||MIT@" + cli + "LICENSE#",
		"pkg:golang/example.org/team/lib@v0.4.0||license_only_in_subfolder|MIT@" + lib + "third_party/zlib/LICENSE#third_party/zlib",
	}
	if !slices.Equal(rows, want) {
		t.Fatalf("license rows\n got %q\nwant %q", rows, want)
	}
	if c := report.LicenseCoverage; c.Total != 2 || c.Detected != 1 || c.Unknown != 1 {
		t.Fatalf("license coverage %+v, want 1 of 2: the subfolder-only module is not complete", c)
	}

	out, stderr, code = runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
	if code != 0 || len(out) == 0 {
		t.Fatalf("--sbom: exit %d\nstderr: %.2000s", code, stderr)
	}
	var bom struct {
		Components []struct {
			PURL     string `json:"purl"`
			Licenses []struct {
				License struct {
					ID string `json:"id"`
				} `json:"license"`
			} `json:"licenses"`
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatalf("decode --sbom: %v", err)
	}
	scopes := map[string][]string{}
	licenses := map[string][]string{}
	for _, c := range bom.Components {
		for _, l := range c.Licenses {
			licenses[c.PURL] = append(licenses[c.PURL], l.License.ID)
		}
		for _, p := range c.Properties {
			if p.Name != "synapse:license:evidence" {
				continue
			}
			var e struct{ Value, Path, Scope string }
			if json.Unmarshal([]byte(p.Value), &e) == nil {
				scopes[c.PURL] = append(scopes[c.PURL], e.Path+"#"+e.Scope)
			}
		}
	}
	if got := licenses["pkg:golang/example.org/team/cli@v1.2.0"]; !slices.Equal(got, []string{"MIT", "BSD-3-Clause"}) {
		t.Fatalf("cli CycloneDX licenses %v, want the root MIT first and the scoped BSD-3-Clause", got)
	}
	if got := licenses["pkg:golang/example.org/team/lib@v0.4.0"]; len(got) != 0 {
		t.Fatalf("lib CycloneDX licenses %v, want none from a subfolder-only notice", got)
	}
	for purl, want := range map[string][]string{
		"pkg:golang/example.org/team/cli@v1.2.0": {cli + "LICENSE#", cli + "internal/bundled/LICENSE#internal/bundled", cli + "testdata/LICENSE#testdata"},
		"pkg:golang/example.org/team/lib@v0.4.0": {lib + "third_party/zlib/LICENSE#third_party/zlib"},
	} {
		got := scopes[purl]
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s CycloneDX evidence %v, want %v", purl, got, want)
		}
	}
}

// The same license in a subfolder changes nothing, a copyleft one is a denied license, and an
// unrecognized one is listed and keeps the module out of coverage.
func TestOfflineLicenseScanJudgesGoSubfolderNotices(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	gomod, modules := "module example.org/app\n\ngo 1.22\n\nrequire (\n", ""
	files := map[string]string{}
	for name, notice := range map[string]string{
		"same": goSubfolderMIT, "copyleft": "SPDX-License-Identifier: GPL-3.0-only\n", "terms": "Example Corp internal terms.\n",
	} {
		module := "example.org/team/" + name
		gomod += "\t" + module + " v1.0.0\n"
		modules += "# " + module + " v1.0.0\n## explicit\n" + module + "\n"
		files["vendor/"+module+"/x.go"] = "package x\n"
		files["vendor/"+module+"/LICENSE"] = goSubfolderMIT
		files["vendor/"+module+"/internal/w/LICENSE"] = notice
	}
	files["go.mod"], files["vendor/modules.txt"] = gomod+")\n", modules
	for name, body := range files {
		p := filepath.Join(project, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	out, stderr, _ := runOfflineLicenseScan(t, bin, work, project, "", "--json")
	var report struct {
		ComponentLicenses []struct {
			Component, License, Verdict string
			PolicyRuleID                string `json:"policy_rule_id"`
			UnknownReason               string `json:"unknown_reason"`
			Notices                     []struct{ Scope string }
		} `json:"component_licenses"`
		LicenseCoverage struct{ Total, Detected, Unknown int } `json:"license_coverage"`
		Findings        []struct{ Title string }               `json:"findings"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json: %v\nstderr: %.2000s", err, stderr)
	}
	var rows []string
	for _, r := range report.ComponentLicenses {
		row := strings.Join([]string{strings.TrimPrefix(r.Component, "example.org/team/"), r.License, r.Verdict, r.PolicyRuleID, r.UnknownReason}, "|")
		for _, n := range r.Notices {
			row += "|" + n.Scope
		}
		rows = append(rows, row)
	}
	slices.Sort(rows)
	want := []string{
		"copyleft|GPL-3.0-only|deny|LIC-UNKNOWN||internal/w",
		"copyleft|MIT|allow|LIC-UNKNOWN||",
		"same|MIT|allow|LIC-MIT|||internal/w",
		"terms|LicenseRef-unrecognized|warn|LIC-UNKNOWN|license_file_unrecognized|internal/w",
		"terms|MIT|allow|LIC-UNKNOWN|license_file_unrecognized|",
	}
	if !slices.Equal(rows, want) {
		t.Fatalf("license rows\n got %q\nwant %q", rows, want)
	}
	if c := report.LicenseCoverage; c.Total != 3 || c.Detected != 2 || c.Unknown != 1 {
		t.Fatalf("license coverage %+v, want 2 of 3", c)
	}
	if len(report.Findings) != 1 || report.Findings[0].Title != "Denied license: GPL-3.0-only" {
		t.Fatalf("findings %+v, want only the denied GPL-3.0-only", report.Findings)
	}
}

// Both exports keep every notice beside a vendored module's LICENSE with its original path and identifier. An
// aggregate third-party notice stays evidence and never adds a license to the module.
func TestOfflineLicenseScanReportsGoHyphenatedNotices(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	const sqlite, memory, tool = "modernc.org/sqlite@v1.63.0", "modernc.org/memory@v1.12.1", "example.org/team/tool@v1.0.0"
	notices := map[string]map[string]string{
		sqlite: {"LICENSE": goSubfolderBSD, "LICENSE-SQLITE_VEC": goSubfolderMIT},
		memory: {"LICENSE": goSubfolderBSD, "LICENSE-GO": goSubfolderBSD, "LICENSE-MMAP-GO": goSubfolderBSD},
		tool: {"LICENSE": goSubfolderBSD, "LICENSE-3RD-PARTY-LICENSES.md": goSubfolderMIT, "LICENSE-3RD-PARTY.md": goSubfolderMIT,
			"LICENSE-LOGO": goSubfolderMIT, "LICENSE-THIRD-PARTY-NOTICES.txt": goSubfolderMIT, "LICENSE.docs": goSubfolderMIT},
	}
	wantLicenses := map[string][]string{sqlite: {"BSD-3-Clause", "MIT"}, memory: {"BSD-3-Clause"}, tool: {"BSD-3-Clause"}}
	wantEvidence := map[string][]string{
		sqlite: {"LICENSE=BSD-3-Clause#", "LICENSE-SQLITE_VEC=MIT#SQLITE_VEC"},
		memory: {"LICENSE=BSD-3-Clause#", "LICENSE-GO=BSD-3-Clause#GO", "LICENSE-MMAP-GO=BSD-3-Clause#MMAP-GO"},
		tool: {"LICENSE=BSD-3-Clause#", "LICENSE-3RD-PARTY-LICENSES.md=MIT#", "LICENSE-3RD-PARTY.md=MIT#",
			"LICENSE-LOGO=MIT#", "LICENSE-THIRD-PARTY-NOTICES.txt=MIT#", "LICENSE.docs=MIT#"},
	}
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	gomod, modules := "module example.org/app\n\ngo 1.22\n\nrequire (\n", ""
	files := map[string]string{}
	for coordinate, texts := range notices {
		module, version, _ := strings.Cut(coordinate, "@")
		gomod += "\t" + module + " " + version + "\n"
		modules += "# " + module + " " + version + "\n## explicit\n" + module + "\n"
		files["vendor/"+module+"/x.go"] = "package x\n"
		for name, text := range texts {
			files["vendor/"+module+"/"+name] = text
		}
	}
	files["go.mod"], files["vendor/modules.txt"] = gomod+")\n", modules
	for name, body := range files {
		p := filepath.Join(project, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	type evidence struct{ Value, Path, Scope string }
	check := func(format, purl string, licenses []string, found []evidence) {
		t.Helper()
		coordinate := strings.TrimPrefix(purl, "pkg:golang/")
		module, _, _ := strings.Cut(coordinate, "@")
		var got []string
		for _, e := range found {
			got = append(got, strings.TrimPrefix(e.Path, "vendor/"+module+"/")+"="+e.Value+"#"+e.Scope)
		}
		slices.Sort(got)
		want := slices.Sorted(slices.Values(wantEvidence[coordinate]))
		if !slices.Equal(got, want) {
			t.Errorf("%s %s evidence\n got %q\nwant %q", format, purl, got, want)
		}
		slices.Sort(licenses)
		if !slices.Equal(licenses, wantLicenses[coordinate]) {
			t.Errorf("%s %s licenses %q, want %q", format, purl, licenses, wantLicenses[coordinate])
		}
	}

	out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--json")
	if code != 0 {
		t.Fatalf("--json: exit %d\nstderr: %.2000s", code, stderr)
	}
	var report struct {
		SBOM struct {
			Components []struct {
				PURL            string
				Licenses        []struct{ SPDXID string }
				LicenseEvidence []evidence
			}
		} `json:"sbom"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json: %v", err)
	}
	if len(report.SBOM.Components) != len(notices) {
		t.Fatalf("native components = %d, want %d", len(report.SBOM.Components), len(notices))
	}
	for _, c := range report.SBOM.Components {
		var licenses []string
		for _, l := range c.Licenses {
			licenses = append(licenses, l.SPDXID)
		}
		check("native", c.PURL, licenses, c.LicenseEvidence)
	}

	out, stderr, code = runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
	if code != 0 {
		t.Fatalf("--sbom: exit %d\nstderr: %.2000s", code, stderr)
	}
	var bom struct {
		Components []struct {
			PURL     string `json:"purl"`
			Licenses []struct {
				License struct {
					ID string `json:"id"`
				} `json:"license"`
			} `json:"licenses"`
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatalf("decode --sbom: %v", err)
	}
	if len(bom.Components) != len(notices) {
		t.Fatalf("CycloneDX components = %d, want %d", len(bom.Components), len(notices))
	}
	for _, c := range bom.Components {
		var licenses []string
		for _, l := range c.Licenses {
			licenses = append(licenses, l.License.ID)
		}
		var found []evidence
		for _, p := range c.Properties {
			if p.Name != "synapse:license:evidence" {
				continue
			}
			var e evidence
			if err := json.Unmarshal([]byte(p.Value), &e); err != nil {
				t.Fatal(err)
			}
			found = append(found, e)
		}
		check("CycloneDX", c.PURL, licenses, found)
	}
}
