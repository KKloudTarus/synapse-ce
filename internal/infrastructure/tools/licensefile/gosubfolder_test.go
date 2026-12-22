package licensefile

import (
	"cmp"
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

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
	modules := map[string]int{"a.org/x": 0, "a.org/x/v2": 1, "a.org/dup": -1, "a.org/x/dup": -1}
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
		{"a.org/x/dup/sub", 0, "", false},
		{"b.org/y/sub", 0, "", false},
	} {
		index, sub, ok := goNoticeOwner(modules, tc.dir)
		if index != tc.index || sub != tc.sub || ok != tc.ok {
			t.Errorf("goNoticeOwner(%q) = %d %q %v, want %d %q %v", tc.dir, index, sub, ok, tc.index, tc.sub, tc.ok)
		}
	}
}

const proprietaryText = "Example Corp internal terms. All use needs a signed agreement.\n"

// A shipped notice that cannot be matched to a license is listed, marks the module for review and
// keeps it out of coverage.
func TestGoSubfolderUnrecognizedNoticeIsAGap(t *testing.T) {
	const name = "example.org/team/cli"
	for _, tc := range []struct {
		title, file, body string
		listed, gap       bool
	}{
		{"unknown text", "internal/w/LICENSE", proprietaryText, true, true},
		{"over the size limit", "internal/w/LICENSE", strings.Repeat(mitText, maxLicenseBytes/len(mitText)+1), true, true},
		{"empty", "internal/w/LICENSE", "", true, true},
		{"named part", "internal/w/LICENSE.libfoo", proprietaryText, true, true},
		{"test data", "testdata/LICENSE", proprietaryText, true, false},
		{"documentation", "internal/w/LICENSE-docs", proprietaryText, true, false},
		{"source file", "internal/w/license.go", "package w\n", false, false},
		{"other source file", "internal/w/copying.go", "package w\n", false, false},
		{"generated source file", "internal/w/license.pb.go", "package w\n", false, false},
		{"schema file", "internal/w/license.proto", "syntax = \"proto3\";\n", false, false},
		{"upper-case source file", "internal/w/LICENSE.go", "package w\n", false, false},
		{"mixed-case source file", "internal/w/License.java", "class License {}\n", false, false},
		{"template", "internal/w/LICENSE.tmpl", "{{ .Year }}\n", false, false},
		{"lower-case notice", "internal/w/license-acme.txt", proprietaryText, true, true},
		{"lower-case notice over the size limit", "internal/w/license-acme.txt", strings.Repeat(mitText, maxLicenseBytes/len(mitText)+1), true, true},
		{"source file over the size limit", "internal/w/license.go", strings.Repeat("// x\n", maxLicenseBytes/5+1), true, true},
	} {
		t.Run(tc.title, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
			writeFile(t, dir, "vendor/"+name+"/"+tc.file, tc.body)
			cs := []sbom.Component{goModule(name, "v1.0.0")}
			New().Resolve(context.Background(), dir, cs)
			c := cs[0]
			e, ok := evidenceAt(c, "vendor/"+name+"/"+tc.file)
			if ok != tc.listed || ok && e.Value != unrecognizedLicense {
				t.Fatalf("evidence %+v listed %v, want listed %v", e, ok, tc.listed)
			}
			wantLicenses, wantConfidence, wantReason, wantDetected := 1, "declared", "", 1
			if tc.gap {
				wantLicenses, wantConfidence, wantReason, wantDetected = 2, "review", sbom.ReasonLicenseFileUnrecognized, 0
			}
			if cov := sbom.ComputeLicenseCoverage(cs); len(c.Licenses) != wantLicenses || c.LicenseConfidence != wantConfidence || c.UnknownReason != wantReason || cov.Detected != wantDetected {
				t.Fatalf("licenses %+v confidence %q reason %q coverage %+v, want gap %v", c.Licenses, c.LicenseConfidence, c.UnknownReason, cov, tc.gap)
			}
		})
	}
}

// A recognized notice after an unrecognized one must not clear the gap.
func TestGoSubfolderGapSurvivesALaterNotice(t *testing.T) {
	dir := t.TempDir()
	const name = "example.org/team/cli"
	writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
	writeFile(t, dir, "vendor/"+name+"/a/LICENSE", proprietaryText)
	writeFile(t, dir, "vendor/"+name+"/b/LICENSE", bsdText)
	cs := []sbom.Component{goModule(name, "v1.0.0")}
	New().Resolve(context.Background(), dir, cs)
	if cs[0].UnknownReason != sbom.ReasonLicenseFileUnrecognized || len(cs[0].Licenses) != 3 {
		t.Fatalf("component %+v, want MIT, unrecognized and BSD-3-Clause with the gap kept", cs[0])
	}
}

// The same license in a subfolder adds its path but no second license, so nothing needs review.
func TestGoSubfolderSameLicenseNeedsNoReview(t *testing.T) {
	dir := t.TempDir()
	const name = "example.org/team/cli"
	writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
	writeFile(t, dir, "vendor/"+name+"/internal/w/LICENSE", mitText)
	cs := []sbom.Component{goModule(name, "v1.0.0")}
	New().Resolve(context.Background(), dir, cs)
	if c := cs[0]; len(c.Licenses) != 1 || c.LicenseConfidence != "declared" || len(c.LicenseEvidence) != 2 || c.LicenseEvidence[1].Scope != "internal/w" {
		t.Fatalf("component %+v, want one declared MIT with both paths", c)
	}
}

// "Only in a subfolder" is wrong when the module root has a license file nobody recognized.
func TestGoUnrecognizedRootNoticeIsTheReason(t *testing.T) {
	dir := t.TempDir()
	const name = "example.org/team/lib"
	writeFile(t, dir, "vendor/"+name+"/LICENSE", proprietaryText)
	writeFile(t, dir, "vendor/"+name+"/internal/w/LICENSE", mitText)
	cs := []sbom.Component{goModule(name, "v1.0.0")}
	New().Resolve(context.Background(), dir, cs)
	c := cs[0]
	if e, ok := evidenceAt(c, "vendor/"+name+"/LICENSE"); !ok || e.Value != unrecognizedLicense {
		t.Fatalf("root notice is not listed: %+v", c.LicenseEvidence)
	}
	if len(c.Licenses) != 0 || c.UnknownReason != sbom.ReasonLicenseFileUnrecognized {
		t.Fatalf("licenses %+v reason %q, want none and %q", c.Licenses, c.UnknownReason, sbom.ReasonLicenseFileUnrecognized)
	}
}

// A module that already has a license, for example from the registry, is still walked.
func TestGoSubfolderNoticeOfALicensedModule(t *testing.T) {
	dir := t.TempDir()
	const name = "example.org/team/cli"
	writeFile(t, dir, "vendor/"+name+"/internal/w/LICENSE", bsdText)
	cs := []sbom.Component{goModule(name, "v1.0.0")}
	cs[0].Licenses = []sbom.License{{SPDXID: "MIT", Name: "MIT"}}
	New().Resolve(context.Background(), dir, cs)
	if len(cs[0].Licenses) != 2 || cs[0].Licenses[1].SPDXID != "BSD-3-Clause" {
		t.Fatalf("licenses %+v, want the subfolder BSD-3-Clause added", cs[0].Licenses)
	}
}

// A nested module path with two owners keeps its notices away from the parent module.
func TestGoSubfolderNoticeOfAnAmbiguousNestedModule(t *testing.T) {
	dir := t.TempDir()
	const parent, nested = "example.org/team/core", "example.org/team/core/plugin"
	writeFile(t, dir, "vendor/"+parent+"/LICENSE", mitText)
	writeFile(t, dir, "vendor/"+nested+"/sub/LICENSE", bsdText)
	cs := []sbom.Component{goModule(parent, "v1.0.0"), goModule(nested, "v0.1.0"), goModule(nested, "v0.2.0")}
	New().Resolve(context.Background(), dir, cs)
	if len(cs[0].Licenses) != 1 || len(cs[0].LicenseEvidence) != 1 {
		t.Fatalf("parent took an ambiguous nested module's notice %+v", cs[0])
	}
}

// The same file name rules hold in the module root.
func TestGoRootNoticeNames(t *testing.T) {
	const name = "example.org/team/lib"
	for file, tc := range map[string]struct {
		body   string
		listed bool
	}{
		"license-acme.txt": {proprietaryText, true},
		"LICENSE.tmpl":     {"{{ .Year }}\n", false},
		"license.go":       {strings.Repeat("// x\n", maxLicenseBytes/5+1), true},
	} {
		dir := t.TempDir()
		writeFile(t, dir, "vendor/"+name+"/"+file, tc.body)
		cs := []sbom.Component{goModule(name, "v1.0.0")}
		New().Resolve(context.Background(), dir, cs)
		if _, ok := evidenceAt(cs[0], "vendor/"+name+"/"+file); ok != tc.listed || (cs[0].UnknownReason == sbom.ReasonLicenseFileUnrecognized) != tc.listed {
			t.Errorf("%s: component %+v, want listed %v", file, cs[0], tc.listed)
		}
	}
}

// subfolderFixture returns a licensed module and its subfolder notices, all MIT and in path order. A
// path without a file name gets a LICENSE.
func subfolderFixture(t *testing.T, subs ...string) (*os.Root, []sbom.Component, []goSubfolderNotice) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	var notices []goSubfolderNotice
	for _, sub := range subs {
		sub, file, _ := strings.Cut(sub, "/")
		rel := "vendor/example.org/m/" + sub + "/" + cmp.Or(file, "LICENSE")
		writeFile(t, dir, rel, mitText)
		info, err := root.Lstat(rel)
		if err != nil {
			t.Fatal(err)
		}
		notices = append(notices, goSubfolderNotice{rel: rel, sub: sub, info: info})
	}
	c := goModule("example.org/m", "v1.0.0")
	c.Licenses, c.LicenseConfidence = []sbom.License{{SPDXID: "MIT", Name: "MIT"}}, "declared"
	return root, []sbom.Component{c}, notices
}

func evidenceValues(c sbom.Component) []string {
	var out []string
	for _, e := range c.LicenseEvidence {
		out = append(out, e.Scope+"="+e.Value)
	}
	return out
}

// Reading stops at the byte budget. Shipped code is read before test data, and an unread notice
// keeps the module out of coverage.
func TestGoSubfolderNoticesStayWithinTheByteBudget(t *testing.T) {
	size := int64(len(mitText))
	root, cs, notices := subfolderFixture(t, "testdata", "x", "y")
	recordGoSubfolderNotices(context.Background(), root, cs, notices, 2*size)
	if got, want := evidenceValues(cs[0]), []string{"x=MIT", "y=MIT", "testdata=" + unrecognizedLicense}; !slices.Equal(got, want) || !cs[0].LicenseResolved() {
		t.Fatalf("evidence %q resolved %v, want %q and no gap from test data", got, cs[0].LicenseResolved(), want)
	}

	root, cs, notices = subfolderFixture(t, "x", "y")
	recordGoSubfolderNotices(context.Background(), root, cs, notices, size)
	if got, want := evidenceValues(cs[0]), []string{"x=MIT", "y=" + unrecognizedLicense}; !slices.Equal(got, want) || cs[0].LicenseResolved() || cs[0].LicenseConfidence != "review" {
		t.Fatalf("evidence %q component %+v, want %q and a gap", got, cs[0], want)
	}
}

// A license file that covers a whole package is read before notices for a named part, and a part or
// source file that was not read is listed even if its name is in lower case.
func TestGoSubfolderBudgetGoesToLikelyLicensesFirst(t *testing.T) {
	root, cs, notices := subfolderFixture(t, "a/license-acme.txt", "b/license.go", "z")
	recordGoSubfolderNotices(context.Background(), root, cs, notices, int64(len(mitText)))
	if got, want := evidenceValues(cs[0]), []string{"z=MIT", "a=" + unrecognizedLicense, "b=" + unrecognizedLicense}; !slices.Equal(got, want) || cs[0].LicenseResolved() {
		t.Fatalf("evidence %q resolved %v, want %q and a gap", got, cs[0].LicenseResolved(), want)
	}
}

// A source file that could not be opened may hold a license, so it is listed.
func TestGoSubfolderUnreadableSourceFileIsListed(t *testing.T) {
	root, cs, notices := subfolderFixture(t, "x/license.go")
	if err := root.Remove(notices[0].rel); err != nil {
		t.Fatal(err)
	}
	recordGoSubfolderNotices(context.Background(), root, cs, notices, maxSubfolderBytes)
	if got, want := evidenceValues(cs[0]), []string{"x=" + unrecognizedLicense}; !slices.Equal(got, want) || cs[0].LicenseResolved() {
		t.Fatalf("evidence %q resolved %v, want %q and a gap", got, cs[0].LicenseResolved(), want)
	}
}

// A cancelled scan reads nothing more and says which notices it left out.
func TestGoSubfolderNoticesHonorCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	root, cs, notices := subfolderFixture(t, "x", "y")
	recordGoSubfolderNotices(ctx, root, cs, notices, maxSubfolderBytes)
	if got, want := evidenceValues(cs[0]), []string{"x=" + unrecognizedLicense, "y=" + unrecognizedLicense}; !slices.Equal(got, want) || cs[0].LicenseResolved() {
		t.Fatalf("evidence %q resolved %v, want %q and a gap", got, cs[0].LicenseResolved(), want)
	}

	// Scanning 1 MiB takes far longer than the deadline, so only an interrupted wait leaves it out.
	// A source file is listed too: only a finished read shows that it holds no license.
	root, cs, notices = subfolderFixture(t, "x/license.go")
	if err := root.WriteFile(notices[0].rel, []byte(strings.Repeat(mitText, maxLicenseBytes/len(mitText))), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := root.Lstat(notices[0].rel)
	if err != nil {
		t.Fatal(err)
	}
	notices[0].info = info
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	recordGoSubfolderNotices(ctx, root, cs, notices, maxSubfolderBytes)
	if got, want := evidenceValues(cs[0]), []string{"x=" + unrecognizedLicense}; !slices.Equal(got, want) {
		t.Fatalf("evidence %q, want %q from an interrupted scan", got, want)
	}
}

// When the walk itself stops early, a vendored module does not count as covered.
func TestGoModulesOfAnIncompleteWalkAreNotCovered(t *testing.T) {
	const name = "example.org/team/cli"
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for title, tc := range map[string]struct {
		ctx      context.Context
		maxFiles int
	}{"file limit": {context.Background(), 1}, "cancelled": {cancelled, maxFiles}} {
		t.Run(title, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "vendor/"+name+"/LICENSE", mitText)
			writeFile(t, dir, "vendor/"+name+"/internal/w/LICENSE", bsdText)
			cs := []sbom.Component{goModule(name, "v1.0.0")}
			cs[0].Licenses = []sbom.License{{SPDXID: "MIT", Name: "MIT"}}
			(&Resolver{maxFiles: tc.maxFiles}).Resolve(tc.ctx, dir, cs)
			if cs[0].LicenseResolved() || cs[0].LicenseConfidence != "review" {
				t.Fatalf("module %+v counts as covered although files were skipped", cs[0])
			}
		})
	}
}
