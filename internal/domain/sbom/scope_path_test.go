package sbom

import "testing"

// reservedSegments is one directory name per background scope family the heuristics recognise.
var reservedSegments = []string{"demo", "test", "docs", "vendor", "examples", "bench", "fixtures"}

// TestClassifyScopeIgnoresReservedNamesAboveTheRoot pins the gate-bypass fix: a scan root nested under a
// reserved directory name (a CI checkout at /home/runner/work/demo/app) keeps production scope for the
// project's own root-level manifests and files, while the same name inside the project still classifies.
func TestClassifyScopeIgnoresReservedNamesAboveTheRoot(t *testing.T) {
	wantInside := map[string]string{
		"demo": ScopeExample, "test": ScopeTest, "docs": ScopeDocumentation, "vendor": ScopeVendored,
		"examples": ScopeExample, "bench": ScopeBenchmark, "fixtures": ScopeFixture,
	}
	for _, seg := range reservedSegments {
		roots := []struct{ name, root, sep string }{
			{"posix", "/home/runner/work/" + seg + "/app", "/"},
			{"posix trailing slash", "/builds/team/" + seg + "/app/", "/"},
			{"windows", `C:\actions-runner\_work\` + seg + `\app`, `\`},
			{"windows lower-case drive", `c:\work\` + seg + `\app`, `\`},
			{"relative", "../" + seg + "/app", "/"},
			{"root is the reserved dir", "/srv/" + seg, "/"},
		}
		for _, r := range roots {
			base := r.root
			if base[len(base)-1:] != r.sep {
				base += r.sep
			}
			cases := []struct {
				loc, want string
			}{
				{base + "package-lock.json", ScopeProduction},
				{base + "src" + r.sep + "server.go", ScopeProduction},
				{base + "packages" + r.sep + "api" + r.sep + "go.mod", ScopeProduction},
				// The same reserved name inside the project still classifies as before.
				{base + seg + r.sep + "package-lock.json", wantInside[seg]},
				{base + "packages" + r.sep + seg + r.sep + "go.mod", wantInside[seg]},
				// File-name conventions keep working at the root.
				{base + "requirements-dev.txt", ScopeDevelopment},
				{base + "server_test.go", ScopeTest},
			}
			for _, c := range cases {
				if got := ClassifyScope(r.root, c.loc, ""); got != c.want {
					t.Errorf("%s/%s: ClassifyScope(%q, %q) = %q, want %q", seg, r.name, r.root, c.loc, got, c.want)
				}
			}
		}
	}
}

// TestClassifyScopeOutsideRootKeepsOnlyTheFileName covers a location the root does not contain: its
// directories are not the project's, so none of them may demote it. The file name still classifies.
func TestClassifyScopeOutsideRootKeepsOnlyTheFileName(t *testing.T) {
	cases := []struct {
		root, loc, want string
	}{
		{"/work/app", "/home/u/.m2/repository/test/demo/pom.xml", ScopeProduction},
		{"/work/app", "/work/application/test/package.json", ScopeProduction}, // a sibling sharing the prefix
		{"/work/app", "/work/demo/requirements-dev.txt", ScopeDevelopment},
		{"", "/home/runner/work/demo/app/package-lock.json", ScopeProduction}, // absolute, no root
		{"", `D:\a\test\app\package-lock.json`, ScopeProduction},
		{"", `\\fileserver\test\app\go.mod`, ScopeProduction},
		{"/work/app", "../test/package.json", ScopeProduction},
		{"", "../examples/package.json", ScopeProduction},
		{"/work/app", "", ScopeUnknown},
	}
	for _, c := range cases {
		if got := ClassifyScope(c.root, c.loc, ""); got != c.want {
			t.Errorf("ClassifyScope(%q, %q) = %q, want %q", c.root, c.loc, got, c.want)
		}
	}
}

func TestRootRelative(t *testing.T) {
	cases := []struct {
		root, loc, want string
		inside          bool
	}{
		{"/work/demo/app", "/work/demo/app/examples/x/package.json", "examples/x/package.json", true},
		{"/work/demo/app/", "/work/demo/app/package.json", "package.json", true},
		{"/work/demo/app", "/work/demo/app", "", true},
		{"/work/demo/app", "/work/demo/application/package.json", "", false},
		{`C:\w\demo\app`, `C:\w\demo\app\src\main.go`, "src/main.go", true},
		{`C:\w\demo\app`, `c:/w/demo/app/src/main.go`, "src/main.go", true},
		{"/", "/usr/share/doc/bash/copyright", "usr/share/doc/bash/copyright", true},
		{".", "docs/api/package.json", "docs/api/package.json", true},
		{"app", "app/test/x.js", "test/x.js", true},
		{"/work/app", "src/x.go", "src/x.go", true},             // already root-relative
		{"/work/app", "/work/APP/test/package.json", "", false}, // POSIX names are case-sensitive
		{`\\srv\share\app`, `\\SRV\share\app\x.go`, "x.go", true},
		{"", "./src/x.go", "src/x.go", true},
		{"", "/abs/src/x.go", "", false},
		{"", "C:/abs/x.go", "", false},
		{"/work/app", "/work/app/../demo/x.go", "", false}, // cleans before matching
		{"", "", "", true},
	}
	for _, c := range cases {
		got, inside := RootRelative(c.root, c.loc)
		if got != c.want || inside != c.inside {
			t.Errorf("RootRelative(%q, %q) = (%q, %v), want (%q, %v)", c.root, c.loc, got, inside, c.want, c.inside)
		}
	}
}
