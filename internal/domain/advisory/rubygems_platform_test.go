package advisory

import "testing"

// gemPlatformSuffixes are Bundler platform strings across Linux (glibc, musl and ARM ABIs), macOS
// (with and without an OS version), Windows (MinGW, UCRT and MSVC) and Java.
var gemPlatformSuffixes = []string{
	"x86_64-linux", "aarch64-linux", "arm-linux", "x86-linux", "x86_64-linux-gnu", "aarch64-linux-gnu",
	"x86_64-linux-musl", "aarch64-linux-musl", "arm-linux-gnueabihf", "arm-linux-musleabihf",
	"arm64-darwin", "x86_64-darwin", "universal-darwin", "arm64-darwin-23", "x86_64-darwin19",
	"x64-mingw-ucrt", "x64-mingw32", "x86-mingw32", "x86-mswin32-60", "mswin64", "mingw32",
	"java", "jruby", "universal-java-17",
	// CPU names outside the usual set, from published gems and from RubyGems' own platform parser.
	"armv6l-linux", "armv7l-linux", "armv7l-linux-musl", "armv7hl-linux", "arm64e-darwin", "riscv32-linux", "sh4-linux",
	"universal.x86_64-darwin-16", "universal.arm64e-darwin20", "i386-solaris-2.8", "x86-openbsd-7.4", "x64-mswin64-140",
	"wasm32-wasi", "x86_64-linux-android", "linux", "darwin-23", "dalvik9", "dotnet-4.0",
}

func TestSplitGemPlatform(t *testing.T) {
	for _, platform := range gemPlatformSuffixes {
		version, got := splitGemPlatform("1.16.5-" + platform)
		if version != "1.16.5" || got != platform {
			t.Errorf("splitGemPlatform(%q) = (%q, %q), want (1.16.5, %q)", "1.16.5-"+platform, version, got, platform)
		}
	}
	// A '-' suffix that names no operating system, or puts a pre-release marker before one, is not a platform.
	for _, v := range []string{
		"1.16.5", "1.0.0-rc1", "1.0.0-beta", "1.0.0-pre", "1.0-1", "1.0.0-alpha.2", "1.0.0-",
		"-java", "1.0.0-x86_64", "1.0.0-x86_64-gnu", "1.16.5.rc1",
		"1.0.0-2", "1.0.0-20240101", "1.0.0-2-linux", "1.0.0-rc1-linux", "1.0.0-rc.1-java", "1.0.0-beta-java", "1.0.0-pre2-x86_64-linux",
		"1.0.0-javascript", "1.0.0-linuxfix", "1.0.0-armv7l", "1.0.0-fix-for-linux",
	} {
		if version, platform := splitGemPlatform(v); version != v || platform != "" {
			t.Errorf("splitGemPlatform(%q) = (%q, %q), want the input unchanged and no platform", v, version, platform)
		}
	}
}

// A word that marks a pre-release is not a CPU name, alone or with a number.
func TestPrereleaseMarkerIsNotAGemCPU(t *testing.T) {
	for _, marker := range []string{
		"a", "alpha", "b", "beta", "c", "canary", "dev", "edge", "hotfix", "next", "nightly", "patch", "post",
		"pre", "prerelease", "preview", "rc", "snapshot", "test",
	} {
		for _, v := range []string{"1.0.0-" + marker + "-linux", "1.0.0-" + marker + "2-java"} {
			if _, platform := splitGemPlatform(v); platform != "" {
				t.Errorf("splitGemPlatform(%q) found platform %q, want none", v, platform)
			}
		}
	}
}

func TestCompareRubyGemsPlatformBuilds(t *testing.T) {
	for _, platform := range gemPlatformSuffixes {
		build := func(v string) string { return v + "-" + platform }
		cases := []struct {
			a, b string
			want int
		}{
			{build("1.16.5"), "1.16.5", 0},
			{build("1.16.5"), build("1.16.5"), 0},
			{build("1.16.5"), "1.16.4", 1},
			{build("1.16.4"), "1.16.5", -1},
			{build("1.16.5"), "1.16.5.rc1", 1}, // a platform build is the release, above its pre-release
			{build("1.16.5"), "1.16.5.1", -1},
			{build("1.16.10"), build("1.16.9"), 1},
		}
		for _, c := range cases {
			if got := sign(compareRubyGems(c.a, c.b)); got != c.want {
				t.Errorf("compareRubyGems(%q,%q)=%d want %d", c.a, c.b, got, c.want)
			}
			if got := sign(compareRubyGems(c.b, c.a)); got != -c.want {
				t.Errorf("compareRubyGems(%q,%q)=%d want %d (antisymmetry)", c.b, c.a, got, -c.want)
			}
		}
	}
	// Real pre-releases still sort below the release, written with a dot or a dash.
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.16.5.rc1", "1.16.5", -1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0-beta", "1.0.0", -1},
		{"1.16.5.rc1", "1.16.5.rc2", -1},
	} {
		if got := sign(compareRubyGems(c.a, c.b)); got != c.want {
			t.Errorf("compareRubyGems(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

// TestPlatformBuildsMatchTheirGemVersion runs the three advisories from the report: one fixed in 1.16.5, one
// introduced in 1.16.5, and one that lists 1.16.4 by name. Every platform build must get exactly the
// advisories of its plain version, for ranges and for listed versions.
func TestPlatformBuildsMatchTheirGemVersion(t *testing.T) {
	fixedIn := []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "1.16.5"}}}}
	introducedIn := []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "1.16.5"}}}}
	listed := []string{"1.16.4"}
	type verdict struct{ fixedIn, introducedIn, listed bool }
	want := map[string]verdict{
		"1.16.5": {fixedIn: false, introducedIn: true, listed: false},
		"1.16.4": {fixedIn: true, introducedIn: false, listed: true},
	}
	for base, expected := range want {
		versions := []string{base}
		for _, platform := range gemPlatformSuffixes {
			versions = append(versions, base+"-"+platform)
		}
		for _, v := range versions {
			got := verdict{
				fixedIn:      Affected("RubyGems", v, fixedIn, nil),
				introducedIn: Affected("RubyGems", v, introducedIn, nil),
				listed:       Affected("RubyGems", v, nil, listed),
			}
			if got != expected {
				t.Errorf("RubyGems %s: affected %+v, want %+v (the plain %s)", v, got, expected, base)
			}
			if !RangesEvaluable("RubyGems", v, fixedIn) {
				t.Errorf("RubyGems %s: ranges must stay evaluable", v)
			}
		}
	}
	// A real pre-release of the fixed version is still affected by the range that 1.16.5 fixes.
	if !Affected("RubyGems", "1.16.5.rc1", fixedIn, nil) {
		t.Error("1.16.5.rc1 sorts below 1.16.5 and must stay affected")
	}
}

func TestRubyGemsReleaseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1.16.5-x86_64-linux":   "1.16.5",
		"1.16.5-java":           "1.16.5",
		"1.16.5-x64-mingw-ucrt": "1.16.5",
		"1.16.5-arm64-darwin":   "1.16.5",
		"1.16.5":                "1.16.5",
		"1.0.0-rc1":             "1.0.0-rc1",
		"1.16.5.rc1":            "1.16.5.rc1",
	} {
		if got := RubyGemsReleaseVersion(in); got != want {
			t.Errorf("RubyGemsReleaseVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// An advisory entry that names a platform does not match another platform, and matches its own in any
// spelling Gem::Platform reads the same way. An entry without a platform matches every build.
func TestListedGemPlatformDoesNotMatchAnother(t *testing.T) {
	for _, c := range []struct {
		listed, version string
		want            bool
	}{
		{"1.16.4-java", "1.16.4-java", true},
		{"1.16.4-java", "1.16.4-jruby", true},
		{"v1.16.4-java", "1.16.4-java", true},
		{"1.16.4-java", "1.16.4", true}, // the platform is unknown, so it may be the Java build
		{"1.16.4-java", "1.16.5", false},
		{"1.16.4-java", "1.16.4-rc1", false},
		{"1.16.4-java", "1.16.4-x86_64-linux", false},
		{"1.16.4-java", "1.16.5-java", false},
		{"1.16-java", "1.16.0-java", true},
		{"1.16.4-x86_64-linux", "1.16.4-x86_64-linux-musl", false},
		{"1.16.4-i686-linux", "1.16.4-x86-linux", true},
		{"1.16.4-mswin32", "1.16.4-x86-mswin32", true},
		{"1.16.4-x86-mswin32-80", "1.16.4-mswin32-80", true},
		{"1.16.4-mswin32", "1.16.4-x64-mswin32", false},
		{"1.16.4-mswin64", "1.16.4-x86-mswin64", false},
		{"1.16.4-x86_64-darwin19", "1.16.4-x86_64-darwin-19", true},
		{"1.16.4-x86_64-darwin19", "1.16.4-x86_64-darwin-20", false},
		{"1.16.4", "1.16.4-java", true},
		{"1.16.4.rc1", "1.16.4-java", false},
	} {
		if got := AffectedVersionList("RubyGems", c.version, []string{c.listed}); got != c.want {
			t.Errorf("listed %q against %q = %v, want %v", c.listed, c.version, got, c.want)
		}
	}
	// Only RubyGems versions carry a platform.
	if !AffectedVersionList("npm", "1.0.0-java", []string{"1.0.0-java"}) || AffectedVersionList("npm", "1.0.0", []string{"1.0.0-java"}) {
		t.Error("npm matching changed")
	}
}

func TestSameGemBuild(t *testing.T) {
	for _, c := range [][4]string{
		{"RubyGems", "1.16.4-java", "1.16.5", "1.16.5-java"},
		{"RubyGems", "1.16.4-java", "1.16.5-java", "1.16.5-java"},
		{"RubyGems", "1.16.4", "1.16.5", "1.16.5"},
		{"RubyGems", "1.16.4-rc1", "1.16.5", "1.16.5"},
		{"npm", "1.16.4-java", "1.16.5", "1.16.5"},
	} {
		if got := SameGemBuild(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("SameGemBuild(%q, %q, %q) = %q, want %q", c[0], c[1], c[2], got, c[3])
		}
	}
}
