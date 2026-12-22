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
}

func TestSplitGemPlatform(t *testing.T) {
	for _, platform := range gemPlatformSuffixes {
		version, got := splitGemPlatform("1.16.5-" + platform)
		if version != "1.16.5" || got != platform {
			t.Errorf("splitGemPlatform(%q) = (%q, %q), want (1.16.5, %q)", "1.16.5-"+platform, version, got, platform)
		}
	}
	// A '-' suffix that is not a Gem::Platform string keeps its pre-release meaning.
	for _, v := range []string{
		"1.16.5", "1.0.0-rc1", "1.0.0-beta", "1.0.0-pre", "1.0-1", "1.0.0-alpha.2", "1.0.0-",
		"-java", "1.0.0-x86_64", "1.0.0-linux", "1.0.0-x86_64-gnu", "1.16.5.rc1",
	} {
		if version, platform := splitGemPlatform(v); version != v || platform != "" {
			t.Errorf("splitGemPlatform(%q) = (%q, %q), want the input unchanged and no platform", v, version, platform)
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
