package srcimports

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newGlobReader() *msbuildReader {
	return &msbuildReader{cancelled: func() bool { return false }}
}

func TestMSBuildRepeatedDirectoryGlobsAreBounded(t *testing.T) {
	pattern := newGlobReader().glob(strings.Repeat("**/", 1_300) + "b.props")
	if pattern == nil {
		t.Fatal("the pattern was not accepted")
	}
	file := strings.Repeat(strings.Repeat("d", 200)+"/", 15) + "a.props"
	start := time.Now()
	for range 32 {
		if pattern.MatchString(file) {
			t.Fatal("an unrelated import matched")
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("repeated directory wildcards took %v", elapsed)
	}
}

func TestMSBuildRepeatedDirectoryGlobsPreserveMatches(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		file    string
		want    bool
	}{
		{"**/**/b.props", "b.props", true},
		{"**/**/b.props", "a/b.props", true},
		{"**/**/b.props", "a/c/b.props", true},
		{"**/**/b.props", "a/c.props", false},
		{"a/**/**/b.props", "a/b.props", true},
		{"a/**/**/b.props", "a/c/d/b.props", true},
		{"a/**/**/b.props", "other/b.props", false},
		{"a/**/**", "a/", true},
		{"a/**/**", "a/c/d", true},
		{"a/**/**", "other/c/d", false},
		{"**/named/**/b.props", "a/b.props", false},
		{"**/named/**/b.props", "a/named/b.props", true},
		{"**/*/b.props", "b.props", false},
		{"**/*/b.props", "a/b.props", true},
		{"**/**x/b.props", "b.props", false},
		{"**/**x/b.props", "x/b.props", true},
		{"A/**/**/B.PROPS", "A/x/B.PROPS", true},
		{"A/**/**/B.PROPS", "a/x/B.PROPS", false},
		{"**/**/", "a/", true},
		{"**/**/", "a", false},
		{"?/**/**/b.props", "/b.props", false},
		{"?/**/**/b.props", "//b.props", false},
		{"?/**/**/b.props", "a/b.props", true},
		{"?/**/**/b.props", "ab/b.props", false},
		{"***", "abc", true},
		{"***", "a/bc", true},
		{"*/**", "a/b/c", true},
		{"*/**", "a", false},
		{"a/**/**/b/**/**/c", "a/x/b/y/z/c", true},
		{"a/**/**/b/**/**/c", "a/x/y/b/c", true},
		{"a/**/**/b/**/**/c", "a/x/y/b", false},
	} {
		if got := newGlobReader().glob(tc.pattern).MatchString(tc.file); got != tc.want {
			t.Errorf("%q matching %q = %v, want %v", tc.pattern, tc.file, got, tc.want)
		}
	}
}

func uncombinedGlob(pattern string) *regexp.Regexp {
	expression := regexp.QuoteMeta(pattern)
	expression = strings.NewReplacer(`\*\*/`, `(?:.*/)?`, `\*\*`, `.*`, `\*\.\*`, `[^/]*`, `\*`, `[^/]*`, `\?`, `[^/]`).Replace(expression)
	return regexp.MustCompile(`^` + expression + `$`)
}

func TestMSBuildRepeatedDirectoryGlobsMatchTheUncombinedExpression(t *testing.T) {
	fixed := []string{
		"**", "a/**", "**/a", "a/**/**/b", "**x/**", "***", "*/**",
		"A/**/**/B.PROPS", "a/**/**/B.props", "**/**x", "x**/**", "**x/**y",
		"**/**/", "a/**/**/", "**/**", "a/**/**/**/b", "**/**/*.props",
		"a/**/*/**/b", "?", "a/?/**/**/b", "**/**?/**", "a/**//**/b",
		"a/**/**/**/**/**/**/**/**", "a/**/**/../b", ".*/**/**/.*",
	}
	var patterns []string
	patterns = append(patterns, fixed...)
	components := []string{"**", "*", "a", "b", "**x", "x**", "?", "***", "A", ""}
	for _, x := range components {
		for _, y := range components {
			for _, z := range components {
				patterns = append(patterns, x+"/"+y+"/"+z)
			}
		}
	}
	for n := 1; n <= 8; n++ {
		run := strings.Repeat("**/", n)
		for _, tail := range []string{"b.props", "*", "b", "**", "**x", ""} {
			patterns = append(patterns, run+tail)
			patterns = append(patterns, "a/"+run+tail)
		}
	}
	patterns = append(patterns, strings.Repeat("**/", 1_300)+"b.props")

	longDir := strings.Repeat(strings.Repeat("d", 200)+"/", 15)
	paths := []string{
		"", "a", "a/", "a/b", "a//b", "/a", "abc", "a/bc", "x/b.props", "b.props",
		"a/b.props", "a/c/d/b.props", "a/named/b.props", "x/b.props", "a/x/B.PROPS",
		"a/x/B.props", ".hidden/x", "a/../b", "a/b/c", "a/x/b/y/z/c", "a/x/y/b/c",
		longDir + "b.props", longDir + "a.props",
	}
	rng := rand.New(rand.NewSource(1))
	segments := []string{"a", "b", "c", "x", "A", ".hidden", "...", "B.PROPS", "b.props", ""}
	for range 100 {
		var parts []string
		for range rng.Intn(5) {
			parts = append(parts, segments[rng.Intn(len(segments))])
		}
		paths = append(paths, strings.Join(parts, "/"))
	}
	for _, pattern := range patterns {
		old := uncombinedGlob(pattern)
		combined := newGlobReader().glob(pattern)
		if combined == nil {
			t.Fatalf("%q was not accepted", pattern)
		}
		for _, p := range paths {
			if got, want := combined.MatchString(p), old.MatchString(p); got != want {
				t.Errorf("%q matching %q = %v, uncombined expression gives %v", pattern, p, got, want)
			}
		}
	}
}

func TestMSBuildGlobLimitsAreCheckedBeforeCombining(t *testing.T) {
	b := newGlobReader()
	tooLong := strings.Repeat("**/", 3_000) + "b.props"
	if pattern := b.glob(tooLong); pattern != nil || !b.unclear {
		t.Errorf("too large pattern: got %v, unclear %v; want nil, true", pattern, b.unclear)
	}

	b = newGlobReader()
	b.work = maxMSBuildWork - 100
	spent := strings.Repeat("**/", 100) + "b.props"
	if pattern := b.glob(spent); pattern != nil || !b.unclear {
		t.Errorf("pattern over the remaining work budget: got %v, unclear %v; want nil, true", pattern, b.unclear)
	}
}
