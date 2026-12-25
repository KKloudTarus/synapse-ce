package gosum

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// Two distinct valid h1 values (base64 of 32 bytes each).
const (
	sumA = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	sumB = "h1:LCa0ykoHnAnN0YO0amhOKjgsoKD3k+8Mw3Ct4hT5Ioc="
)

func TestContentSums(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want map[string]string
	}{
		{"content line kept, go.mod line skipped", "a v1.0.0 " + sumA + "\na v1.0.0/go.mod " + sumB + "\n", map[string]string{"a@v1.0.0": sumA}},
		{"manifest-only entry yields nothing", "a v1.0.0/go.mod " + sumA + "\n", map[string]string{}},
		{"malformed values dropped", "a v1.0.0 h1:short\nb v1.0.0 h2:" + strings.TrimPrefix(sumA, "h1:") + "\nc v1.0.0\nd 1.0.0 " + sumA + "\n", map[string]string{}},
		{"conflicting declarations yield no checksum", "a v1.0.0 " + sumA + "\na v1.0.0 " + sumB + "\na v1.0.0 " + sumA + "\n", map[string]string{"a@v1.0.0": ""}},
		{"duplicate identical line kept", "a v1.0.0 " + sumA + "\na v1.0.0 " + sumA + "\n", map[string]string{"a@v1.0.0": sumA}},
		{"versions stay separate", "a v1.0.0 " + sumA + "\na v1.1.0 " + sumB + "\n", map[string]string{"a@v1.0.0": sumA, "a@v1.1.0": sumB}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ContentSums([]byte(tc.in)); !maps.Equal(got, tc.want) {
				t.Fatalf("ContentSums = %v, want %v", got, tc.want)
			}
			// Line order never changes the result.
			lines := strings.Split(strings.TrimSpace(tc.in), "\n")
			slices.Reverse(lines)
			if got := ContentSums([]byte(strings.Join(lines, "\n"))); !maps.Equal(got, tc.want) {
				t.Fatalf("reordered ContentSums = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReplacementsAndLookup(t *testing.T) {
	gomod := `module app

require (
	a v1.0.0
	b v1.0.0
	c v1.0.0
	d v1.0.0
	e v1.0.0
	f v1.0.0
	q v1.0.0
)

replace a => ../local/a
replace b v1.0.0 => example.org/b v1.2.0 // pinned fork
replace (
	c v0.9.0 => example.org/c v0.9.1
)
replace e => example.org/e v2.0.0
replace f v1.0.0 => f v1.1.0
replace q => "example.org/q" v1.2.0
`
	sums := ContentSums([]byte("a v1.0.0 " + sumA + "\nb v1.0.0 " + sumA + "\nc v1.0.0 " + sumA + "\nd v1.0.0 " + sumB + "\ne v1.0.0 " + sumA + "\nf v1.0.0 " + sumA + "\nq v1.0.0 " + sumA +
		"\nexample.org/b v1.2.0 " + sumB + "\nexample.org/e v2.0.0 " + sumB + "\nf v1.1.0 " + sumB + "\nexample.org/q v1.2.0 " + sumB + "\n"))
	replaced := ParseReplacements([]byte(gomod))
	for _, tc := range []struct {
		name, path, version, wantH1, wantModule string
	}{
		{"local replacement: source unknown", "a", "v1.0.0", "", ""},
		{"versioned replacement of this exact version", "b", "v1.0.0", sumB, "example.org/b@v1.2.0"},
		{"the replace names another version", "c", "v1.0.0", sumA, ""},
		{"not replaced", "d", "v1.0.0", sumB, ""},
		{"no line for this version", "d", "v1.1.0", "", ""},
		{"unversioned LHS with versioned target", "e", "v1.0.0", sumB, "example.org/e@v2.0.0"},
		{"same-path version-only replacement", "f", "v1.0.0", sumB, "f@v1.1.0"},
		{"quoted versioned target", "q", "v1.0.0", sumB, "example.org/q@v1.2.0"},
		{"unknown module", "zz", "v1.0.0", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h1, module := Lookup(sums, replaced, tc.path, tc.version)
			if h1 != tc.wantH1 || module != tc.wantModule {
				t.Errorf("Lookup(%s@%s) = (%q, %q), want (%q, %q)", tc.path, tc.version, h1, module, tc.wantH1, tc.wantModule)
			}
		})
	}
	if h1, module := Lookup(nil, nil, "d", "v1.0.0"); h1 != "" || module != "" {
		t.Errorf("nil inputs = (%q, %q), want empty", h1, module)
	}
}

func TestLookupExactVersionBeatsWildcard(t *testing.T) {
	gomod := `module app

replace g => example.org/g v2.0.0
replace g v1.0.0 => ../local/g
replace h => ../local/h
replace h v1.0.0 => example.org/h v1.1.0
`
	sums := ContentSums([]byte("g v1.0.0 " + sumA + "\nexample.org/g v2.0.0 " + sumB + "\nh v1.0.0 " + sumA + "\nexample.org/h v1.1.0 " + sumB + "\n"))
	replaced := ParseReplacements([]byte(gomod))
	for _, tc := range []struct {
		name, path, version, wantH1, wantModule string
	}{
		{"exact local replace beats wildcard versioned", "g", "v1.0.0", "", ""},
		{"wildcard versioned applies to another version", "g", "v1.1.0", sumB, "example.org/g@v2.0.0"},
		{"exact versioned replace beats wildcard local", "h", "v1.0.0", sumB, "example.org/h@v1.1.0"},
		{"wildcard local applies to another version", "h", "v1.1.0", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h1, module := Lookup(sums, replaced, tc.path, tc.version)
			if h1 != tc.wantH1 || module != tc.wantModule {
				t.Errorf("Lookup(%s@%s) = (%q, %q), want (%q, %q)", tc.path, tc.version, h1, module, tc.wantH1, tc.wantModule)
			}
		})
	}
}

func TestLookupLocalReplacementNeverFallsBack(t *testing.T) {
	gomod := "module app\n\n" +
		"replace a => ./dir\n" +
		"replace b => ../dir\n" +
		"replace c => /abs/dir\n" +
		"replace d => \"./my dir\"\n" +
		"replace e => `C:\\work\\e`\n" +
		"replace f => ../my v1.0.0\n" +
		"replace g => `../my dir`\n"
	sums := ContentSums([]byte("a v1.0.0 " + sumA + "\nb v1.0.0 " + sumA + "\nc v1.0.0 " + sumA + "\nd v1.0.0 " + sumA + "\ne v1.0.0 " + sumA + "\nf v1.0.0 " + sumA + "\ng v1.0.0 " + sumA + "\n"))
	replaced := ParseReplacements([]byte(gomod))
	for _, path := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		t.Run(path, func(t *testing.T) {
			h1, module := Lookup(sums, replaced, path, "v1.0.0")
			if h1 != "" || module != "" {
				t.Errorf("Lookup(%s@v1.0.0) = (%q, %q), want empty", path, h1, module)
			}
		})
	}
}

func TestLookupVersionedReplacementNeedsTargetSum(t *testing.T) {
	gomod := `module app

replace a v1.0.0 => example.org/a v1.0.1
replace b v1.0.0 => example.org/b v1.0.1
replace c v1.0.0 => example.org/c v1.0.1
replace d v1.0.0 => example.org/d v1.0.1
`
	sums := ContentSums([]byte("a v1.0.0 " + sumA + "\nb v1.0.0 " + sumA + "\nc v1.0.0 " + sumA + "\nd v1.0.0 " + sumA + "\n" +
		"example.org/b v1.0.1/go.mod " + sumB + "\n" +
		"example.org/c v1.0.1 h1:short\n" +
		"example.org/d v1.0.1 " + sumB + "\n" +
		"example.org/d v1.0.1 " + sumA + "\n"))
	replaced := ParseReplacements([]byte(gomod))
	for _, path := range []string{"a", "b", "c", "d"} {
		t.Run(path, func(t *testing.T) {
			h1, module := Lookup(sums, replaced, path, "v1.0.0")
			if h1 != "" || module != "" {
				t.Errorf("Lookup(%s@v1.0.0) = (%q, %q), want empty", path, h1, module)
			}
		})
	}
}

func TestLookupConflictingReplacementsStayUnknown(t *testing.T) {
	gomod := `module app

replace dup v1.0.0 => example.org/a v1.0.0
replace dup v1.0.0 => example.org/b v1.0.0
replace same v1.0.0 => example.org/same v1.0.1
replace same v1.0.0 => example.org/same v1.0.1
`
	sums := ContentSums([]byte("dup v1.0.0 " + sumA + "\nexample.org/a v1.0.0 " + sumA + "\nexample.org/b v1.0.0 " + sumB + "\n" +
		"example.org/same v1.0.1 " + sumB + "\n"))
	replaced := ParseReplacements([]byte(gomod))
	if h1, module := Lookup(sums, replaced, "dup", "v1.0.0"); h1 != "" || module != "" {
		t.Errorf("conflicting replacement = (%q, %q), want empty", h1, module)
	}
	if h1, module := Lookup(sums, replaced, "same", "v1.0.0"); h1 != sumB || module != "example.org/same@v1.0.1" {
		t.Errorf("identical duplicate replacement = (%q, %q), want (%q, %q)", h1, module, sumB, "example.org/same@v1.0.1")
	}
}

func TestLookupReplacementsAreNotTransitive(t *testing.T) {
	gomod := `module app

replace a => b v1.0.0
replace b => c v2.0.0
`
	sums := ContentSums([]byte("b v1.0.0 " + sumA + "\nc v2.0.0 " + sumB + "\n"))
	replaced := ParseReplacements([]byte(gomod))
	if h1, module := Lookup(sums, replaced, "a", "v1.0.0"); h1 != sumA || module != "b@v1.0.0" {
		t.Errorf("Lookup(a@v1.0.0) = (%q, %q), want (%q, %q)", h1, module, sumA, "b@v1.0.0")
	}
	if h1, module := Lookup(sums, replaced, "b", "v1.0.0"); h1 != sumB || module != "c@v2.0.0" {
		t.Errorf("Lookup(b@v1.0.0) = (%q, %q), want (%q, %q)", h1, module, sumB, "c@v2.0.0")
	}
}

// A target the parser cannot read still marks the module as replaced, so the original coordinate's sum is
// never attributed to it.
func TestLookupUnreadableReplacementTargetStaysUnknown(t *testing.T) {
	gomod := "module app\n\n" +
		"replace a => \"../unclosed\n" +
		"replace b v1.0.0 => `example.org/b v1.0.1\n"
	sums := ContentSums([]byte("a v1.0.0 " + sumA + "\nb v1.0.0 " + sumA + "\nexample.org/b v1.0.1 " + sumB + "\n"))
	replaced := ParseReplacements([]byte(gomod))
	for _, path := range []string{"a", "b"} {
		if h1, module := Lookup(sums, replaced, path, "v1.0.0"); h1 != "" || module != "" {
			t.Errorf("Lookup(%s@v1.0.0) = (%q, %q), want empty", path, h1, module)
		}
	}
}

// The replace keyword may be followed by any whitespace; a longer word that only starts with it is not the
// keyword, and a comment never opens or fills a directive.
func TestParseReplacementsKeywordWhitespace(t *testing.T) {
	gomod := "module app\n\n" +
		"replace\ta v1.0.0 => b v2.0.0\n" +
		"replace  c v1.0.0 => b v2.0.0\n" +
		"replace\t(\n\td v1.0.0 => b v2.0.0\n)\n" +
		"replace  ( // forks\n\te v1.0.0 => b v2.0.0\n)\n" +
		"replaceX f v1.0.0 => b v2.0.0\n" +
		"replacements(\n\tg v1.0.0 => b v2.0.0\n)\n" +
		"// replace h v1.0.0 => b v2.0.0\n" +
		"replace // i v1.0.0 => b v2.0.0\n"
	var sums strings.Builder
	for _, path := range []string{"a", "c", "d", "e", "f", "g", "h", "i"} {
		sums.WriteString(path + " v1.0.0 " + sumA + "\n")
	}
	sums.WriteString("b v2.0.0 " + sumB + "\n")
	replaced := ParseReplacements([]byte(gomod))
	for _, tc := range []struct{ path, wantH1, wantModule string }{
		{"a", sumB, "b@v2.0.0"},
		{"c", sumB, "b@v2.0.0"},
		{"d", sumB, "b@v2.0.0"},
		{"e", sumB, "b@v2.0.0"},
		{"f", sumA, ""},
		{"g", sumA, ""},
		{"h", sumA, ""},
		{"i", sumA, ""},
	} {
		if h1, module := Lookup(ContentSums([]byte(sums.String())), replaced, tc.path, "v1.0.0"); h1 != tc.wantH1 || module != tc.wantModule {
			t.Errorf("Lookup(%s@v1.0.0) = (%q, %q), want (%q, %q)", tc.path, h1, module, tc.wantH1, tc.wantModule)
		}
	}
}

func TestParseReplacementsDecodesPathsLikeGoMod(t *testing.T) {
	for name, tc := range map[string]struct{ directive, path, wantH1, wantModule string }{
		"escaped module path":           {`replace "\x61" => ../local`, "a", "", ""},
		"escaped target path":           {`replace a => "\x62" v2.0.0`, "a", sumB, "b@v2.0.0"},
		"raw quoted paths":              {"replace `a` => `b` v2.0.0", "a", sumB, "b@v2.0.0"},
		"invalid escape in target":      {`replace a => "\q" v2.0.0`, "a", "", ""},
		"module named replace in block": {"replace (\n\treplace => ../local\n)", "replace", "", ""},
		"short replaced version":        {"replace a v1.0 => b v2.0.0", "a", "", ""},
		"replaced version with build":   {"replace a v1.0.0+meta => ../local", "a", "", ""},
		"replaced branch":               {"replace a master => ../local", "a", "", ""},
		"module named replace":          {"replace replace => b v2.0.0", "replace", sumB, "b@v2.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			sums := ContentSums([]byte(tc.path + " v1.0.0 " + sumA + "\nb v2.0.0 " + sumB + "\n"))
			h1, module := Lookup(sums, ParseReplacements([]byte(tc.directive+"\n")), tc.path, "v1.0.0")
			if h1 != tc.wantH1 || module != tc.wantModule {
				t.Errorf("Lookup = (%q, %q), want (%q, %q)", h1, module, tc.wantH1, tc.wantModule)
			}
		})
	}
}
