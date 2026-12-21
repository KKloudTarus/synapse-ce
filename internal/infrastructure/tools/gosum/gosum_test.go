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
		{"conflicting declarations yield nothing", "a v1.0.0 " + sumA + "\na v1.0.0 " + sumB + "\na v1.0.0 " + sumA + "\n", map[string]string{}},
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
)

replace a => ../local/a
replace b v1.0.0 => example.org/b v1.2.0 // pinned fork
replace (
	c v0.9.0 => example.org/c v0.9.1
)
`
	sums := ContentSums([]byte("a v1.0.0 " + sumA + "\nb v1.0.0 " + sumA + "\nc v1.0.0 " + sumA + "\nd v1.0.0 " + sumB + "\nexample.org/b v1.2.0 " + sumB + "\n"))
	replaced := ParseReplacements([]byte(gomod))
	for _, tc := range []struct {
		path, version, want string
	}{
		{"a", "v1.0.0", ""},   // local replacement: source unknown
		{"b", "v1.0.0", ""},   // versioned replacement of this exact version
		{"c", "v1.0.0", sumA}, // the replace names another version
		{"d", "v1.0.0", sumB}, // not replaced
		{"d", "v1.1.0", ""},   // no line for this version
		{"zz", "v1.0.0", ""},  // unknown module
	} {
		if got := Lookup(sums, replaced, tc.path, tc.version); got != tc.want {
			t.Errorf("Lookup(%s@%s) = %q, want %q", tc.path, tc.version, got, tc.want)
		}
	}
	if Lookup(nil, nil, "d", "v1.0.0") != "" {
		t.Error("nil inputs must yield no checksum")
	}
}
