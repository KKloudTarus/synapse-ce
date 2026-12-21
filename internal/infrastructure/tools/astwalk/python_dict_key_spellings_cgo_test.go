//go:build cgo

package astwalk

import (
	"context"
	"fmt"
	"testing"
)

// pythonDictKeyFindings scans one one-line dictionary and returns this rule's findings.
func pythonDictKeyFindings(t *testing.T, src string) []QualityFinding {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "keys.py", src)
	res, err := QualityFor(context.Background(), root)
	if err != nil {
		t.Fatalf("QualityFor: %v", err)
	}
	var out []QualityFinding
	for _, f := range res.Findings {
		if f.Rule == "python-duplicate-dict-key" {
			out = append(out, f)
		}
	}
	return out
}

// TestPythonDictKeyEquivalentSpellings pins the acceptance panel: every equal pair is reported once at
// line 1, and every distinct control is silent. CPython 3.13 ast.literal_eval was run on each pair
// before scoring; the expected key values come from that interpreter, not from this implementation.
func TestPythonDictKeyEquivalentSpellings(t *testing.T) {
	for _, tc := range []struct {
		name, left, right string
		duplicate         bool
	}{
		{"grouped hex and decimal", "(0x20)", "32", true},
		{"grouped hex and decimal control", "(0x20)", "33", false},
		{"nested negative group", "((-32))", "-32", true},
		{"nested negative group control", "((-32))", "32", false},
		{"binary and grouped decimal", "0b100000", "(32)", true},
		{"binary and grouped decimal control", "0b100000", "(33)", false},
		{"grouped negative zero float", "(-0.0)", "0", true},
		{"grouped negative zero float control", "(-0.0)", "1", false},
		{"spaced negative sign", "- 32", "-32", true},
		{"spaced negative sign control", "- 32", "32", false},
		{"spaced positive hex sign", "+ 0x20", "32", true},
		{"spaced positive hex sign control", "+ 0x20", "33", false},
		{"spaced negative zero float", "- 0.0", "0", true},
		{"spaced negative zero float control", "- 0.0", "1", false},
		{"spaced negative binary sign", "- 0b100000", "-32", true},
		{"spaced negative binary sign control", "- 0b100000", "32", false},
		{"hex escape and text", `'\x61'`, "'a'", true},
		{"hex escape and text control", `'\x61'`, "'b'", false},
		{"unicode escape and text", `'\u0062'`, "'b'", true},
		{"unicode escape and text control", `'\u0062'`, "'c'", false},
		{"raw prefix and text", `r'abc'`, "'abc'", true},
		{"raw prefix and text control", `r'abc'`, "'abd'", false},
		{"unicode prefix and text", `u'abc'`, "'abc'", true},
		{"unicode prefix and text control", `u'abc'`, "'abd'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := fmt.Sprintf("data = {%s: 1, %s: 2}\n", tc.left, tc.right)
			findings := pythonDictKeyFindings(t, src)
			if tc.duplicate {
				if len(findings) != 1 {
					t.Fatalf("findings = %d, want exactly 1: %+v (source %q)", len(findings), findings, src)
				}
				if findings[0].Line != 1 {
					t.Fatalf("finding line = %d, want 1: %+v", findings[0].Line, findings[0])
				}
				return
			}
			if len(findings) != 0 {
				t.Fatalf("findings = %d, want none: %+v (source %q)", len(findings), findings, src)
			}
		})
	}
}

// TestPythonDictKeySpellingEdges covers the focused cases around the panel: nested signs, signed
// bools, raw versus decoded text, non-ASCII escapes, malformed or unsupported literals,
// text/bytes/number separation and repeated dynamic keys. Unsupported spellings stay unclassified,
// so they never report a duplicate.
func TestPythonDictKeySpellingEdges(t *testing.T) {
	for _, tc := range []struct {
		name, left, right string
		duplicate         bool
	}{
		{"double negative", "--32", "32", true},
		{"sign around group", "- (32)", "-32", true},
		{"sign around nested group", "(- (0x20))", "-32", true},
		{"double unary plus", "+ + 32", "32", true},
		{"double negative in group", "-(-32)", "32", true},
		{"raw text equals plain text", `r'a'`, "'a'", true},
		{"repeated raw key", `r'\x61'`, `r'\x61'`, true},
		{"raw backslash is not a decoded escape", `r'\x61'`, "'a'", false},
		{"raw newline is not a decoded newline", `r'\n'`, `'\n'`, false},
		{"unicode escape and literal character", `'\u00e9'`, "'é'", true},
		{"byte escape and literal character", `'\xe9'`, "'é'", true},
		{"octal escape and text", `'\101'`, "'A'", true},
		{"wide octal escape", `'\400'`, "'Ā'", true},
		{"wide unicode escape", `'\U0001F600'`, "'😀'", true},
		{"unicode escape consumes exactly eight digits", `'\U000000611'`, "'a1'", true},
		{"named escape is unsupported", `'\N{BULLET}'`, `'\N{BULLET}'`, false},
		{"malformed hex escape", `'\xZZ'`, `'\xZZ'`, false},
		{"malformed hex escape with underscore", `'\x6_1'`, `'\x6_1'`, false},
		{"short unicode escape", `'\u061'`, `'\u061'`, false},
		{"short wide unicode escape", `'\U000061'`, `'\U000061'`, false},
		{"triple quoted text equals single quoted text", `'''abc'''`, "'abc'", true},
		{"double triple quoted text equals single quoted text", `"""abc"""`, "'abc'", true},
		{"triple quoted text control", `'''abc'''`, "'abd'", false},
		{"adjacent text is unsupported", `'a' 'b'`, "'ab'", false},
		{"interpolated text is unsupported", "f'{x}'", "f'{x}'", false},
		{"bytes are unsupported", `b'\x61'`, `b'a'`, false},
		{"bytes and text stay distinct", `b'\x61'`, "'a'", false},
		{"names stay distinct", "x", "x", false},
		{"calls stay distinct", "f()", "f()", false},
		{"computed expressions stay distinct", "1 + 1", "2", false},
		{"bitwise not stays distinct", "~5", "-6", false},
		{"plus on True is a number", "+True", "1", true},
		{"plus on True control", "+True", "2", false},
		{"minus True is minus one", "-True", "-1", true},
		{"minus True control", "-True", "1", false},
		{"minus False is zero", "-False", "0", true},
		{"signed text is unsupported", "- 'a'", "'a'", false},
		{"plus on text is unsupported", "+ 'a'", "'a'", false},
		{"double minus on grouped text is unsupported", "--('a')", "'a'", false},
		{"plus on None is unsupported", "+None", "None", false},
		{"numeric text is not a number", "'16'", "16", false},
		{"bool and integer still collide", "True", "1", true},
		{"false and zero still collide", "False", "0", true},
		{"none still collides", "None", "None", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := fmt.Sprintf("data = {%s: 1, %s: 2}\n", tc.left, tc.right)
			findings := pythonDictKeyFindings(t, src)
			if tc.duplicate {
				if len(findings) != 1 {
					t.Fatalf("findings = %d, want exactly 1: %+v (source %q)", len(findings), findings, src)
				}
				if findings[0].Line != 1 {
					t.Fatalf("finding line = %d, want 1: %+v", findings[0].Line, findings[0])
				}
				return
			}
			if len(findings) != 0 {
				t.Fatalf("findings = %d, want none: %+v (source %q)", len(findings), findings, src)
			}
		})
	}
}
