//go:build cgo

package astwalk

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// TestCanonicalLiteralKeyEquality checks literal pairs against Python's own key equality: two keys
// collide when a == b and hash(a) == hash(b), which for the literals here is equality of value.
func TestCanonicalLiteralKeyEquality(t *testing.T) {
	for _, tc := range []struct {
		name, a, b string
		same       bool
	}{
		{"hex and decimal", "0x10", "16", true},
		{"decimal and hex", "16", "0x10", true},
		{"upper hex prefix", "0X10", "16", true},
		{"hex digits case", "0xff", "0XFF", true},
		{"binary with separator", "0b1_0000", "16", true},
		{"octal", "0o20", "16", true},
		{"upper octal prefix", "0O20", "0x10", true},
		{"separated decimal", "1_6", "16", true},
		{"separator after prefix", "0x_10", "16", true},
		{"zero spellings", "00", "0", true},
		{"int and integral float", "16", "16.0", true},
		{"float spellings", "0.1", "0.10", true},
		{"leading point float", ".5", "0.5", true},
		{"exponent float and int", "1e3", "1000", true},
		{"negative zero float and zero", "-0.0", "0", true},
		{"negative hex and decimal", "-0x10", "-16", true},
		{"true and one", "True", "1", true},
		{"false and zero", "False", "0x0", true},
		{"quote styles", "'a'", `"a"`, true},
		{"none", "None", "None", true},
		{"distinct hex and decimal", "0x10", "17", false},
		{"sign matters", "-16", "16", false},
		{"numeric-looking string", "'16'", "16", false},
		{"hex-looking string", "'0x10'", "16", false},
		{"adjacent integers above float range", "9007199254740993", "9007199254740992", false},
		{"adjacent hex above float range", "0x20000000000001", "0x20000000000000", false},
		{"large int and nearest float", "9007199254740993", "9007199254740993.0", false},
		{"non-integral float and int", "16.5", "16", false},
		{"none and zero", "None", "0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ka, oka := canonicalLiteralKey(tc.a)
			kb, okb := canonicalLiteralKey(tc.b)
			if !oka || !okb {
				t.Fatalf("both literals must be supported: %q ok=%v, %q ok=%v", tc.a, oka, tc.b, okb)
			}
			if got := ka == kb; got != tc.same {
				t.Fatalf("%q (%s) vs %q (%s): same=%v, want %v", tc.a, ka, tc.b, kb, got, tc.same)
			}
		})
	}
}

// Names and expressions are never evaluated, so they cannot collide on a guessed value.
func TestCanonicalLiteralKeyRejectsUnsupported(t *testing.T) {
	for _, s := range []string{
		"x", "inf", "Infinity", "nan", "NaN", "2**4", "1 + 15", "f(16)", "1j", "010", "0x", "0b2", "0o8",
		"1__0", "_16", "16_", "0x10p0", "1e400", "-", "", ".", "e5", "1e",
	} {
		if k, ok := canonicalLiteralKey(s); ok {
			t.Errorf("canonicalLiteralKey(%q) = %q, want unsupported", s, k)
		}
	}
}

func TestQualityForPythonDuplicateDictKeyValues(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      int
	}{
		{"hex then decimal", "values = {0x10: 'a', 16: 'b'}\n", 1},
		{"decimal then hex", "values = {16: 'a', 0x10: 'b'}\n", 1},
		{"binary octal separated", "values = {0b1_0000: 'a', 0o20: 'b', 1_6: 'c'}\n", 1},
		{"distinct integers", "values = {0x10: 'a', 17: 'b'}\n", 0},
		{"numeric-looking strings", "values = {'16': 'a', 16: 'b', '0x10': 'c'}\n", 0},
		{"adjacent large integers", "values = {9007199254740993: 'a', 9007199254740992: 'b'}\n", 0},
		{"bool and int", "values = {True: 'a', 1: 'b'}\n", 1},
		{"unsupported expression", "values = {2**4: 'a', 16: 'b'}\n", 0},
		{"names are not values", "values = {inf: 'a', Infinity: 'b'}\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "keys.py", tc.src)
			res, err := QualityFor(context.Background(), root)
			if err != nil {
				t.Fatalf("QualityFor: %v", err)
			}
			n := 0
			for _, f := range res.Findings {
				if f.Rule != "python-duplicate-dict-key" {
					continue
				}
				n++
				if f.Line != 1 {
					t.Errorf("finding line = %d, want 1: %+v", f.Line, f)
				}
			}
			if n != tc.want {
				t.Fatalf("python-duplicate-dict-key findings = %d, want %d: %+v", n, tc.want, res.Findings)
			}
		})
	}
}

// The finding points at the later key that overwrites the earlier value. Columns are byte offsets, so
// the reported range must slice exactly that key out of the source line, including after non-ASCII text.
func TestQualityForPythonDuplicateDictKeyRange(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      bool
		line      int
		key       string
	}{
		{"hex then decimal", "data = {0x20: 1, 32: 2}\n", true, 1, "32"},
		{"distinct second key", "data = {0x20: 1, 33: 2}\n", false, 0, ""},
		{"later key on its own line", "data = {\n    'a': 1,\n    'b': 2,\n    'a': 3,\n}\n", true, 4, "'a'"},
		{"non-ascii prefix", "données = {'é': 1, \"é\": 2}\n", true, 1, `"é"`},
		{"astral prefix", "x = {'😀': 1, '😀': 2}\n", true, 1, "'😀'"},
		{"third key repeats the first", "d = {1: 'a', 2: 'b', 0x1: 'c'}\n", true, 1, "0x1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "keys.py", tc.src)
			res, err := QualityFor(context.Background(), root)
			if err != nil {
				t.Fatalf("QualityFor: %v", err)
			}
			var got []QualityFinding
			for _, f := range res.Findings {
				if f.Rule == "python-duplicate-dict-key" {
					got = append(got, f)
				}
			}
			if !tc.want {
				if len(got) != 0 {
					t.Fatalf("findings = %+v, want none", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("findings = %+v, want one", got)
			}
			f := got[0]
			if f.Line != tc.line || f.EndLine != tc.line || f.StartColumn == nil || f.EndColumn == nil {
				t.Fatalf("range = line %d..%d cols %v..%v, want line %d with columns", f.Line, f.EndLine, f.StartColumn, f.EndColumn, tc.line)
			}
			lines := strings.Split(tc.src, "\n")
			text := lines[f.Line-1][*f.StartColumn:*f.EndColumn]
			if text != tc.key {
				t.Fatalf("selected %q (cols %d..%d), want %q", text, *f.StartColumn, *f.EndColumn, tc.key)
			}
		})
	}
}

// Running the rule twice over the same tree must give the same record, so identity and SARIF bytes are
// stable across exports.
func TestQualityForPythonDuplicateDictKeyRangeIsStable(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "keys.py", "data = {\n    'a': 1,\n    'a': 2,\n}\n")
	first, err := QualityFor(context.Background(), root)
	if err != nil {
		t.Fatalf("QualityFor: %v", err)
	}
	second, err := QualityFor(context.Background(), root)
	if err != nil {
		t.Fatalf("QualityFor: %v", err)
	}
	if !reflect.DeepEqual(first.Findings, second.Findings) {
		t.Fatalf("findings differ between runs:\n%+v\n%+v", first.Findings, second.Findings)
	}
}
