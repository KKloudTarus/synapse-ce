package ast

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/export"
)

const dictKeyRule = "python-duplicate-dict-key"

// dictKeyWire is the record the sidecar emits for a repeated key: byte columns of the later key, which
// is the last occurrence of key on line.
func dictKeyWire(t *testing.T, src string, line int, key string) string {
	t.Helper()
	text := strings.Split(src, "\n")[line-1]
	start := strings.LastIndex(text, key)
	if start < 0 {
		t.Fatalf("key %q not on line %d", key, line)
	}
	return fmt.Sprintf(`{"findings":[{"kind":"reliability","rule":%q,"severity":"medium","title":"Duplicate dictionary key","description":"d","file":"keys.py","line":%d,"end_line":%d,"start_column":%d,"end_column":%d}]}`,
		dictKeyRule, line, line, start, start+len(key))
}

// exportDictKey runs a sidecar record through the provider, the code-quality producer and the SARIF
// exporter, reading source lines from root the way the CLI quality command does.
func exportDictKey(t *testing.T, root, wire string) (finding.Finding, export.SARIFResult, []byte) {
	t.Helper()
	p := New("synapse-ast").WithRunner(fakeRunner{stdout: []byte(wire)})
	findings, err := codequality.New(codeanalysis.New(), codequality.WithStructuralAnalyzer(p)).Analyze(t.Context(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	var keyed []finding.Finding
	for _, f := range findings {
		if f.RuleKey == dictKeyRule {
			keyed = append(keyed, f)
		}
	}
	if len(keyed) != 1 {
		t.Fatalf("findings = %+v, want one %s", keyed, dictKeyRule)
	}
	out, err := export.MarshalSARIF(keyed, "test", export.SARIFOptions{SourceLine: testSourceLines(root)})
	if err != nil {
		t.Fatalf("marshal sarif: %v", err)
	}
	var log export.SARIFLog
	if err := json.Unmarshal(out, &log); err != nil {
		t.Fatalf("decode sarif: %v", err)
	}
	return keyed[0], log.Runs[0].Results[0], out
}

func testSourceLines(root string) func(string, int) (string, bool) {
	return func(file string, line int) (string, bool) {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			return "", false
		}
		lines := strings.Split(string(data), "\n")
		if line < 1 || line > len(lines) {
			return "", false
		}
		return lines[line-1], true
	}
}

// utf16Slice returns the text a SARIF region selects: one-based UTF-16 columns, end exclusive.
func utf16Slice(line string, startColumn, endColumn int) string {
	units := utf16.Encode([]rune(line))
	if startColumn < 1 || endColumn < startColumn || endColumn-1 > len(units) {
		return "<out of range>"
	}
	return string(utf16.Decode(units[startColumn-1 : endColumn-1]))
}

func TestDuplicateDictKeySARIFRegionSelectsTheLaterKey(t *testing.T) {
	for _, tc := range []struct {
		name, src, key string
		line           int
		startColumn    int
	}{
		{"issue example", "data = {0x20: 1, 32: 2}\n", "32", 1, 18},
		{"later key on its own line", "data = {\n    'a': 1,\n    'b': 2,\n    'a': 3,\n}\n", "'a'", 4, 5},
		{"non-ascii prefix", "données = {'é': 1, \"é\": 2}\n", `"é"`, 1, 20},
		{"astral prefix counts two units", "x = {'😀': 1, '😀': 2}\n", "'😀'", 1, 15},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "keys.py"), []byte(tc.src), 0o600); err != nil {
				t.Fatal(err)
			}
			_, result, _ := exportDictKey(t, root, dictKeyWire(t, tc.src, tc.line, tc.key))
			region := result.Locations[0].PhysicalLocation.Region
			if region == nil || region.StartLine != tc.line || region.EndLine != tc.line || region.StartColumn != tc.startColumn {
				t.Fatalf("region = %+v, want line %d starting at column %d", region, tc.line, tc.startColumn)
			}
			text := strings.Split(tc.src, "\n")[tc.line-1]
			if got := utf16Slice(text, region.StartColumn, region.EndColumn); got != tc.key {
				t.Fatalf("region selects %q, want %q", got, tc.key)
			}
		})
	}
}

// A record from an older sidecar, or one with an incomplete range, exports with its line only. The
// finding identity is the same either way, so a more precise record does not duplicate an old one.
func TestDuplicateDictKeyLegacyRecordKeepsLineOnlyRegion(t *testing.T) {
	src := "data = {0x20: 1, 32: 2}\n"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "keys.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	ranged, rangedResult, rangedOut := exportDictKey(t, root, dictKeyWire(t, src, 1, "32"))
	for name, wire := range map[string]string{
		"no columns":      fmt.Sprintf(`{"findings":[{"kind":"reliability","rule":%q,"severity":"medium","title":"Duplicate dictionary key","description":"d","file":"keys.py","line":1}]}`, dictKeyRule),
		"start only":      fmt.Sprintf(`{"findings":[{"kind":"reliability","rule":%q,"severity":"medium","title":"Duplicate dictionary key","description":"d","file":"keys.py","line":1,"end_line":1,"start_column":17}]}`, dictKeyRule),
		"inverted":        fmt.Sprintf(`{"findings":[{"kind":"reliability","rule":%q,"severity":"medium","title":"Duplicate dictionary key","description":"d","file":"keys.py","line":1,"end_line":1,"start_column":19,"end_column":17}]}`, dictKeyRule),
		"end before line": fmt.Sprintf(`{"findings":[{"kind":"reliability","rule":%q,"severity":"medium","title":"Duplicate dictionary key","description":"d","file":"keys.py","line":2,"end_line":1,"start_column":1,"end_column":2}]}`, dictKeyRule),
	} {
		t.Run(name, func(t *testing.T) {
			legacy, result, out := exportDictKey(t, root, wire)
			region := result.Locations[0].PhysicalLocation.Region
			if region == nil || region.StartColumn != 0 || region.EndLine != 0 || region.EndColumn != 0 {
				t.Fatalf("region = %+v, want line only", region)
			}
			if bytes.Contains(out, []byte("Column")) {
				t.Fatalf("legacy SARIF carries columns: %s", out)
			}
			if name == "end before line" {
				return
			}
			if legacy.ID != ranged.ID || legacy.DedupKey != ranged.DedupKey {
				t.Fatalf("identity changed: legacy %s %s, ranged %s %s", legacy.ID, legacy.DedupKey, ranged.ID, ranged.DedupKey)
			}
			if fmt.Sprint(result.PartialFingerprints) != fmt.Sprint(rangedResult.PartialFingerprints) {
				t.Fatalf("fingerprints differ: %v vs %v", result.PartialFingerprints, rangedResult.PartialFingerprints)
			}
		})
	}
	_, _, again := exportDictKey(t, root, dictKeyWire(t, src, 1, "32"))
	if !bytes.Equal(again, rangedOut) {
		t.Fatalf("repeated export differs:\n%s\n%s", rangedOut, again)
	}
}

// Without a source reader the exporter cannot convert byte offsets to SARIF columns, so it writes none.
func TestDuplicateDictKeyWithoutSourceReaderWritesNoColumns(t *testing.T) {
	src := "données = {'é': 1, \"é\": 2}\n"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "keys.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	p := New("synapse-ast").WithRunner(fakeRunner{stdout: []byte(dictKeyWire(t, src, 1, `"é"`))})
	findings, err := codequality.New(codeanalysis.New(), codequality.WithStructuralAnalyzer(p)).Analyze(t.Context(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	out, err := export.MarshalSARIF(findings, "test", export.SARIFOptions{})
	if err != nil {
		t.Fatalf("marshal sarif: %v", err)
	}
	if bytes.Contains(out, []byte("Column")) {
		t.Fatalf("SARIF without a source reader carries columns: %s", out)
	}
}

func TestSidecarRangeUsable(t *testing.T) {
	n := func(v int) *int { return &v }
	for _, tc := range []struct {
		name          string
		line, endLine int
		start, end    *int
		want          bool
	}{
		{"single line", 1, 1, n(17), n(19), true},
		{"empty range", 1, 1, n(3), n(3), true},
		{"multiline end before start column", 2, 3, n(10), n(1), true},
		{"no columns", 1, 0, nil, nil, false},
		{"start only", 1, 1, n(1), nil, false},
		{"end line before line", 2, 1, n(1), n(2), false},
		{"inverted on one line", 1, 1, n(5), n(4), false},
		{"negative column", 1, 1, n(-1), n(2), false},
		{"no line", 0, 0, n(0), n(1), false},
	} {
		if got := sidecarRangeUsable(tc.line, tc.endLine, tc.start, tc.end); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
