package sast

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestJSLineMemoKeepsReportsIdentical compares the full ordered report with and without the per-file
// reuse of JavaScript rule results, on inputs where lines repeat, lex differently and carry findings.
func TestJSLineMemoKeepsReportsIdentical(t *testing.T) {
	writeTree := func(t *testing.T, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for name, body := range files {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	findingLine := "const h = crypto.createHash('md5');\n"
	evalLine := "eval(userInput);\n"
	cases := []struct {
		name         string
		root         func(t *testing.T) string
		setup        func(*Analyzer) *Analyzer
		wantFindings bool
	}{
		{"repetitive benign", func(t *testing.T) string { return repetitiveJSTree(t) }, nil, false},
		{"varied benign", func(t *testing.T) string { return variedJSTree(t) }, nil, false},
		{"empty tree", func(t *testing.T) string { return t.TempDir() }, nil, false},
		{"repeated findings", func(t *testing.T) string {
			return writeTree(t, map[string]string{"a.js": strings.Repeat(findingLine+evalLine, 20)})
		}, nil, true},
		{"same text inside and outside a comment", func(t *testing.T) string {
			body := evalLine + "/*\n" + evalLine + "*/\n" + evalLine + "const s = `\n" + evalLine + "`;\n" + evalLine
			return writeTree(t, map[string]string{"b.js": strings.Repeat(body, 5), "c.ts": body})
		}, nil, true},
		{"finding budget hit", func(t *testing.T) string {
			return writeTree(t, map[string]string{"d.js": strings.Repeat(findingLine, 400), "e.js": strings.Repeat(evalLine, 400)})
		}, nil, true},
		{"source budget limited", func(t *testing.T) string { return repetitiveJSTree(t) }, func(a *Analyzer) *Analyzer {
			return a.WithSourceBudget(32 * 1024)
		}, false},
		{"mixed languages", func(t *testing.T) string {
			files := map[string]string{"py/x.py": strings.Repeat("import hashlib\nhashlib.md5(b'x')\n", 10)}
			for i := 0; i < 5; i++ {
				files[fmt.Sprintf("js/m%d.mjs", i)] = strings.Repeat(findingLine+"export const v = 1;\n", 15)
			}
			return writeTree(t, files)
		}, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := tc.root(t)
			withMemo, withoutMemo := New(), New()
			withoutMemo.noJSLineMemo = true
			if tc.setup != nil {
				withMemo, withoutMemo = tc.setup(withMemo), tc.setup(withoutMemo)
			}
			got, err := withMemo.AnalyzeSourceReport(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			want, err := withoutMemo.AnalyzeSourceReport(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantFindings && len(got.Findings) == 0 {
				t.Fatal("the fixture produced no findings, so it cannot show the memo preserves them")
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("report differs with the line memo:\n got=%+v\nwant=%+v", got, want)
			}
		})
	}
}

// TestJSLineMemoStopsGrowingAtItsBound checks a file of unique lines retains at most the bounded entries,
// and that a stored line replays exactly the rule indices it recorded.
func TestJSLineMemoStopsGrowingAtItsBound(t *testing.T) {
	var m jsLineMemo
	for i := 0; i < jsLineMemoMaxLines+50; i++ {
		raw := fmt.Sprintf("const v%d = %d;", i, i)
		line := m.begin(raw, raw)
		if line.replay {
			t.Fatalf("line %d reported as seen", i)
		}
		if want := i < jsLineMemoMaxLines; line.record != want {
			t.Fatalf("line %d record = %v, want %v", i, line.record, want)
		}
		if i == 0 {
			line.recordMatch(3)
			line.recordMatch(70)
		}
		m.finish(raw, raw, line)
	}
	if len(m.seen) != jsLineMemoMaxLines {
		t.Fatalf("memo holds %d lines, want %d", len(m.seen), jsLineMemoMaxLines)
	}
	line := m.begin("const v0 = 0;", "const v0 = 0;")
	if !line.replay {
		t.Fatal("a stored line was not found")
	}
	var got []int
	for ri := 0; ri < 100; ri++ {
		if line.replayed(ri) {
			got = append(got, ri)
		}
	}
	if !reflect.DeepEqual(got, []int{3, 70}) {
		t.Fatalf("replayed rules = %v, want [3 70]", got)
	}
	if other := m.begin("const v0 = 0;", "const v0 = 1;"); other.replay {
		t.Fatal("a line with different lexed code replayed another line's result")
	}
}
