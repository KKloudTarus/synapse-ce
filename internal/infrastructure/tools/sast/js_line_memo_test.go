package sast

import (
	"context"
	"errors"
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

// The memo lives for one file. Gates such as "this file handles requests", "this file runs in a browser"
// and "this file is a translation catalogue" differ between files, so the same line must still reach a
// different rule set in each file. Every file repeats the same lines, and the report must match the scan
// without the memo, with the gated rules firing in one file and not in the other.
func TestJSLineMemoStaysWithinOneFile(t *testing.T) {
	dir := t.TempDir()
	sink := "res.send(req.query.name);\nfs.readFileSync(req.query.file);\nfetch(req.query.url);\nconst h = crypto.createHash('md5');\n"
	files := map[string]string{
		"server.js":  "const express = require('express');\napp.get('/x', (req, res) => {\n" + strings.Repeat(sink, 6) + "});\n",
		"browser.js": "document.title = 'x';\n" + strings.Repeat(sink, 6),
		"plain.js":   strings.Repeat(sink, 6),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	withMemo, withoutMemo := New(), New()
	withoutMemo.noJSLineMemo = true
	got, err := withMemo.AnalyzeSourceReport(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want, err := withoutMemo.AnalyzeSourceReport(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("report differs with the line memo:\n got=%+v\nwant=%+v", got, want)
	}
	rulesByFile := map[string]map[string]bool{}
	for _, f := range got.Findings {
		if rulesByFile[f.File] == nil {
			rulesByFile[f.File] = map[string]bool{}
		}
		rulesByFile[f.File][f.RuleID] = true
	}
	if reflect.DeepEqual(rulesByFile["server.js"], rulesByFile["plain.js"]) && reflect.DeepEqual(rulesByFile["server.js"], rulesByFile["browser.js"]) {
		t.Fatalf("the fixture fires the same rules in every file, so it cannot show the memo respects file gates: %v", rulesByFile)
	}
}

// A cancelled scan returns the context error with and without the memo.
func TestJSLineMemoKeepsCancellation(t *testing.T) {
	root := repetitiveJSTree(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	withMemo, withoutMemo := New(), New()
	withoutMemo.noJSLineMemo = true
	got, gotErr := withMemo.AnalyzeSourceReport(ctx, root)
	want, wantErr := withoutMemo.AnalyzeSourceReport(ctx, root)
	if gotErr == nil || !errors.Is(gotErr, context.Canceled) {
		t.Fatalf("cancelled scan with the memo returned %v, want context.Canceled", gotErr)
	}
	if (wantErr == nil) != (gotErr == nil) || !reflect.DeepEqual(got, want) {
		t.Fatalf("cancelled scan differs with the memo: got=(%+v, %v) want=(%+v, %v)", got, gotErr, want, wantErr)
	}
}
