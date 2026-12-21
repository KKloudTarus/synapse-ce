package sast

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// repetitiveJSTree writes 120 files, each repeating one ordinary export line 30 times.
func repetitiveJSTree(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()
	body := strings.Repeat("export const hello = (name) => String(name).trim();\n", 30)
	for i := 0; i < 120; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file%03d.js", i)), []byte(body), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	return dir
}

// variedJSTree writes 40 files of distinct ordinary JavaScript, so no two lines in a file repeat.
func variedJSTree(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()
	for i := 0; i < 40; i++ {
		var b strings.Builder
		fmt.Fprintf(&b, "import { helper%d } from './lib%d.js';\n", i, i)
		for j := 0; j < 30; j++ {
			fmt.Fprintf(&b, "export function f%d_%d(a, b) {\n  const total%d = a + b * %d;\n  return helper%d(total%d, '%d-%d');\n}\n", i, j, j, j, i, j, i, j)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("mod%02d.js", i)), []byte(b.String()), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	return dir
}

func benchmarkSourceWalk(b *testing.B, root string, a *Analyzer) {
	b.Helper()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := a.AnalyzeSourceReport(ctx, root); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSourceWalkRepetitiveJS(b *testing.B) {
	benchmarkSourceWalk(b, repetitiveJSTree(b), New())
}

func BenchmarkSourceWalkVariedJS(b *testing.B) {
	benchmarkSourceWalk(b, variedJSTree(b), New())
}

func BenchmarkSourceWalkEmptyTree(b *testing.B) {
	benchmarkSourceWalk(b, b.TempDir(), New())
}

func BenchmarkSourceWalkRepetitiveJSBudgetLimited(b *testing.B) {
	benchmarkSourceWalk(b, repetitiveJSTree(b), New().WithSourceBudget(32*1024))
}
