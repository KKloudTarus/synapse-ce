//go:build cgo

package astwalk

import (
	"context"
	"strings"
	"testing"
)

func TestRubyReturnRescue(t *testing.T) {
	for _, tc := range []struct {
		body     string
		cyc, cog int
	}{
		{"return(foo rescue 1)", 2, 1},
		{"return (foo rescue 1)", 2, 1},
		{"return foo rescue 1", 2, 1},
		{"return(obj.foo rescue nil)", 2, 1},
		{"if b\n    return(foo rescue (c ? 1 : 2))\n  end", 4, 6},
		{"if b\n    v = foo rescue (c ? 1 : 2)\n    return v\n  end", 4, 6}, // the modifier form scores the same
		{"return(foo rescue bar)", 2, 1},
		{"return(foo rescue (bar rescue 1))", 3, 3},
		{"return(foo(1))", 1, 0},
		{"return(foo.rescue 1)", 1, 0},
		{"return(foo.rescue(1))", 1, 0},
		{"return('foo rescue 1')", 1, 0},
		{"return(foo) # rescue 1", 1, 0},
		{"return(foo fallback 1)", 1, 0},
		{"return(foo rescue: 1)", 1, 0},
		{"return(foo.())", 1, 0},
	} {
		t.Run(tc.body, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "a.rb", "def f\n  "+tc.body+"\nend\n")
			m, err := MetricsFor(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Files) != 1 || !m.Files[0].Parsed || len(m.Functions) != 1 {
				t.Fatalf("want one cleanly parsed function, got %+v", m)
			}
			if got := m.Functions[0]; got.Cyclomatic != tc.cyc || got.Cognitive != tc.cog {
				t.Errorf("cyclomatic, cognitive = %d, %d, want %d, %d", got.Cyclomatic, got.Cognitive, tc.cyc, tc.cog)
			}
		})
	}
}

func TestRubyReturnRescueParseError(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.rb", "def f\n  return(foo() rescue 1)\nend\n")
	m, err := MetricsFor(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 1 || !m.Files[0].ParseError || len(m.Functions) != 0 {
		t.Fatalf("expected the documented parse error and no score, got %+v", m)
	}
}

func TestRubyReturnRescueMatchesOtherLanguages(t *testing.T) {
	for _, tc := range []struct{ file, src string }{
		{"a.rb", "def f\n  return(foo rescue 1)\nend\n"},
		{"a.py", "def f():\n    try:\n        return foo()\n    except E:\n        return 1\n"},
		{"a.js", "function f() { try { return foo(); } catch (e) { return 1; } }\n"},
		{"A.java", "class A { int f() { try { return foo(); } catch (Exception e) { return 1; } } }\n"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, tc.file, tc.src)
			m, err := MetricsFor(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Files) != 1 || !m.Files[0].Parsed || len(m.Functions) != 1 {
				t.Fatalf("want one cleanly parsed function, got files=%+v functions=%+v", m.Files, m.Functions)
			}
			if got := m.Functions[0]; got.Cyclomatic != 2 || got.Cognitive != 1 {
				t.Errorf("cyclomatic, cognitive = %d, %d, want 2, 1 (same as every language)", got.Cyclomatic, got.Cognitive)
			}
		})
	}
}

func TestRescueCallInOtherLanguagesStaysPlainCall(t *testing.T) {
	for _, tc := range []struct{ file, src string }{
		{"a.py", "def f():\n    return rescue(1)\n"},
		{"a.js", "function f() { return rescue(1); }\n"},
		{"a.ts", "function f() { return rescue(1); }\n"},
		{"a.tsx", "function f() { return rescue(1); }\n"},
		{"A.java", "class A { int f() { return rescue(1); } }\n"},
		{"a.go", "package p\nfunc f() int { return rescue(1) }\n"},
		{"a.c", "int f(void) { return rescue(1); }\n"},
		{"a.cpp", "int f() { return rescue(1); }\n"},
		{"A.cs", "class A { int F() { return rescue(1); } }\n"},
		{"a.rs", "fn f() -> i32 { rescue(1) }\n"},
		{"a.php", "<?php function f() { return rescue(1); }\n"},
		{"a.scala", "object A { def f(): Int = rescue(1) }\n"},
		{"a.swift", "func f() -> Int { return rescue(1) }\n"},
		{"a.kt", "fun f(): Int { return rescue(1) }\n"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, tc.file, tc.src)
			m, err := MetricsFor(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Files) != 1 || !m.Files[0].Parsed || len(m.Functions) != 1 {
				t.Fatalf("want one cleanly parsed function, got files=%+v functions=%+v", m.Files, m.Functions)
			}
			if got := m.Functions[0]; got.Cyclomatic != 1 || got.Cognitive != 0 {
				t.Errorf("cyclomatic, cognitive = %d, %d, want 1, 0", got.Cyclomatic, got.Cognitive)
			}
		})
	}
}

func TestRubyReturnRescueComplexityThreshold(t *testing.T) {
	root := t.TempDir()
	body := "def f\n" + strings.Repeat("  work if ready\n", 15)
	writeFile(t, root, "z/over.rb", body+"  return(foo rescue 1)\nend\n")
	writeFile(t, root, "a/at.rb", body+"  return(foo.rescue 1)\nend\n")
	q, err := QualityFor(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(q.Findings) != 1 || q.Findings[0].Rule != "rb:cognitive-complexity" || q.Findings[0].File != "z/over.rb" {
		t.Fatalf("only the rescue modifier should push the method over 15, got %+v", q.Findings)
	}
}
