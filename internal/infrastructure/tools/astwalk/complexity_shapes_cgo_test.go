//go:build cgo

package astwalk

import (
	"context"
	"testing"
)

// TestComplexityEquivalentShapes pins both metrics for one construct per group. Every row of a group has
// the same cognitive complexity. The cyclomatic value can differ: a grammar that gives the default branch
// the same node type as the other branches counts it, and the others do not.
func TestComplexityEquivalentShapes(t *testing.T) {
	for _, tc := range []struct {
		name, file, src string
		cyc, cog        int
	}{
		// A multi-way branch inside an if: if +1, branch +2.
		{"match php match", "a.php",
			"<?php function f($k, $b) { if ($b) { return match($k) { 1 => 10, 2 => 20, default => 0 }; } return 0; }", 4, 3},
		{"match php switch", "a.php",
			"<?php function f($k, $b) { if ($b) { switch ($k) { case 1: return 10; case 2: return 20; default: return 0; } } return 0; }", 4, 3},
		{"match ruby case in", "a.rb",
			"def f(k, b)\n  if b\n    case k\n    in 1\n      10\n    in 2\n      20\n    else\n      0\n    end\n  end\nend\n", 4, 3},
		{"match ruby case when", "a.rb",
			"def f(k, b)\n  if b\n    case k\n    when 1\n      10\n    when 2\n      20\n    else\n      0\n    end\n  end\nend\n", 4, 3},
		{"match javascript", "a.js",
			"function f(k, b) { if (b) { switch (k) { case 1:\n return 10; case 2:\n return 20; default:\n return 0; } } return 0; }", 4, 3},
		{"match go", "a.go",
			"package p\nfunc f(k int, b bool) int { if b { switch k { case 1: return 10\ncase 2: return 20\ndefault: return 0 } }\nreturn 0 }", 4, 3},
		{"match python", "a.py",
			"def f(k, b):\n    if b:\n        match k:\n            case 1:\n                return 10\n            case 2:\n                return 20\n            case _:\n                return 0\n", 5, 3},
		{"match csharp", "A.cs",
			"class A { int F(int k, bool b) { if (b) { return k switch { 1 => 10, 2 => 20, _ => 0 }; } return 0; } }", 5, 3},
		{"match java", "A.java",
			"class A { int f(int k, boolean b) { if (b) { return switch (k) { case 1 -> 10; case 2 -> 20; default -> 0; }; } return 0; } }", 5, 3},
		{"match rust", "a.rs",
			"fn f(k: i32, b: bool) -> i32 { if b { return match k { 1 => 10, 2 => 20, _ => 0 }; } 0 }", 5, 3},
		{"match scala", "a.scala",
			"object O { def f(k: Int, b: Boolean): Any = { if (b) { k match { case 1 => 10 case 2 => 20 case _ => 0 } } } }", 5, 3},
		{"match kotlin", "a.kt",
			"fun f(k: Int, b: Boolean): Int { if (b) { return when (k) { 1 -> 10\n 2 -> 20\n else -> 0 } }\n return 0 }", 5, 3},
		{"match swift", "a.swift",
			"func f(k: Int, b: Bool) -> Int { if b { switch k { case 1: return 10\n case 2: return 20\n default: return 0 } }\n return 0 }", 5, 3},

		// A fallback for a failed expression inside an if: if +1, handler +2, conditional in the handler +3.
		{"rescue ruby modifier", "a.rb",
			"def f(b, c)\n  if b\n    work rescue (c ? 1 : 2)\n  end\nend\n", 4, 6},
		{"rescue ruby assignment", "a.rb",
			"def f(b, c)\n  if b\n    y = work rescue (c ? 1 : 2)\n  end\nend\n", 4, 6},
		{"rescue ruby block", "a.rb",
			"def f(b, c)\n  if b\n    begin\n      work\n    rescue\n      c ? 1 : 2\n    end\n  end\nend\n", 4, 6},
		{"rescue python except", "a.py",
			"def f(b, c):\n    if b:\n        try:\n            work()\n        except E:\n            return 1 if c else 2\n", 4, 6},
		{"rescue python except group", "a.py",
			"def f(b, c):\n    if b:\n        try:\n            work()\n        except* E:\n            return 1 if c else 2\n", 4, 6},
		{"rescue javascript catch", "a.js",
			"function f(b, c) { if (b) { try { work(); } catch (e) { return c ? 1 : 2; } } }", 4, 6},

		// A conditional in the guarded expression does not nest under the handler: +1 and +1.
		{"guarded body ruby modifier", "a.rb",
			"def f(c)\n  (c ? 1 : 2) rescue 3\nend\n", 3, 2},
		{"guarded body ruby block", "a.rb",
			"def f(c)\n  begin\n    c ? 1 : 2\n  rescue\n    3\n  end\nend\n", 3, 2},
		{"guarded body javascript catch", "a.js",
			"function f(c) { try { return c ? 1 : 2; } catch (e) { return 3; } }", 3, 2},

		// A loop that tests its condition last, with an if in the body: loop +1, if +2.
		{"do while scala", "a.scala",
			"object O { def f(a: Boolean): Unit = { do { if (a) { x() } } while (a) } }", 3, 3},
		{"do while java", "A.java",
			"class A { void f(boolean a) { do { if (a) { x(); } } while (a); } }", 3, 3},
		{"do while kotlin", "a.kt",
			"fun f(a: Boolean) { do { if (a) { x() } } while (a) }", 3, 3},
		{"do while ruby", "a.rb",
			"def f(a)\n  begin\n    if a\n      x\n    end\n  end while a\nend\n", 3, 3},

		// A loop straight after else scores like one in braces: if +1, else +1, loop +2.
		{"else loop java", "A.java", "class A { void f(boolean a) { if (a) x(); else for (;;) x(); } }", 3, 4},
		{"else loop java braces", "A.java", "class A { void f(boolean a) { if (a) { x(); } else { for (;;) { x(); } } } }", 3, 4},
		{"else loop csharp", "A.cs", "class A { void F(bool a, int[] k) { if (a) X(); else foreach (var i in k) X(); } }", 3, 4},
		{"else loop scala", "a.scala", "object O { def f(a: Boolean): Unit = { if (a) x() else do { x() } while (a) } }", 3, 4},
		{"else loop c", "a.c", "void f(int a) { if (a) x(); else for (;;) x(); }", 3, 4},
		{"else loop javascript", "a.js", "function f(a) { if (a) x(); else for (;;) x(); }", 3, 4},
		{"else loop php", "a.php", "<?php function f($a) { if ($a) x(); else while ($a) x(); }", 3, 4},

		// The same for a match (if +1, else +1, match +2) and a boolean operator (+1 each).
		{"else match scala", "a.scala",
			"object O { def f(a: Boolean, k: Int): Int = { if (a) 1 else k match { case 1 => 10 case _ => 0 } } }", 4, 4},
		{"else match scala braces", "a.scala",
			"object O { def f(a: Boolean, k: Int): Int = { if (a) 1 else { k match { case 1 => 10 case _ => 0 } } } }", 4, 4},
		{"else operator scala", "a.scala", "object O { def f(a: Boolean, b: Boolean): Boolean = { if (a) b else a || b } }", 3, 3},
		{"else operator kotlin", "a.kt", "fun f(a: Boolean, b: Boolean): Boolean { return if (a) b else a || b }", 3, 3},

		// A pattern test without branches is not a decision.
		{"ruby one-line pattern test", "a.rb", "def f(k)\n  k in Integer\nend\n", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, tc.file, tc.src)
			m, err := MetricsFor(context.Background(), root)
			if err != nil {
				t.Fatalf("MetricsFor: %v", err)
			}
			if len(m.Files) != 1 || !m.Files[0].Parsed || len(m.Functions) != 1 {
				t.Fatalf("want one cleanly parsed function, got files=%+v functions=%+v", m.Files, m.Functions)
			}
			if got := m.Functions[0]; got.Cyclomatic != tc.cyc || got.Cognitive != tc.cog {
				t.Errorf("cyclomatic, cognitive = %d, %d, want %d, %d", got.Cyclomatic, got.Cognitive, tc.cyc, tc.cog)
			}
		})
	}
}
