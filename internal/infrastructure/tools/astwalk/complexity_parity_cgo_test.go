//go:build cgo

package astwalk

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// parityCognitive is the cognitive complexity every language must report for the same function, hand
// computed per the package doc:
//
//	chain:   if +1, loop in its body +2, else-if +1, if in the else-if body +2, else +1      = 7
//	loops:   loop +1, nested loop +2, &&  +1, if two levels deep +3, || +1                  = 8
//	choose:  loop +1, switch inside it +2                                                   = 3
//	guarded: catch +1, if inside the catch +2                                               = 3
//	pick:    if +1, conditional operator inside it +2                                       = 3
//
// A language without try/catch or a conditional operator omits that function; the guide lists those
// gaps.
var parityCognitive = map[string]int{"chain": 7, "loops": 8, "choose": 3, "guarded": 3, "pick": 3}

var paritySources = []struct {
	lang, file, src string
	funcs           []string
}{
	{"Python", "p.py", `def chain(a, b, c, xs):
    if a:
        for x in xs:
            work(x)
    elif b:
        if c:
            work(b)
    else:
        work(c)

def loops(xs, n):
    for x in xs:
        while n > 0 and x:
            if x or n == 1:
                break
            n -= 1

def choose(ks):
    for k in ks:
        match k:
            case 1:
                work(1)
            case 2:
                work(2)
            case _:
                work(0)

def guarded(a):
    try:
        work(a)
    except ValueError:
        if a:
            work(a)

def pick(a, b):
    if b:
        return 1 if a else 2
    return 0
`, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"JavaScript", "j.js", jsParitySource, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"TypeScript", "t.ts", jsParitySource, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"TSX", "x.tsx", jsParitySource, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"Java", "Fixture.java", `class Fixture {
  void chain(boolean a, boolean b, boolean c, int[] xs) {
    if (a) { for (int x : xs) { work(x); } } else if (b) { if (c) { work(1); } } else { work(2); }
  }
  void loops(int[] xs, int n) {
    for (int x : xs) { while (n > 0 && x > 0) { if (x > 1 || n == 1) { break; } n--; } }
  }
  void choose(int[] ks) {
    for (int k : ks) { switch (k) { case 1: work(1); break; case 2: work(2); break; default: work(0); } }
  }
  void guarded(boolean a) {
    try { work(1); } catch (Exception e) { if (a) { work(2); } }
  }
  int pick(boolean a, boolean b) {
    if (b) { return a ? 1 : 2; }
    return 0;
  }
}
`, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"Go", "g.go", `package p

func chain(a, b, c bool, xs []int) {
	if a {
		for _, x := range xs {
			work(x)
		}
	} else if b {
		if c {
			work(1)
		}
	} else {
		work(2)
	}
}

func loops(xs []int, n int) {
	for _, x := range xs {
		for n > 0 && x > 0 {
			if x > 1 || n == 1 {
				break
			}
			n--
		}
	}
}

func choose(ks []int) {
	for _, k := range ks {
		switch k {
		case 1:
			work(1)
		case 2:
			work(2)
		default:
			work(0)
		}
	}
}
`, []string{"chain", "loops", "choose"}},
	{"C", "c.c", cParitySource, []string{"chain", "loops", "choose", "pick"}},
	{"C++", "cc.cpp", cParitySource + `
void guarded(bool a) {
  try { work(1); } catch (const std::exception &e) { if (a) { work(2); } }
}
`, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"C#", "Fixture.cs", `class Fixture {
  void chain(bool a, bool b, bool c, int[] xs) {
    if (a) { foreach (var x in xs) { Work(x); } } else if (b) { if (c) { Work(1); } } else { Work(2); }
  }
  void loops(int[] xs, int n) {
    foreach (var x in xs) { while (n > 0 && x > 0) { if (x > 1 || n == 1) { break; } n--; } }
  }
  void choose(int[] ks) {
    foreach (var k in ks) { switch (k) { case 1: Work(1); break; case 2: Work(2); break; default: Work(0); break; } }
  }
  void guarded(bool a) {
    try { Work(1); } catch (Exception e) { if (a) { Work(2); } }
  }
  int pick(bool a, bool b) {
    if (b) { return a ? 1 : 2; }
    return 0;
  }
}
`, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"Rust", "r.rs", `fn chain(a: bool, b: bool, c: bool, xs: &[i32]) {
    if a { for x in xs { work(*x); } } else if b { if c { work(1); } } else { work(2); }
}
fn loops(xs: &[i32], mut n: i32) {
    for x in xs { while n > 0 && *x > 0 { if *x > 1 || n == 1 { break; } n -= 1; } }
}
fn choose(ks: &[i32]) {
    for k in ks { match k { 1 => work(1), 2 => work(2), _ => work(0) } }
}
`, []string{"chain", "loops", "choose"}},
	{"Ruby", "r.rb", `def chain(a, b, c, xs)
  if a
    for x in xs
      work(x)
    end
  elsif b
    if c
      work(1)
    end
  else
    work(2)
  end
end

def loops(xs, n)
  for x in xs
    while n > 0 && x > 0
      if x > 1 || n == 1
        break
      end
      n -= 1
    end
  end
end

def choose(ks)
  for k in ks
    case k
    when 1
      work(1)
    when 2
      work(2)
    else
      work(0)
    end
  end
end

def guarded(a)
  begin
    work(1)
  rescue StandardError
    if a
      work(2)
    end
  end
end

def pick(a, b)
  if b
    return a ? 1 : 2
  end
  0
end
`, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"PHP", "p.php", `<?php
function chain($a, $b, $c, $xs) {
  if ($a) { foreach ($xs as $x) { work($x); } } elseif ($b) { if ($c) { work(1); } } else { work(2); }
}
function loops($xs, $n) {
  foreach ($xs as $x) { while ($n > 0 && $x) { if ($x > 1 || $n == 1) { break; } $n--; } }
}
function choose($ks) {
  foreach ($ks as $k) { switch ($k) { case 1: work(1); break; case 2: work(2); break; default: work(0); } }
}
function guarded($a) {
  try { work(1); } catch (Exception $e) { if ($a) { work(2); } }
}
function pick($a, $b) {
  if ($b) { return $a ? 1 : 2; }
  return 0;
}
`, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"Scala", "s.scala", `object Fixture {
  def chain(a: Boolean, b: Boolean, c: Boolean, xs: Seq[Int]): Unit = {
    if (a) { for (x <- xs) { work(x) } } else if (b) { if (c) { work(1) } } else { work(2) }
  }
  def loops(xs: Seq[Int], m: Int): Unit = {
    var n = m
    for (x <- xs) { while (n > 0 && x > 0) { if (x > 1 || n == 1) { return }; n -= 1 } }
  }
  def choose(ks: Seq[Int]): Unit = {
    for (k <- ks) { k match { case 1 => work(1) case 2 => work(2) case _ => work(0) } }
  }
  def guarded(a: Boolean): Unit = {
    try { work(1) } catch { case e: Exception => if (a) { work(2) } }
  }
}
`, []string{"chain", "loops", "choose", "guarded"}},
	{"Swift", "s.swift", `func chain(a: Bool, b: Bool, c: Bool, xs: [Int]) {
  if a { for x in xs { work(x) } } else if b { if c { work(1) } } else { work(2) }
}
func loops(xs: [Int], m: Int) {
  var n = m
  for x in xs { while n > 0 && x > 0 { if x > 1 || n == 1 { break }; n -= 1 } }
}
func choose(ks: [Int]) {
  for k in ks {
    switch k {
    case 1:
      work(1)
    case 2:
      work(2)
    default:
      work(0)
    }
  }
}
func guarded(a: Bool) {
  do { try work(1) } catch { if a { work(2) } }
}
func pick(a: Bool, b: Bool) -> Int {
  if b { return a ? 1 : 2 }
  return 0
}
`, []string{"chain", "loops", "choose", "guarded", "pick"}},
	{"Kotlin", "k.kt", `fun chain(a: Boolean, b: Boolean, c: Boolean, xs: List<Int>) {
    if (a) { for (x in xs) { work(x) } } else if (b) { if (c) { work(1) } } else { work(2) }
}
fun loops(xs: List<Int>, m: Int) {
    var n = m
    for (x in xs) { while (n > 0 && x > 0) { if (x > 1 || n == 1) { break }; n -= 1 } }
}
fun choose(ks: List<Int>) {
    for (k in ks) { when (k) { 1 -> work(1); 2 -> work(2); else -> work(0) } }
}
fun guarded(a: Boolean) {
    try { work(1) } catch (e: Exception) { if (a) { work(2) } }
}
`, []string{"chain", "loops", "choose", "guarded"}},
}

const jsParitySource = `function chain(a, b, c, xs) {
  if (a) { for (const x of xs) { work(x); } } else if (b) { if (c) { work(b); } } else { work(c); }
}
function loops(xs, n) {
  for (const x of xs) { while (n > 0 && x) { if (x || n === 1) { break; } n--; } }
}
function choose(ks) {
  for (const k of ks) { switch (k) { case 1: work(1); break; case 2: work(2); break; default: work(0); } }
}
function guarded(a) {
  try { work(a); } catch (e) { if (a) { work(a); } }
}
function pick(a, b) {
  if (b) { return a ? 1 : 2; }
  return 0;
}
`

const cParitySource = `void chain(int a, int b, int c, int *xs, int len) {
  if (a) { for (int i = 0; i < len; i++) { work(xs[i]); } } else if (b) { if (c) { work(1); } } else { work(2); }
}
void loops(int *xs, int len, int n) {
  for (int i = 0; i < len; i++) { while (n > 0 && xs[i]) { if (xs[i] > 1 || n == 1) { break; } n--; } }
}
void choose(int *ks, int len) {
  for (int i = 0; i < len; i++) { switch (ks[i]) { case 1: work(1); break; case 2: work(2); break; default: work(0); } }
}
int pick(int a, int b) {
  if (b) { return a ? 1 : 2; }
  return 0;
}
`

// TestCognitiveComplexityParityAcrossLanguages writes the same functions in every supported language and
// requires one cognitive complexity per function, through MetricsFor (the synapse-ast `metrics` mode).
func TestCognitiveComplexityParityAcrossLanguages(t *testing.T) {
	root := t.TempDir()
	for _, s := range paritySources {
		writeFile(t, root, s.file, s.src)
	}
	m, err := MetricsFor(context.Background(), root)
	if err != nil {
		t.Fatalf("MetricsFor: %v", err)
	}
	if m.Truncated {
		t.Fatalf("a parity fixture did not parse cleanly: %+v", m.Files)
	}
	// Functions are keyed by the name on their declaration line: C, C++ and Kotlin records do not carry
	// a declared name, and C# method names are capitalized differently.
	lines := map[string][]string{}
	for _, s := range paritySources {
		lines[s.file] = strings.Split(s.src, "\n")
	}
	got := map[string]map[string]int{} // language -> function -> cognitive
	for _, f := range m.Functions {
		if got[f.Language] == nil {
			got[f.Language] = map[string]int{}
		}
		decl := strings.ToLower(lines[f.File][f.Line-1])
		for name := range parityCognitive {
			if strings.Contains(decl, " "+name+"(") {
				got[f.Language][name] = f.Cognitive
			}
		}
	}
	for _, s := range paritySources {
		for _, fn := range s.funcs {
			cog, ok := got[s.lang][fn]
			if !ok {
				t.Errorf("%s: function %q missing; got %v", s.lang, fn, got[s.lang])
				continue
			}
			if want := parityCognitive[fn]; cog != want {
				t.Errorf("%s %s: cognitive = %d, want %d (same as every other language)", s.lang, fn, cog, want)
			}
		}
	}
	// Every language must be covered, so a new grammar cannot join without a parity fixture.
	var missing []string
	for lang, sp := range specs {
		if len(sp.funcType) == 0 {
			continue // markup grammars carry no functions
		}
		covered := false
		for _, s := range paritySources {
			covered = covered || s.lang == lang
		}
		if !covered {
			missing = append(missing, lang)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("languages without a parity fixture: %v", missing)
	}
}

// TestCognitiveComplexityIfChainShapes pins the if-chain rules on the grammar shapes that differ: else-if
// spellings, comments between else and if, empty else bodies, and an else block that holds an if (which
// is real nesting, not an else-if).
func TestCognitiveComplexityIfChainShapes(t *testing.T) {
	for _, tc := range []struct {
		name, file, src string
		want            int
	}{
		{"php elseif and else if score alike", "a.php",
			"<?php function f($a, $b) { if ($a) { x(); } elseif ($b) { y(); } else if ($a) { z(); } else { w(); } }", 4},
		{"js comment between else and if", "a.js",
			"function f(a, b) { if (a) { x(); } else /* note */ if (b) { y(); } }", 2},
		{"js else block holding an if is nested", "a.js",
			"function f(a, b) { if (a) { x(); } else { if (b) { y(); } } }", 4},
		{"go else block holding an if is nested", "a.go",
			"package p\nfunc f(a, b bool) { if a { x() } else { if b { y() } } }", 4},
		{"python else holding an if is nested", "a.py",
			"def f(a, b):\n    if a:\n        x()\n    else:\n        if b:\n            y()\n", 4},
		{"python elif body nests one level", "a.py",
			"def f(a, b, c):\n    if a:\n        x()\n    elif b:\n        if c:\n            y()\n", 4},
		{"swift empty else still counts", "a.swift",
			"func f(a: Bool) { if a { x() } else { } }", 2},
		{"kotlin empty else still counts", "a.kt",
			"fun f(a: Boolean) { if (a) { x() } else { } }", 2},
		{"kotlin if expression with else", "a.kt",
			"fun f(a: Boolean): Int { return if (a) 1 else 2 }", 2},
		{"ruby unless with else", "a.rb",
			"def f(a)\n  unless a\n    x\n  else\n    y\n  end\nend\n", 2},
		{"rust else-if nested inside a loop", "a.rs",
			"fn f(a: bool, b: bool) { loop { if a { x(); } else if b { y(); } else { z(); } } }", 5},
		{"scala else without braces", "a.scala",
			"object O { def f(a: Boolean) = if (a) x() else y() }", 2},
		{"ruby statement modifiers count like the block form", "a.rb",
			"def f(a, n)\n  work if a\n  n -= 1 while n > 0\nend\n", 2},
		{"ruby keyword and/or count like && and ||", "a.rb",
			"def f(a, b, c)\n  if a and b or c\n    work\n  end\nend\n", 3},
		{"php keyword and counts like &&", "a.php",
			"<?php function f($a, $b) { if ($a and $b) { x(); } }", 2},
		{"c++ alternative tokens and/or count", "a.cpp",
			"void f(bool a, bool b, bool c) { if (a and b or c) { x(); } }", 3},
		{"scala && and || count", "a.scala",
			"object O { def f(a: Boolean, b: Boolean, c: Boolean) = if (a && b || c) x() }", 3},
		{"scala other infix operators do not count", "a.scala",
			"object O { def f(a: Int, b: Int) = if (a + b > 0) x() }", 1},
		{"csharp switch expression counts like a switch statement", "A.cs",
			"class A { int F(int k) { return k switch { 1 => 10, 2 => 20, _ => 0 }; } }", 1},
		{"java else-if chain inside a loop keeps one nesting level", "A.java",
			"class A { void f(boolean a, boolean b) { while (true) { if (a) { x(); } else if (b) { if (a) { y(); } } } } }", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, tc.file, tc.src)
			m, err := MetricsFor(context.Background(), root)
			if err != nil {
				t.Fatalf("MetricsFor: %v", err)
			}
			if m.Truncated || len(m.Functions) != 1 {
				t.Fatalf("want one cleanly parsed function, got truncated=%v %+v", m.Truncated, m.Functions)
			}
			if got := m.Functions[0].Cognitive; got != tc.want {
				t.Errorf("cognitive = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestCognitiveComplexityLongElseIfChainIsLinear feeds long else-if chains in both tree shapes: JavaScript
// nests each else-if under the previous one, Python and PHP hang every elif off one if node as siblings.
// Every branch adds 1 flat, so the score is the branch count plus the final else.
func TestCognitiveComplexityLongElseIfChainIsLinear(t *testing.T) {
	const branches = 2000
	for _, tc := range []struct {
		file, head, branch, tail string
	}{
		{"long.js", "function f(a) {\n  if (a === 0) { x(); }\n", "  else if (a === %d) { x(); }\n", "  else { y(); }\n}\n"},
		{"long.py", "def f(a):\n    if a == 0:\n        x()\n", "    elif a == %d:\n        x()\n", "    else:\n        y()\n"},
		{"long.php", "<?php function f($a) {\n  if ($a == 0) { x(); }\n", "  elseif ($a == %d) { x(); }\n", "  else { y(); }\n}\n"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			var b strings.Builder
			b.WriteString(tc.head)
			for i := 1; i < branches; i++ {
				b.WriteString(strings.Replace(tc.branch, "%d", strconv.Itoa(i), 1))
			}
			b.WriteString(tc.tail)
			root := t.TempDir()
			writeFile(t, root, tc.file, b.String())
			m, err := MetricsFor(context.Background(), root)
			if err != nil {
				t.Fatalf("MetricsFor: %v", err)
			}
			if m.Truncated || len(m.Functions) != 1 {
				t.Fatalf("truncated=%v functions=%+v", m.Truncated, m.Functions)
			}
			if got, want := m.Functions[0].Cognitive, branches+1; got != want {
				t.Errorf("cognitive = %d, want %d (one per branch plus the final else)", got, want)
			}
			if got, want := m.Functions[0].Cyclomatic, branches+1; got != want {
				t.Errorf("cyclomatic = %d, want %d", got, want)
			}
		})
	}
}
