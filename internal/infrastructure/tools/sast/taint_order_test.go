package sast

import (
	"context"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

// Go randomizes map iteration on every range, so a helper that returns the first tainted variable it
// visits gives a different answer from run to run. These tests repeat each call many times in one
// process and require one answer.
const taintOrderRepeats = 200

func TestFirstVariableUseIsDeterministic(t *testing.T) {
	vars := map[string]taintState{
		"name":  {SourceLine: 2, LastLine: 2, Steps: []string{"name<-source"}},
		"city":  {SourceLine: 3, LastLine: 3, Steps: []string{"city<-source"}},
		"zip":   {SourceLine: 4, LastLine: 4, Steps: []string{"zip<-source"}},
		"other": {SourceLine: 5, LastLine: 5},
	}
	for _, tc := range []struct {
		name, line, want string
		ok               bool
	}{
		{name: "earliest in line wins", line: "db.query(`WHERE city=${city} AND name=${name}`)", want: "city", ok: true},
		{name: "reversed order", line: "db.query(`WHERE name=${name} AND city=${city}`)", want: "name", ok: true},
		{name: "three uses", line: "f(zip, city, name)", want: "zip", ok: true},
		{name: "single use", line: "exec(other)", want: "other", ok: true},
		{name: "substring is not a use", line: "exec(cityName)", ok: false},
		{name: "no use", line: "exec(literal)", ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < taintOrderRepeats; i++ {
				got, st, ok := firstVariableUse(vars, tc.line)
				if ok != tc.ok || got != tc.want {
					t.Fatalf("run %d: firstVariableUse = %q, %v; want %q, %v", i, got, ok, tc.want, tc.ok)
				}
				if ok && st.SourceLine != vars[tc.want].SourceLine {
					t.Fatalf("run %d: state of %q = %+v, want %+v", i, got, st, vars[tc.want])
				}
			}
		})
	}
}

// Matching folds case, so names that differ only in case start at the same offset; the byte order
// of the names decides.
func TestFirstVariableUseTieBreaksByName(t *testing.T) {
	vars := map[string]taintState{"user": {SourceLine: 1}, "User": {SourceLine: 2}, "USER": {SourceLine: 3}}
	for i := 0; i < taintOrderRepeats; i++ {
		if got, st, _ := firstVariableUse(vars, "exec(user)"); got != "USER" || st.SourceLine != 3 {
			t.Fatalf("run %d: got %q (source line %d), want USER (source line 3)", i, got, st.SourceLine)
		}
	}
}

func TestVariableUsePosition(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		want       int
	}{
		{name: "x", line: "x = 1", want: 0},
		{name: "x", line: "f(x)", want: 2},
		{name: "x", line: "fx(x)", want: 3},
		{name: "x", line: "f($x)", want: -1},
		{name: "X", line: "f(x)", want: 2},
		{name: "", line: "f(x)", want: -1},
		{name: "x", line: "", want: -1},
	} {
		if got := variableUsePosition(tc.name, tc.line); got != tc.want {
			t.Errorf("variableUsePosition(%q, %q) = %d, want %d", tc.name, tc.line, got, tc.want)
		}
		if used := variableUsedInLine(tc.name, tc.line); used != (tc.want >= 0) {
			t.Errorf("variableUsedInLine(%q, %q) = %v, disagrees with position %d", tc.name, tc.line, used, tc.want)
		}
	}
}

func TestGuardedTaintEvidenceIsDeterministic(t *testing.T) {
	lines := []string{
		"const host = req.query.host",
		"const path = req.query.path",
		"if (!allowlist.includes(host)) return res.status(400).end()",
		"if (!validate(path)) return res.status(400).end()",
		"fetch(`https://${host}/${path}`)",
	}
	sink := taintState{Steps: []string{"url<-source@10"}}
	tainted := map[string]taintState{
		"host": {SourceLine: 1, Steps: []string{"url<-source@10", "host<-url@11"}},
		"path": {SourceLine: 2, Steps: []string{"url<-source@10", "path<-url@12"}},
	}
	want := "line 14: if (!validate(path)) return res.status(400).end()"
	for i := 0; i < taintOrderRepeats; i++ {
		if got := guardedTaintEvidence(lines, 11, tainted, "url", sink); got != want {
			t.Fatalf("run %d: guardedTaintEvidence = %q, want %q", i, got, want)
		}
	}

	// Two variables guarded on the same line: the name tie-break decides, and the text is the same.
	same := []string{"if (!validate(a) || !validate(b)) return", "exec(a + b)"}
	derived := map[string]taintState{"b": {Steps: []string{"x<-source@1", "b<-x@1"}}, "a": {Steps: []string{"x<-source@1", "a<-x@1"}}}
	for i := 0; i < taintOrderRepeats; i++ {
		if got := guardedTaintEvidence(same, 1, derived, "x", taintState{Steps: []string{"x<-source@1"}}); got != "line 1: if (!validate(a) || !validate(b)) return" {
			t.Fatalf("run %d: same-line guard = %q", i, got)
		}
	}

	if got := guardedTaintEvidence(lines, 11, map[string]taintState{"other": {Steps: []string{"url<-source@10", "other<-url@9"}}}, "url", sink); got != "" {
		t.Fatalf("unguarded variable reported a guard: %q", got)
	}
	if got := guardedTaintEvidence(lines, 11, tainted, "other", taintState{Steps: []string{"other<-source@9"}}); got != "" {
		t.Fatalf("guard of a variable with another origin reported: %q", got)
	}
	// A sibling read from the same container shares the origin step but is not an ancestor.
	if got := guardedTaintEvidence(lines, 11, map[string]taintState{"path": tainted["path"]}, "host", tainted["host"]); got != "" {
		t.Fatalf("guard of a sibling variable reported: %q", got)
	}
}

func TestTaintAncestor(t *testing.T) {
	// "source" appears only as the origin step's source kind, so it is not an ancestor.
	st := taintState{Steps: []string{"q<-source@3", "target<-q@4", "parsed.host<-member(target)@5", "h<-destructure(parsed.host)@6"}}
	for name, want := range map[string]bool{
		"q": true, "target": true, "parsed.host": true, "h": false, "debug": false, "ta": false, "source": false,
	} {
		if got := taintAncestor(name, st); got != want {
			t.Errorf("taintAncestor(%q) = %v, want %v", name, got, want)
		}
	}
}

// A guard counts for the sink variable only when it constrains that variable, an ancestor it was
// derived from, or a value derived from it. A guard on an unrelated request value or on a sibling
// read from the same container must not mark the sink as guarded.
func TestGuardEvidenceBelongsToSinkVariableLineage(t *testing.T) {
	js := func(body, sink string) map[string]string {
		return map[string]string{"routes/proxy.js": "\nrouter.get(\"/proxy\", async (req, res) => {\n" + body +
			"\n  const r = await fetch(" + sink + ")\n  res.send(await r.text())\n})\n"}
	}
	flask := func(body string) map[string]string {
		return map[string]string{"app.py": "\n@app.route(\"/search\")\ndef search():\n" + body +
			"\n    return cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"}
	}
	const ssrf, sqli = "ssrf-fetch-user-url", "generic-sql-dynamic-execute"
	for _, tc := range []struct {
		name                          string
		files                         map[string]string
		rule, confidence, disposition string
		want, absent                  string
	}{
		{
			name:  "unrelated source variable",
			files: js("  const target = req.query.url\n  const debug = req.query.debug\n  if (!validate(debug)) return res.status(400).end()", "target"),
			rule:  ssrf, confidence: "propagated", disposition: "needs-runtime-proof", want: "target<-source", absent: "debug",
		},
		{
			name:  "sibling destructured variable",
			files: js("  const { target, debug } = req.query\n  if (!validate(debug)) return res.status(400).end()", "target"),
			rule:  ssrf, confidence: "propagated", disposition: "needs-runtime-proof", want: "target<-destructured-source", absent: "debug",
		},
		{
			name:  "sibling read from a query container",
			files: js("  const q = req.query\n  const target = q.url\n  const debug = q.debug\n  if (!validate(debug)) return res.status(400).end()", "target"),
			rule:  ssrf, confidence: "propagated", disposition: "needs-runtime-proof", want: "target<-q@4", absent: "debug",
		},
		{
			name:  "sibling read from a body container",
			files: js("  const input = req.body\n  const target = input.url\n  const debug = input.debug\n  if (!validate(debug)) return res.status(400).end()", "target"),
			rule:  ssrf, confidence: "propagated", disposition: "needs-runtime-proof", want: "target<-input@4", absent: "debug",
		},
		{
			name:  "sibling read from a flask args container",
			files: flask("    args = request.args\n    name = args.get(\"name\")\n    debug = args.get(\"debug\")\n    if not validate(debug):\n        abort(400)"),
			rule:  sqli, confidence: "propagated", disposition: "needs-runtime-proof", want: "name<-args@5", absent: "debug",
		},
		{
			name:  "variable derived from the sink variable",
			files: js("  const target = req.query.url\n  const host = new URL(target).hostname\n  if (!allowedHosts.has(host)) throw new Error(\"forbidden\")", "target"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: if (!allowedHosts.has(host))",
		},
		{
			name:  "binding destructured from the sink variable",
			files: js("  const target = req.query.url\n  const { hostname } = new URL(target)\n  if (!allowedHosts.has(hostname)) return res.status(400).end()", "target"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: if (!allowedHosts.has(hostname))",
		},
		{
			name:  "member assigned from the sink variable",
			files: js("  const target = req.query.url\n  const parsed = {}\n  parsed.host = new URL(target).hostname\n  if (!allowedHosts.has(parsed.host)) return res.status(400).end()", "target"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 6: if (!allowedHosts.has(parsed.host))",
		},
		{
			name:  "alias of the sink variable",
			files: js("  const target = req.query.url\n  const t2 = target\n  if (!allowedHosts.has(t2)) return res.status(400).end()", "target"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: if (!allowedHosts.has(t2))",
		},
		{
			name:  "ancestor of the sink variable",
			files: js("  const target = req.query.url\n  const t2 = target\n  if (!allowedHosts.has(target)) return res.status(400).end()", "t2"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: if (!allowedHosts.has(target))",
		},
		{
			name:  "flask value parsed from the sink variable",
			files: flask("    name = request.args.get(\"name\")\n    host = urlparse(name).hostname\n    if not validate(host):\n        abort(400)"),
			rule:  sqli, confidence: "guarded", want: "guard=line 6: if not validate(host):",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range tc.files {
				writeFile(t, root, rel, content)
			}
			got, err := New().AnalyzeSource(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			var found bool
			for _, f := range got {
				if f.RuleID != tc.rule {
					continue
				}
				found = true
				if f.DataFlowConfidence != tc.confidence || (tc.disposition != "" && f.ValidationDisposition != tc.disposition) {
					t.Errorf("confidence, disposition = %q, %q; want %q, %q; evidence: %s", f.DataFlowConfidence, f.ValidationDisposition, tc.confidence, tc.disposition, f.DataFlowEvidence)
				}
				if !strings.Contains(f.DataFlowEvidence, tc.want) || (tc.absent != "" && strings.Contains(f.DataFlowEvidence, tc.absent)) {
					t.Errorf("evidence %q: want %q, must not mention %q", f.DataFlowEvidence, tc.want, tc.absent)
				}
			}
			if !found {
				t.Fatalf("no %s finding", tc.rule)
			}
		})
	}
}

// End to end: a sink line that uses two tainted variables with different sources must report the
// same variable, source line, steps and confidence on every analysis of the same file.
func TestDataFlowEvidenceIsStableAcrossRepeatedAnalyses(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/search.js", `
router.post("/search", async (req, res) => {
  const name = req.query.name
  const limit = 10
  const city = req.body.city
  const rows = await prisma.$queryRawUnsafe(`+"`SELECT * FROM shops WHERE name = '${name}' AND city = '${city}' LIMIT ${limit}`"+`)
  res.json(rows)
})
`)
	const runs = 50
	var first string
	for i := 0; i < runs; i++ {
		got, err := New().AnalyzeSource(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		var sig []string
		for _, f := range got {
			if f.RuleID != "prisma-raw-sql-unsafe" {
				continue
			}
			sig = append(sig, fmt.Sprintf("%s|%s|%s|%s|%s", f.DataFlow, f.DataFlowEvidence, f.DataFlowConfidence, f.SourceEvidence, f.Confidence))
		}
		if len(sig) != 1 {
			t.Fatalf("run %d: want one prisma raw sql finding, got %d", i, len(sig))
		}
		if i == 0 {
			first = sig[0]
			// The variable that occurs first on the sink line is the one reported.
			if !strings.Contains(first, "name") || strings.Contains(first, "city assigned") {
				t.Fatalf("first-occurrence variable not reported: %s", first)
			}
			continue
		}
		if sig[0] != first {
			t.Fatalf("run %d of %d differs:\n first: %s\n  this: %s", i+1, runs, first, sig[0])
		}
	}
}

// regexVariableUsePosition is the regular-expression form of the word-boundary rule, kept as the
// reference the byte scan in variableUsePosition must agree with.
func regexVariableUsePosition(name, line string) int {
	if name == "" {
		return -1
	}
	re := regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_$])` + regexp.QuoteMeta(name) + `([^A-Za-z0-9_$]|$)`)
	loc := re.FindStringSubmatchIndex(line)
	if loc == nil {
		return -1
	}
	return loc[3]
}

func TestVariableUsePositionMatchesRegexBoundaryRule(t *testing.T) {
	cases := []struct{ name, line string }{
		{"$x", "f($x)"}, {"x", "f($x)"}, {"$x", "f(a$x)"}, {"x$", "f(x$)"}, {"$", "a $ b"}, {"$", "a$b"},
		{"_id", "obj._id"}, {"id", "_id id"}, {"_", "a _ b"}, {"_", "a_b"},
		{"name", "obj.name"}, {"obj.name", "f(obj.name)"}, {"obj.name", "f(objxname)"}, {"name", "obj.name.length"},
		{"name", "name2 name"}, {"name2", "name name2"}, {"x1", "x10 x1"}, {"1", "a1 1"},
		{"Name", "NAME"}, {"nAmE", "f(Name)"}, {"name", "name name name"}, {"name", "names, name"},
		{"name", "name"}, {"name", "x = name"}, {"name", "name = x"}, {"name", " name"}, {"name", "name "},
		{"a+b", "f(a+b)"}, {"a(b", "f(a(b)"}, {"[x]", "y[x] "}, {".*", "a.* .*"}, {`a\b`, `f(a\b)`},
		{"x", "é x"}, {"x", "éx"}, {"x", "xé"}, {"café", "CAFÉ = 1"}, {"é", "aé é"},
		{"user", "username user"}, {"user", "`${user}`"}, {"user", "#{user}"},
		{"name", ""}, {"", "name"}, {"longer than line", "short"},
	}
	for _, tc := range cases {
		if got, want := variableUsePosition(tc.name, tc.line), regexVariableUsePosition(tc.name, tc.line); got != want {
			t.Errorf("variableUsePosition(%q, %q) = %d, regex = %d", tc.name, tc.line, got, want)
		}
	}

	// Seeded random names and lines over identifier bytes, '$', boundaries and a non-ASCII letter.
	alphabet := []rune("aAbB1_$. (é")
	rng := rand.New(rand.NewPCG(1, 2))
	pick := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteRune(alphabet[rng.IntN(len(alphabet))])
		}
		return b.String()
	}
	for range 20000 {
		name, line := pick(1+rng.IntN(3)), pick(rng.IntN(16))
		if got, want := variableUsePosition(name, line), regexVariableUsePosition(name, line); got != want {
			t.Fatalf("variableUsePosition(%q, %q) = %d, regex = %d", name, line, got, want)
		}
	}
}

// For ASCII names the byte scan departs from the case-folding regex only at KELVIN SIGN and LONG S,
// the two runes that fold to ASCII (k, s): they no longer match k or s, and next to a name they are a
// boundary like every other non-ASCII rune. Non-ASCII names also stop matching across other folds
// that change UTF-8 width, such as LATIN CAPITAL LETTER SHARP S.
func TestVariableUsePositionWidthChangingFolds(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		want       int
	}{
		{"k", "f(\u212a)", -1}, {"s", "f(\u017f)", -1},
		{"name", "\u212aname", 3}, {"name", "name\u017f", 0},
	} {
		if got := variableUsePosition(tc.name, tc.line); got != tc.want {
			t.Errorf("variableUsePosition(%q, %q) = %d, want %d", tc.name, tc.line, got, tc.want)
		}
	}
}

func BenchmarkFirstVariableUseManyVariables(b *testing.B) {
	vars := make(map[string]taintState, 200)
	for i := range 200 {
		vars[fmt.Sprintf("value%d", i)] = taintState{SourceLine: i}
	}
	line := "const rows = await db.query(`SELECT * FROM t WHERE a = ${value150} AND b = ${value7}`)"
	for b.Loop() {
		firstVariableUse(vars, line)
	}
}
