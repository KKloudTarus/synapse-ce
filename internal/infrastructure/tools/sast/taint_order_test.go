package sast

import (
	"context"
	"fmt"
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

// Two names can start at the same offset only when one is a prefix of the other and the shorter
// fails the word boundary, so a real tie is impossible for distinct names; the name tie-break still
// keeps the choice defined if the boundary rule ever changes.
func TestFirstVariableUseTieBreaksByName(t *testing.T) {
	vars := map[string]taintState{"b": {SourceLine: 1}, "a": {SourceLine: 2}}
	for i := 0; i < taintOrderRepeats; i++ {
		if got, _, _ := firstVariableUse(vars, "f(a, b)"); got != "a" {
			t.Fatalf("run %d: got %q, want a", i, got)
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
	tainted := map[string]taintState{"host": {SourceLine: 1}, "path": {SourceLine: 2}}
	want := "line 14: if (!validate(path)) return res.status(400).end()"
	for i := 0; i < taintOrderRepeats; i++ {
		if got := guardedTaintEvidence(lines, 11, tainted); got != want {
			t.Fatalf("run %d: guardedTaintEvidence = %q, want %q", i, got, want)
		}
	}

	// Two variables guarded on the same line: the name tie-break decides, and the text is the same.
	same := []string{"if (!validate(a) || !validate(b)) return", "exec(a + b)"}
	for i := 0; i < taintOrderRepeats; i++ {
		if got := guardedTaintEvidence(same, 1, map[string]taintState{"b": {}, "a": {}}); got != "line 1: if (!validate(a) || !validate(b)) return" {
			t.Fatalf("run %d: same-line guard = %q", i, got)
		}
	}

	if got := guardedTaintEvidence(lines, 11, map[string]taintState{"other": {}}); got != "" {
		t.Fatalf("unguarded variable reported a guard: %q", got)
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
