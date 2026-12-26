package sast

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestGuardConditionForms verifies that guards behind Ruby namespaces, parenthesized subexpressions,
// named arguments and Python trailing colons are recognized through AnalyzeSource without losing
// findings or accepting bypassable conjunctions or unrelated-variable checks.
func TestGuardConditionForms(t *testing.T) {
	ruby := func(guard string) map[string]string {
		return map[string]string{"app.rb": "\nget \"/search\" do\n  target = params[:url]\n  debug = params[:debug]\n  admin = params[:admin]\n" + guard +
			"\n  ActiveRecord::Base.connection.execute(\"SELECT * FROM t WHERE u = '#{target}'\")\nend\n"}
	}
	flask := func(guard string) map[string]string {
		return map[string]string{"app.py": "\n@app.route(\"/search\")\ndef search():\n" +
			"    name = request.args.get(\"name\")\n    debug = request.args.get(\"debug\")\n    admin = request.args.get(\"admin\")\n" + guard +
			"\n    return cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"}
	}
	golang := func(guard string) map[string]string {
		return map[string]string{"main.go": "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n" +
			"\ttarget := q.Get(\"name\")\n\tdebug := q.Get(\"debug\")\n\tadmin := q.Get(\"admin\")\n\t" + guard +
			"\n\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n}) }\n"}
	}
	js := func(body string) map[string]string {
		return map[string]string{"routes/proxy.js": "\nrouter.get(\"/proxy\", async (req, res) => {\n" +
			"  const target = req.query.url\n  const debug = req.query.debug\n  const admin = req.query.admin\n  " + body + "\n})\n"}
	}

	const ssrf, sqli, goSQL = "ssrf-fetch-user-url", "generic-sql-dynamic-execute", "go-sql-dynamic-query"

	for _, tc := range []struct {
		name       string
		files      map[string]string
		rule       string
		confidence string
		want       string
		absent     string
	}{
		// The simpler forms must keep the same evidence.
		{"ruby simple", ruby("  return head(400) unless Checker.validate(target)"), sqli, "guarded", "guard=line 6: return head(400) unless Checker.validate(target)", ""},
		{"ruby conjunction", ruby("  return head(400) unless admin && validate(target)"), sqli, "guarded", "guard=line 6: return head(400) unless admin && validate(target)", ""},
		{"python disjunction", flask("    if not debug or not validate(name):\n        abort(400)"), sqli, "guarded", "guard=line 7: if not debug or not validate(name):", ""},
		{"go disjunction", golang("if debug != \"\" || !validate(target) { return }"), goSQL, "guarded", "guard=line 8: if debug != \"\" || !validate(target) { return }", ""},
		{"python validator only in body", flask("    if (not debug) or admin: validate(name)"), sqli, "propagated", "name<-source", "guard="},
		{"go validator only in body", golang("if (debug != \"\") || admin != \"\" { validate(target) }"), goSQL, "propagated", "target<-q", "guard="},

		{"go validator returns an error", golang("if err := validate(target); err != nil { return }"), goSQL, "guarded", "guard=line 8: if err := validate(target); err != nil { return }", ""},
		{"go different error checked", golang("if err := validate(target); other != nil { return err }"), goSQL, "propagated", "target<-q", "guard="},
		{"go successful validation rejected", golang("if problem := validate(target); problem == nil { return }"), goSQL, "propagated", "target<-q", "guard="},
		{"go conditional error rejection", golang(`if err := validate(target); debug != "" && err != nil { return }`), goSQL, "propagated", "target<-q", "guard="},
		{"go validator only checks debug", golang("if err := validate(debug); err != nil { return }"), goSQL, "propagated", "target<-q", "guard="},
		{"ruby ternary can skip validation", ruby("  return head(400) unless debug ? true : UrlSafety::Checker.validate(target)"), sqli, "propagated", "target<-source", "guard="},
		{"ruby ternary can skip first arm", ruby("  return head(400) unless (debug ? validate(target) : true)"), sqli, "propagated", "target<-source", "guard="},
		{"ruby predicate with named argument", ruby("  return head(400) unless UrlValidator::Checker.ok?(value: target)"), sqli, "guarded", "guard=line 6: return head(400) unless UrlValidator::Checker.ok?(value: target)", ""},

		// Four missed forms from #2561 -> guarded, evidence quotes the check.
		{
			name:       "ruby namespaced guard",
			files:      ruby("  return head(400) unless UrlSafety::Checker.validate(target)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: return head(400) unless UrlSafety::Checker.validate(target)",
		},
		{
			name:       "ruby parenthesized group before && guard",
			files:      ruby("  return head(400) unless (debug || admin) && validate(target)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: return head(400) unless (debug || admin) && validate(target)",
		},
		{
			name:       "python parenthesized group before or guard",
			files:      flask("    if (not debug) or not validate(name):\n        abort(400)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 7: if (not debug) or not validate(name):",
		},
		{
			name:       "go parenthesized group before || guard",
			files:      golang("if (debug != \"\") || !validate(target) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "guarded",
			want:       "guard=line 8: if (debug != \"\") || !validate(target) {",
		},

		// Unrelated variable in the exact same four forms -> stays propagated.
		{
			name:       "ruby namespaced guard on unrelated variable",
			files:      ruby("  return head(400) unless UrlSafety::Checker.validate(debug)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "validate(debug)",
		},
		{
			name:       "ruby parenthesized group before && guard on unrelated variable",
			files:      ruby("  return head(400) unless (debug || admin) && validate(debug)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "validate(debug)",
		},
		{
			name:       "python parenthesized group before or guard on unrelated variable",
			files:      flask("    if (not debug) or not validate(debug):\n        abort(400)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "name<-source",
			absent:     "validate(debug)",
		},
		{
			name:       "go parenthesized group before || guard on unrelated variable",
			files:      golang("if (debug != \"\") || !validate(debug) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "validate(debug)",
		},

		// Bypassable logical connectives -> must stay propagated because an unchecked target gets through.
		{
			name:       "go parenthesized group before && lets unchecked target through",
			files:      golang("if (debug != \"\") && !validate(target) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name:       "go outer parenthesized && lets unchecked target through",
			files:      golang("if ((debug != \"\") && !validate(target)) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name:       "go unparenthesized && lets unchecked target through",
			files:      golang("if debug != \"\" && !validate(target) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name:       "go reversed && lets unchecked target through",
			files:      golang("if !validate(target) && (debug != \"\") {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name:       "python parenthesized group before and lets unchecked name through",
			files:      flask("    if (not debug) and not validate(name):\n        abort(400)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "name<-source",
			absent:     "guard=",
		},
		{
			name:       "ruby unless with || lets unchecked target through",
			files:      ruby("  return head(400) unless (debug || admin) || validate(target)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},
		{
			name:       "js rejecting if with && lets unchecked target through",
			files:      js("if (debug && !validate(target)) return res.status(400).end()\n  await fetch(target)"),
			rule:       ssrf,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},

		// Precedence (&& binds tighter than ||), negated groups, enclosing positive ifs and else branches.
		{
			name:       "go && before || still rejects on invalid target",
			files:      golang("if debug != \"\" && admin != \"\" || !validate(target) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "guarded",
			want:       "guard=line 8: if debug != \"\" && admin != \"\" || !validate(target) {",
		},
		{
			name:       "go || before && lets unchecked target through",
			files:      golang("if debug != \"\" || admin != \"\" && !validate(target) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name:       "ruby unless with || before && lets unchecked target through",
			files:      ruby("  return head(400) unless debug || admin && validate(target)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},
		{
			name:       "go negated && group rejects on invalid target",
			files:      golang("if !((debug != \"\") && validate(target)) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "guarded",
			want:       "guard=line 8: if !((debug != \"\") && validate(target)) {",
		},
		{
			name:       "go negated || group lets unchecked target through",
			files:      golang("if !((debug != \"\") || validate(target)) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name: "go enclosing positive if with && guards sink inside body",
			files: map[string]string{"main.go": "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n" +
				"\ttarget := q.Get(\"name\")\n\tadmin := q.Get(\"admin\")\n\tif (admin != \"\") && validate(target) {\n\t\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n\t}\n}) }\n"},
			rule:       goSQL,
			confidence: "guarded",
			want:       "guard=line 7: if (admin != \"\") && validate(target) {",
		},
		{
			name: "go enclosing positive if with || lets unchecked target into body",
			files: map[string]string{"main.go": "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n" +
				"\ttarget := q.Get(\"name\")\n\tadmin := q.Get(\"admin\")\n\tif (admin != \"\") || validate(target) {\n\t\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n\t}\n}) }\n"},
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name: "go else branch after && guard stays propagated",
			files: map[string]string{"main.go": "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n" +
				"\ttarget := q.Get(\"name\")\n\tdebug := q.Get(\"debug\")\n\tif (debug != \"\") && !validate(target) {\n\t\treturn\n\t} else {\n\t\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n\t}\n}) }\n"},
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name: "python enclosing positive if with and guards sink inside body",
			files: map[string]string{"app.py": "\n@app.route(\"/search\")\ndef search():\n" +
				"    name = request.args.get(\"name\")\n    admin = request.args.get(\"admin\")\n" +
				"    if (admin) and validate(name):\n        return cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"},
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: if (admin) and validate(name):",
		},
		{
			name: "python enclosing positive if with or lets unchecked name into body",
			files: map[string]string{"app.py": "\n@app.route(\"/search\")\ndef search():\n" +
				"    name = request.args.get(\"name\")\n    admin = request.args.get(\"admin\")\n" +
				"    if (admin) or validate(name):\n        return cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"},
			rule:       sqli,
			confidence: "propagated",
			want:       "name<-source",
			absent:     "guard=",
		},
		{
			name:       "js same-line positive if with && guards sink",
			files:      js("if (isAdmin && validate(target)) return fetch(target)"),
			rule:       ssrf,
			confidence: "guarded",
			want:       "guard=line 6: if (isAdmin && validate(target)) return fetch(target)",
		},
		{
			name:       "js same-line positive if with || lets unchecked target through",
			files:      js("if (isAdmin || validate(target)) return fetch(target)"),
			rule:       ssrf,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},

		// Enclosing bodies and other control-flow forms keep the same polarity rule.
		{
			name: "go enclosing if with && and negated validation lets invalid target into body",
			files: map[string]string{"main.go": "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n" +
				"\ttarget := q.Get(\"name\")\n\tadmin := q.Get(\"admin\")\n\tif (admin != \"\") && !validate(target) {\n\t\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n\t}\n}) }\n"},
			rule:       goSQL,
			confidence: "propagated",
			want:       "target<-q",
			absent:     "guard=",
		},
		{
			name:       "js unsafe destination check rejects before sink",
			files:      js("if (isPrivateIP(target)) return res.status(400).end()\n  await fetch(target)"),
			rule:       ssrf,
			confidence: "guarded",
			want:       "guard=line 6: if (isPrivateIP(target)) return res.status(400).end()",
		},
		{
			name:       "go init clause validation in condition guards sink",
			files:      golang("if err := lookup(); err != nil || !validate(target) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "guarded",
			want:       "guard=line 8: if err := lookup(); err != nil || !validate(target) {",
		},
		{
			name:       "ruby leading if rejecting conjunction leaves unsafe sink after end",
			files:      ruby("  if (debug || admin) && validate(target)\n    return head(400)\n  end"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},
		{
			name:       "ruby elsif rejecting conjunction leaves unsafe sink after end",
			files:      ruby("  if debug.nil?\n    return head(400)\n  elsif (debug || admin) && validate(target)\n    return head(400)\n  end"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},

		// Named arguments (Ruby parenthesized, Ruby parenless, multi-arg, leading if, Python keyword) and negatives.
		{
			name:       "ruby namespaced guard with named argument",
			files:      ruby("  return head(400) unless UrlSafety::Checker.validate(value: target)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: return head(400) unless UrlSafety::Checker.validate(value: target)",
		},
		{
			name:       "ruby namespaced guard with named argument matching sink name",
			files:      ruby("  return head(400) unless UrlSafety::Checker.validate(target: debug)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},
		{
			name:       "ruby parenless guard with named argument",
			files:      ruby("  return head(400) unless UrlSafety::Checker.validate value: target"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: return head(400) unless UrlSafety::Checker.validate value: target",
		},
		{
			name:       "ruby parenless guard with named argument matching sink name",
			files:      ruby("  return head(400) unless UrlSafety::Checker.validate target: debug"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},
		{
			name:       "ruby parenless multi-arg named arguments with symbol",
			files:      ruby("  return head(400) unless UrlSafety::Checker.validate mode: :strict, value: target"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: return head(400) unless UrlSafety::Checker.validate mode: :strict, value: target",
		},
		{
			name:       "ruby parenless multi-arg named argument matching sink name",
			files:      ruby("  return head(400) unless UrlSafety::Checker.validate mode: :strict, target: debug"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},
		{
			name:       "ruby leading if with :: namespace and parenless named argument",
			files:      ruby("  if !UrlSafety::Checker.validate value: target\n    return head(400)\n  end"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: if !UrlSafety::Checker.validate value: target",
		},
		{
			name:       "ruby leading if with :: namespace and negative parenless named argument",
			files:      ruby("  if !UrlSafety::Checker.validate target: debug\n    return head(400)\n  end"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},
		{
			name:       "ruby leading if with symbol literal before || guard",
			files:      ruby("  if debug == :strict || !validate(target)\n    return head(400)\n  end"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: if debug == :strict || !validate(target)",
		},
		{
			name:       "python parenthesized condition with keyword argument on sink variable",
			files:      flask("    if (not debug) or not validate(value=name):\n        abort(400)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 7: if (not debug) or not validate(value=name):",
		},
		{
			name:       "python parenthesized condition with keyword argument named like sink variable",
			files:      flask("    if (not debug) or not validate(name=debug):\n        abort(400)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "name<-source",
			absent:     "guard=",
		},

		// Trailing ':' on Python conditions, including elif, colons inside strings/parens, and one-line bodies.
		{
			name:       "python parenthesized condition with one-line rejected branch naming sink variable",
			files:      flask("    if (not debug) or not validate(debug): return redirect(name)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "name<-source",
			absent:     "validate(debug)",
		},
		{
			name:       "python parenthesized condition with trailing comment after colon",
			files:      flask("    if (not debug) or not validate(name):  # reject invalid\n        abort(400)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 7: if (not debug) or not validate(name):",
		},
		{
			name:       "python condition with colon inside string literal before trailing colon",
			files:      flask("    if (debug != \"a:b\") or not validate(name):\n        abort(400)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 7: if (debug != \"a:b\") or not validate(name):",
		},
		{
			name:       "python elif parenthesized condition with trailing colon",
			files:      flask("    if not name:\n        abort(400)\n    elif (not debug) or not validate(name):\n        abort(400)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 9: elif (not debug) or not validate(name):",
		},
		{
			name:       "python one-line guard after identifier colon",
			files:      flask("    if not debug: return redirect(name)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "name<-source",
			absent:     "guard=",
		},
		{
			name:       "python parenthesized group continued with is operator",
			files:      flask("    if (debug) is None or not validate(name):\n        abort(400)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 7: if (debug) is None or not validate(name):",
		},
		{
			name:       "ruby parenthesized group continued with dot method call",
			files:      ruby("  return head(400) unless (debug || admin).present? && validate(target)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: return head(400) unless (debug || admin).present? && validate(target)",
		},
		{
			name:       "go parenthesized group continued with equality comparison",
			files:      golang("if (len(debug) > 0) == true || !validate(target) {\n\t\treturn\n\t}"),
			rule:       goSQL,
			confidence: "guarded",
			want:       "guard=line 8: if (len(debug) > 0) == true || !validate(target) {",
		},

		// Ruby namespace where the guard cue itself sits before '::', and leading '::'.
		{
			name:       "ruby guard cue in namespace before ::",
			files:      ruby("  return head(400) unless UrlValidator::Checker.ok?(target)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: return head(400) unless UrlValidator::Checker.ok?(target)",
		},
		{
			name:       "ruby top-level :: namespace guard",
			files:      ruby("  return head(400) unless ::UrlSafety::Checker.validate(target)"),
			rule:       sqli,
			confidence: "guarded",
			want:       "guard=line 6: return head(400) unless ::UrlSafety::Checker.validate(target)",
		},
		{
			name:       "ruby guard cue in namespace on unrelated variable",
			files:      ruby("  return head(400) unless UrlValidator::Checker.ok?(debug)"),
			rule:       sqli,
			confidence: "propagated",
			want:       "target<-source",
			absent:     "guard=",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for path, src := range tc.files {
				writeFile(t, root, path, src)
			}
			var evidence string
			for range 2 {
				got, err := New().AnalyzeSource(context.Background(), root)
				if err != nil {
					t.Fatal(err)
				}
				var found int
				for _, f := range got {
					if f.RuleID != tc.rule {
						continue
					}
					found++
					if f.DataFlowConfidence != tc.confidence {
						t.Fatalf("confidence = %q, want %q; evidence: %s", f.DataFlowConfidence, tc.confidence, f.DataFlowEvidence)
					}
					if !strings.Contains(f.DataFlowEvidence, tc.want) {
						t.Fatalf("evidence %q, want %q", f.DataFlowEvidence, tc.want)
					}
					if tc.absent != "" && strings.Contains(f.DataFlowEvidence, tc.absent) {
						t.Fatalf("evidence %q must not contain %q", f.DataFlowEvidence, tc.absent)
					}
					wantDisp := "needs-review-counterevidence"
					if tc.confidence == "propagated" {
						wantDisp = "needs-runtime-proof"
					}
					if f.ValidationDisposition != wantDisp {
						t.Fatalf("disposition = %q, want %q; evidence: %s", f.ValidationDisposition, wantDisp, f.DataFlowEvidence)
					}
					if evidence != "" && evidence != f.DataFlowEvidence {
						t.Fatalf("evidence changed between runs: %q then %q", evidence, f.DataFlowEvidence)
					}
					evidence = f.DataFlowEvidence
				}
				if found != 1 {
					t.Fatalf("found %d %s findings, want 1", found, tc.rule)
				}
			}
		})
	}
}

func TestGuardLinePartsExtendedForms(t *testing.T) {
	for _, tc := range []struct{ line, code, checked string }{
		{"return head(400) unless UrlSafety::Checker.validate(target)", "return head(400) unless UrlSafety::Checker.validate(target)", "UrlSafety::Checker.validate(target)"},
		{"return head(400) unless ::UrlSafety::Checker.validate(target)", "return head(400) unless ::UrlSafety::Checker.validate(target)", "::UrlSafety::Checker.validate(target)"},
		{"return head(400) unless (debug || admin) && validate(target)", "return head(400) unless (debug || admin) && validate(target)", "(debug || admin) && validate(target)"},
		{"if (not debug) or not validate(name):", "if (not debug) or not validate(name):", "(not debug) or not validate(name)"},
		{"if (not debug) or not validate(debug): return redirect(name)", "if (not debug) or not validate(debug): return redirect(name)", "(not debug) or not validate(debug)"},
		{"if (debug != \"\") || !validate(target) {", "if (debug != \"\") || !validate(target) {", "(debug != \"\") || !validate(target) {"},
		{"if (debug != \"\") && !validate(target) {", "if (debug != \"\") && !validate(target) {", "(debug != \"\") && !validate(target) {"},
		{"if name:", "if name:", "name"},
		{"if name: return x", "if name: return x", "name"},
		{"if validate(name) or not debug:", "if validate(name) or not debug:", "validate(name) or not debug"},
		{"if mode == :strict || !validate(target):", "if mode == :strict || !validate(target):", "mode == :strict || !validate(target)"},
		{"if !UrlSafety::Checker.validate value: target", "if !UrlSafety::Checker.validate value: target", "!UrlSafety::Checker.validate value: target"},
		{"if mode == :strict || !validate(target)", "if mode == :strict || !validate(target)", "mode == :strict || !validate(target)"},
		{"if debug ? admin : validate(target)", "if debug ? admin : validate(target)", "debug ? admin : validate(target)"},
		{"if validate({\"a\": name}):", "if validate({\"a\": name}):", "validate({\"a\": name})"},
		{"if (not validate(name)):", "if (not validate(name)):", "(not validate(name))"},
		{"if (not validate(debug)): return redirect(name)", "if (not validate(debug)): return redirect(name)", "(not validate(debug))"},
		{"", "", ""},
		{"if ", "if ", ""},
		{"if ()", "if ()", "()"},
		{"unless ", "unless ", ""},
		{"if :", "if :", ""},
		{"if ::", "if ::", "::"},
	} {
		code, checked := guardLineParts(tc.line)
		if code != tc.code || checked != tc.checked {
			t.Errorf("guardLineParts(%q) = %q, %q; want %q, %q", tc.line, code, checked, tc.code, tc.checked)
		}
	}
}

func TestGuardOperandsKeepNamespacedAndNamedArgumentsWhole(t *testing.T) {
	for _, line := range []string{
		"UrlSafety::Checker.validate(value: target)",
		"UrlSafety::Checker.validate value: target",
		"UrlSafety::Checker.validate mode: :strict, target: debug",
		"mode == :strict",
	} {
		operands := guardOperands(line)
		if len(operands) != 1 || strings.TrimSpace(operands[0]) != line {
			t.Errorf("guardOperands(%q) = %#v, want one operand", line, operands)
		}
	}
}

func TestGuardConditionFormsLargeInputSpeed(t *testing.T) {
	nested := "if " + strings.Repeat("(", 600) + "!validate(target)" + strings.Repeat(")", 600) + ":"
	orChain := "if " + strings.Repeat("(debug != \"\") || ", 150) + "!validate(target) {"
	andChain := "if " + strings.Repeat("(debug != \"\") && ", 150) + "!validate(target) {"
	nsChain := "return head(400) unless " + strings.Repeat("Mod::", 400) + "validate(target)"
	colons := "if " + strings.Repeat("a:", 500)

	start := time.Now()
	for _, tc := range []struct {
		line string
		want bool
	}{
		{nested, true},
		{orChain, true},
		{andChain, false},
		{nsChain, true},
		{colons, false},
	} {
		lines := []string{tc.line, "return", "}", "query(target)"}
		ev, _ := guardedVariableEvidenceAt(lines, 1, "target", 0, nil)
		if got := ev != ""; got != tc.want {
			t.Errorf("large input %q... got %v, want %v", tc.line[:min(len(tc.line), 40)], got, tc.want)
		}
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("large guard inputs took %v, want linear-time (<500ms)", elapsed)
	}
}

func TestGuardConditionFormsAddOrRemoveNoFindings(t *testing.T) {
	cases := []struct {
		name      string
		path      string
		unguarded string
		guarded   string
	}{
		{
			name:      "ruby",
			path:      "app.rb",
			unguarded: "\nget \"/search\" do\n  target = params[:url]\n  debug = params[:debug]\n  ActiveRecord::Base.connection.execute(\"SELECT * FROM t WHERE u = '#{target}'\")\nend\n",
			guarded:   "\nget \"/search\" do\n  target = params[:url]\n  debug = params[:debug]\n  return head(400) unless UrlSafety::Checker.validate(target)\n  ActiveRecord::Base.connection.execute(\"SELECT * FROM t WHERE u = '#{target}'\")\nend\n",
		},
		{
			name:      "python",
			path:      "app.py",
			unguarded: "\n@app.route(\"/search\")\ndef search():\n    name = request.args.get(\"name\")\n    debug = request.args.get(\"debug\")\n    return cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n",
			guarded:   "\n@app.route(\"/search\")\ndef search():\n    name = request.args.get(\"name\")\n    debug = request.args.get(\"debug\")\n    if (not debug) or not validate(name):\n        abort(400)\n    return cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n",
		},
		{
			name:      "go",
			path:      "main.go",
			unguarded: "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n\ttarget := q.Get(\"name\")\n\tdebug := q.Get(\"debug\")\n\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n}) }\n",
			guarded:   "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n\ttarget := q.Get(\"name\")\n\tdebug := q.Get(\"debug\")\n\tif (debug != \"\") || !validate(target) {\n\t\treturn\n\t}\n\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n}) }\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r1, r2 := t.TempDir(), t.TempDir()
			writeFile(t, r1, "aaa/"+tc.path, "if validate(target) { return }\n")
			writeFile(t, r1, tc.path, tc.unguarded)
			writeFile(t, r2, tc.path, tc.guarded)
			writeFile(t, r2, "zzz/"+tc.path, "if validate(target) { return }\n")
			g1, err := New().AnalyzeSource(context.Background(), r1)
			if err != nil {
				t.Fatal(err)
			}
			g2, err := New().AnalyzeSource(context.Background(), r2)
			if err != nil {
				t.Fatal(err)
			}
			if len(g1) == 0 || len(g1) != len(g2) {
				t.Fatalf("want equal nonzero finding counts: unguarded=%d guarded=%d", len(g1), len(g2))
			}
			for i := range g1 {
				if g1[i].DataFlowConfidence != "propagated" || g2[i].DataFlowConfidence != "guarded" {
					t.Fatalf("unexpected confidence with sibling files: %s vs %s", g1[i].DataFlowConfidence, g2[i].DataFlowConfidence)
				}
				if g1[i].RuleID != g2[i].RuleID {
					t.Fatalf("finding[%d] rule changed: %q vs %q", i, g1[i].RuleID, g2[i].RuleID)
				}
			}
		})
	}
}
