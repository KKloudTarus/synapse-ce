package sast

import (
	"context"
	"strings"
	"testing"
)

// A guard counts only through the expression it checks. A comment on the guard line, or the code the
// guard runs when it rejects the request, can name the sink variable without checking it.
func TestGuardCountsOnlyItsCheckedExpression(t *testing.T) {
	js := func(guard string) map[string]string {
		return map[string]string{"routes/proxy.js": "\nrouter.get(\"/proxy\", async (req, res) => {\n" +
			"  const target = req.query.url\n  const debug = req.query.debug\n" + guard +
			"\n  const r = await fetch(target)\n  res.send(await r.text())\n})\n"}
	}
	flask := func(guard string) map[string]string {
		return map[string]string{"app.py": "\n@app.route(\"/search\")\ndef search():\n" +
			"    name = request.args.get(\"name\")\n    debug = request.args.get(\"debug\")\n" + guard +
			"\n    return cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"}
	}
	jsSink := func(body string) map[string]string {
		return map[string]string{"routes/proxy.js": "\nrouter.get(\"/proxy\", async (req, res) => {\n" +
			"  const target = req.query.url\n  const debug = req.query.debug\n  " + body + "\n})\n"}
	}
	ruby := func(guard string) map[string]string {
		return map[string]string{"app.rb": "\nget \"/search\" do\n  target = params[:url]\n  debug = params[:debug]\n" + guard +
			"\n  ActiveRecord::Base.connection.execute(\"SELECT * FROM t WHERE u = '#{target}'\")\nend\n"}
	}
	golang := func(guard string) map[string]string {
		return map[string]string{"main.go": "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n" +
			"\ttarget := q.Get(\"name\")\n\tdebug := q.Get(\"debug\")\n\t" + guard +
			"\n\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n}) }\n"}
	}
	const ssrf, sqli = "ssrf-fetch-user-url", "generic-sql-dynamic-execute"
	for _, tc := range []struct {
		name       string
		files      map[string]string
		rule       string
		confidence string
		want       string
	}{
		{
			name:  "line comment names the sink variable",
			files: js("  if (!validate(debug)) return res.status(400).end() // target is fetched below"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "block comment names the sink variable",
			files: js("  if (!validate(debug)) /* target is fetched below */ return res.status(400).end()"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "rejected branch logs the sink variable",
			files: js("  if (!validate(debug)) return log(target)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "rejected branch redirects to the sink variable",
			files: js("  if (!validate(debug)) return res.redirect(target)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "braced rejected branch names the sink variable",
			files: js("  if (!validate(debug)) { log(target); return res.status(400).end() }"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "python comment names the sink variable",
			files: flask("    if not validate(debug):  # name is used below\n        abort(400)"),
			rule:  sqli, confidence: "propagated", want: "name<-source",
		},
		{
			name:  "python one-line rejected branch names the sink variable",
			files: flask("    if not validate(debug): return redirect(name)"),
			rule:  sqli, confidence: "propagated", want: "name<-source",
		},
		{
			name:  "guard on the sink variable with a comment",
			files: js("  if (!validate(target)) return res.status(400).end() // reject unknown hosts"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: if (!validate(target))",
		},
		{
			name:  "guard on the sink variable that also logs it",
			files: js("  if (!allowedHosts.has(target)) return log(target)"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: if (!allowedHosts.has(target))",
		},
		{
			name:  "guard condition split over two lines",
			files: js("  if (!validate(debug) ||\n      !allowedHosts.has(target)) return res.status(400).end()"),
			rule:  ssrf, confidence: "guarded", want: "!allowedHosts.has(target)",
		},
		{
			name:  "python guard on the sink variable with a comment",
			files: flask("    if not validate(name):  # reject unknown names\n        abort(400)"),
			rule:  sqli, confidence: "guarded", want: "guard=line 6: if not validate(name):",
		},
		{
			name:  "condition on the sink line checks another variable",
			files: jsSink("if (validate(debug)) return fetch(target)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "conditional expression on the sink line checks another variable",
			files: jsSink("return validate(debug) ? fetch(target) : null"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "short circuit on the sink line checks another variable",
			files: jsSink("return validate(debug) && fetch(target)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "earlier guard on a variable that the sink line only tests",
			files: jsSink("if (!validate(debug)) return res.end()\n  if (debug) return fetch(target)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "sink inside a condition whose branch names another variable",
			files: jsSink("if (!validate(debug)) return res.end()\n  if ((await fetch(target)).ok) return log(debug)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "sink call that reads nothing tracked behind a condition",
			files: jsSink("if (validate(debug)) return fetch(other)"),
			rule:  ssrf, confidence: "propagated", want: "debug<-source",
		},
		{
			name:  "condition on the sink line checks the sink variable",
			files: jsSink("if (validate(target)) return fetch(target)"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: if (validate(target))",
		},
		{
			name:  "conditional expression on the sink line checks the sink variable",
			files: jsSink("return validate(target) ? fetch(target) : null"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: return validate(target)",
		},
		{
			name:  "python postfix condition on the sink line checks another member",
			files: map[string]string{"app.py": "\n@app.route(\"/search\")\ndef search():\n    q = request.args\n    return cursor.execute(\"SELECT '\" + q.get(\"name\") + \"'\") if validate(q.get(\"debug\")) else None\n"},
			rule:  sqli, confidence: "propagated", want: "q<-source",
		},
		{
			name:  "split condition whose rejected branch names the sink variable",
			files: js("  if (!debug ||\n      !validate(debug)) return log(target)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "while condition whose branch names the sink variable",
			files: js("  while (!validate(debug)) return log(target)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "short circuit whose rejected operand names the sink variable",
			files: js("  validate(debug) || reject(target)"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "guard cue only in a comment",
			files: js("  if (!target) return res.end() // validate the host later"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "guard cue only in the rejected branch",
			files: js("  if (!target) return res.status(400).send('validate your url')"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "nested condition checks another variable",
			files: js("  if (target) { if (!validate(debug)) return res.end() }"),
			rule:  ssrf, confidence: "propagated", want: "target<-source",
		},

		{
			name:  "ruby then branch names the sink variable",
			files: ruby("  if !validate(debug) then return log(target) end"),
			rule:  sqli, confidence: "propagated", want: "target<-source",
		},
		{
			name:  "ruby elsif branch names the sink variable",
			files: ruby("  if debug.nil?\n    log(debug)\n  elsif !validate(debug) then return log(target)\n  end"),
			rule:  sqli, confidence: "propagated", want: "target<-source",
		},

		{
			name:  "go one-line block names the sink variable",
			files: golang("if !validate(debug) { log(target); return }"),
			rule:  "go-sql-dynamic-query", confidence: "propagated", want: "target<-q",
		},

		{
			name:  "python conditional expression names the sink variable in both results",
			files: flask("    x = log(name) if validate(debug) else reject(name)"),
			rule:  sqli, confidence: "propagated", want: "name<-source",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for path, src := range tc.files {
				writeFile(t, root, path, src)
			}
			var evidence string
			for range 3 {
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
					if f.DataFlowConfidence != tc.confidence {
						t.Fatalf("confidence = %q, want %q; evidence: %s", f.DataFlowConfidence, tc.confidence, f.DataFlowEvidence)
					}
					if !strings.Contains(f.DataFlowEvidence, tc.want) {
						t.Fatalf("evidence %q, want %q", f.DataFlowEvidence, tc.want)
					}
					if tc.confidence == "propagated" && (f.ValidationDisposition != "needs-runtime-proof" || strings.Contains(f.DataFlowEvidence, "validate(debug)")) {
						t.Fatalf("disposition %q, evidence %q: an unrelated guard must not count", f.ValidationDisposition, f.DataFlowEvidence)
					}
					if evidence != "" && evidence != f.DataFlowEvidence {
						t.Fatalf("evidence changed between scans: %q then %q", evidence, f.DataFlowEvidence)
					}
					evidence = f.DataFlowEvidence
				}
				if !found {
					t.Fatalf("no %s finding", tc.rule)
				}
			}
		})
	}
}

func TestGuardLineParts(t *testing.T) {
	for _, tc := range []struct{ line, code, checked string }{
		{"if (!validate(debug)) return log(target)", "if (!validate(debug)) return log(target)", "(!validate(debug))"},
		{"if (!validate(debug)) return res.end() // target below", "if (!validate(debug)) return res.end() ", "(!validate(debug))"},
		{"if (!validate(debug)) /* target */ return res.end()", "if (!validate(debug)) " + strings.Repeat(" ", len("/* target */")) + " return res.end()", "(!validate(debug))"},
		{"if not validate(debug):  # name below", "if not validate(debug):  ", "not validate(debug)"},
		{"if not validate(debug): return redirect(name)", "if not validate(debug): return redirect(name)", "not validate(debug)"},
		{"if not check(name := request.args.get(\"name\")):", "if not check(name := request.args.get(\"name\")):", "not check(name := request.args.get(\"name\"))"},
		{"abort(400) unless allowed?(target)", "abort(400) unless allowed?(target)", "allowed?(target)"},
		{"if err := validate(target); err != nil {", "if err := validate(target); err != nil {", "err := validate(target); err != nil {"},
		{"if (!/^https?:\\/\\//.test(target)) return", "if (!/^https?:\\/\\//.test(target)) return", "(!/^https?:\\/\\//.test(target))"},
		{"if (!this.#allowed.has(target)) return", "if (!this.#allowed.has(target)) return", "(!this.#allowed.has(target))"},
		{"if (url !== \"http://localhost\") return", "if (url !== \"http://localhost\") return", "(url !== \"http://localhost\")"},
		{"if (!validate(debug) ||", "if (!validate(debug) ||", "(!validate(debug) ||"},
		{"!allowedHosts.has(target)) return res.end()", "!allowedHosts.has(target)) return res.end()", "!allowedHosts.has(target)) return res.end()"},
		{"verify.if_allowed(target)", "verify.if_allowed(target)", "verify.if_allowed(target)"},
	} {
		code, checked := guardLineParts(tc.line)
		if code != tc.code || checked != tc.checked {
			t.Errorf("guardLineParts(%q) = %q, %q; want %q, %q", tc.line, code, checked, tc.code, tc.checked)
		}
	}
}
