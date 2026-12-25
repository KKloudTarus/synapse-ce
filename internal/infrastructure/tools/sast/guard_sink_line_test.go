package sast

import (
	"context"
	"strings"
	"testing"
)

// dataFlowOn returns the evidence and confidence of the rule's finding on the last line it reports.
func dataFlowOn(t *testing.T, path, src, rule string) (evidence, confidence string) {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, path, src)
	got, err := New().AnalyzeSource(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	line := 0
	for _, f := range got {
		if f.RuleID == rule && f.Line > line {
			line, evidence, confidence = f.Line, f.DataFlowEvidence, f.DataFlowConfidence
		}
	}
	if line == 0 {
		t.Fatalf("no %s finding", rule)
	}
	return evidence, confidence
}

func proxyHandler(body string) string {
	return "\nrouter.get(\"/proxy\", async (req, res) => {\n  let t = req.query.url\n  const debug = req.query.debug\n  const q = req.body\n  " + body + "\n})\n"
}

// A guard on the old value of a name says nothing about the value that the sink line assigns to the
// name before the call.
func TestSinkLineReassignmentDropsEarlierChecks(t *testing.T) {
	const guard = "if (!validate(t)) return res.end()\n  "
	for _, tc := range []struct{ name, body, want string }{
		{"other variable", guard + "t = debug; return fetch(t)", "propagated"},
		{"other variable under a condition", guard + "if (debug) t = debug; return fetch(t)", "propagated"},
		{"after a comparison", guard + "if (mode === 'x') t = debug; return fetch(t)", "propagated"},
		{"in a block", guard + "if (mode) { t = debug } return fetch(t)", "propagated"},
		{"compound assignment", guard + "t += debug; return fetch(t)", "propagated"},
		{"container member", guard + "t = q.x; return fetch(t)", "propagated"},
		{"destructured", guard + "({ t, k: v } = q); return fetch(t)", "propagated"},
		{"guard on the same line before", "if (!validate(t)) return 1; t = debug; return fetch(t)", "propagated"},
		{"value replaced when the guard fails", "if (!validate(t)) t = debug; return fetch(t)", "propagated"},
		{"guard on the request field of that name", "if (!validate(req.query.t)) return res.end()\n  t = debug; return fetch(t)", "propagated"},
		{"derived from itself", guard + "t = t.trim(); return fetch(t)", "guarded"},
		{"receives the result", guard + "t = await fetch(t)", "guarded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ev, got := dataFlowOn(t, "routes/proxy.js", proxyHandler(tc.body), "ssrf-fetch-user-url"); got != tc.want {
				t.Fatalf("confidence = %q, want %q; evidence: %s", got, tc.want, ev)
			}
		})
	}
}

// Two handlers on one line each often use the same name for unrelated values.
func TestOneLineHandlersDoNotShareChecks(t *testing.T) {
	for _, tc := range []struct{ name, first string }{
		{"guard", "const id = req.query.id; if (!validate(id)) return res.end(); res.send(id)"},
		{"sanitizer", "const id = escape(req.query.id); res.send(id)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "\napp.get('/a', (req, res) => { " + tc.first + " })\napp.post('/x', async ({ body }, res) => { const id = body.id; await fetch(id) })\n"
			if ev, got := dataFlowOn(t, "routes/proxy.js", src, "ssrf-fetch-user-url"); got == "guarded" || got == "sanitized" {
				t.Fatalf("a check in another handler counted: %s", ev)
			}
		})
	}
}

func TestGuardForms(t *testing.T) {
	const ssrf, sqli, goSQL = "ssrf-fetch-user-url", "generic-sql-dynamic-execute", "go-sql-dynamic-query"
	js := func(body string) (string, string) { return "routes/proxy.js", proxyHandler(body) }
	ruby := func(guard string) (string, string) {
		return "app.rb", "\nget \"/search\" do\n  target = params[:url]\n  debug = params[:debug]\n  " + guard +
			"\n  ActiveRecord::Base.connection.execute(\"SELECT * FROM t WHERE u = '#{target}'\")\nend\n"
	}
	golang := func(guard string) (string, string) {
		return "main.go", "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n" +
			"\ttarget := q.Get(\"name\")\n\tdebug := q.Get(\"debug\")\n\t" + guard + "\n\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + target + \"'\")\n}) }\n"
	}
	const u, reject, fetch = "const u = new URL(req.query.url)\n  ", "return res.end()\n  ", "\n  return fetch(t)"
	for _, tc := range []struct {
		name  string
		build func(string) (string, string)
		body  string
		rule  string
		want  string
	}{
		{"host variable covers href", js, u + "const host = u.hostname\n  if (!allowlist.includes(host)) " + reject + "return fetch(u.href)", ssrf, "guarded"},
		{"destructured host covers href", js, u + "const { hostname } = u\n  if (!allowlist.includes(hostname)) " + reject + "return fetch(u.href)", ssrf, "guarded"},
		{"host covers a variable read from href", js, u + "if (!allowlist.includes(u.hostname)) " + reject + "const x = u.href\n  return fetch(x)", ssrf, "guarded"},
		{"href of a query is a plain member", js, "if (!validate(q.debug)) " + reject + "return fetch(q.href)", ssrf, "propagated"},

		{"ruby block on another variable", ruby, "return log(target) unless allowlist.any? { |h| debug == h }", sqli, "propagated"},
		{"go map literal on another variable", golang, "if !map[string]bool{\"allowlist\": true}[debug] { log(target); return }", goSQL, "propagated"},
		{"go block without a space", golang, "if validate(debug){ log(target); return }", goSQL, "propagated"},
		{"go init statement", golang, "if err = check(debug); !validate(target) {\n\t\treturn\n\t}", goSQL, "guarded"},

		{"chained condition on another variable", js, "return t ? null : validate(debug) ? fetch(t) : null", ssrf, "propagated"},

		{"tested result of another variable", js, "const { error } = validator.validate(debug); if (error) return log(t)" + fetch, ssrf, "propagated"},
		{"conditional result of another variable", js, "const x = validate(debug) ? t : null; if (x) return res.end()" + fetch, ssrf, "propagated"},
		{"guard as a name", js, "return validate(t, guard) ? next() : reject()" + fetch, ssrf, "guarded"},
		{"local name in a one-line callback", js, "hosts.forEach((h) => { const local = t })\n  if (!validate(local)) return res.end()" + fetch, ssrf, "propagated"},

		{"operand before the matched text", js, "if (!validate(t)) " + reject + "list.add(t + '|' + other)", "js-prefer-template", "guarded"},
		{"template sink behind another check", js, "if (validate(debug)) return db.query(`SELECT * FROM t WHERE a = '${t}'`)", "template-sql-interpolation", "propagated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, src := tc.build(tc.body)
			ev, got := dataFlowOn(t, path, src, tc.rule)
			if got != tc.want {
				t.Fatalf("confidence = %q, want %q; evidence: %s", got, tc.want, ev)
			}
			if got == "guarded" && !strings.Contains(ev, "guard=line ") {
				t.Fatalf("no guard line in evidence: %s", ev)
			}
		})
	}
}
