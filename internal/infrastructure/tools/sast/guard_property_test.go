package sast

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// A guard on one property of a container checks that property only. A sink that reads another
// property of the same container is not guarded by it, while a guard on the same property or on the
// whole container still counts.
func TestGuardOnContainerPropertyCountsOnlyForThatProperty(t *testing.T) {
	js := func(body, sink string) map[string]string {
		return map[string]string{"routes/proxy.js": "\nrouter.get(\"/proxy\", async (req, res) => {\n" + body +
			"\n  const r = await fetch(" + sink + ")\n  res.send(await r.text())\n})\n"}
	}
	flask := func(body, sink string) map[string]string {
		return map[string]string{"app.py": "\n@app.route(\"/search\")\ndef search():\n" + body +
			"\n    return cursor.execute(\"SELECT * FROM users WHERE name = '\" + " + sink + " + \"'\")\n"}
	}
	golang := func(guard string) map[string]string {
		return map[string]string{"main.go": "package main\n\nfunc init() { http.HandleFunc(\"/search\", func(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query()\n\tif !validate(" + guard +
			") {\n\t\treturn\n\t}\n\trows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + q.Get(\"name\") + \"'\")\n}) }\n"}
	}
	ruby := func(guard string) map[string]string {
		return map[string]string{"app.rb": "\nget \"/search\" do\n  q = params[:filter]\n  return head(400) unless validate(" + guard +
			")\n  ActiveRecord::Base.connection.execute(\"SELECT * FROM t WHERE u = '#{q[:url]}'\")\nend\n"}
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
			name:  "guard on a sibling property of a query container",
			files: js("  const q = req.query\n  if (!validate(q.debug)) return res.status(400).end()", "q.url"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on a sibling property read through brackets",
			files: js("  const q = req.query\n  if (!validate(q[\"debug\"])) return res.status(400).end()", "q[\"url\"]"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on a sibling property of a body container",
			files: js("  const opts = req.body\n  if (!validate(opts.debug)) return res.status(400).end()", "opts.url"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on a sibling property named like an operator",
			files: js("  const q = req.query\n  if (!validate(q.or)) return res.status(400).end()", "q.url"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on a sibling property named like a keyword",
			files: js("  const q = req.query\n  if (!validate(q?.return)) return res.status(400).end()", "q.url"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on a sibling symbol named like an operator",
			files: ruby("q[:and]"),
			rule:  sqli, confidence: "propagated",
		},
		{
			name:  "guard on the same property named like an operator",
			files: js("  const q = req.query\n  if (!validate(q.or)) return res.status(400).end()", "q.or"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 4: if (!validate(q.or))",
		},
		{
			name: "guard on a sibling property before a path too long to keep",
			files: js("  const q = req.query\n  if (!validate(q.debug)) return res.status(400).end()\n  const a = q.url\n  const b = a\n"+
				"  const c = b\n  const d = c\n  const e = d\n  const f = e", "f"),
			rule: ssrf, confidence: "propagated",
		},
		{
			name:  "guard on the same property",
			files: js("  const q = req.query\n  if (!validate(q.url)) return res.status(400).end()", "q.url"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 4: if (!validate(q.url))",
		},
		{
			name:  "guard on the whole container",
			files: js("  const q = req.query\n  if (!validate(q)) return res.status(400).end()", "q.url"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 4: if (!validate(q))",
		},
		{
			name:  "guard on a request field before the variable is read from another field",
			files: js("  if (!validate(req.query.url)) return res.status(400).end()\n  const url = req.query.other", "url"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on the request field the variable is read from",
			files: js("  if (!validate(req.query.url)) return res.status(400).end()\n  const url = req.query.url", "url"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 3: if (!validate(req.query.url))",
		},
		{
			name:  "guard on a variable named like a property the sink reads",
			files: js("  const debug = req.query.debug\n  if (!validate(debug)) return res.status(400).end()", "config.debug"),
			rule:  ssrf, confidence: "!guarded",
		},
		{
			name:  "python keyword argument named like the sink variable",
			files: flask("    name = request.args.get(\"name\")\n    debug = request.args.get(\"debug\")\n    if not validate(name=debug):\n        abort(400)", "name"),
			rule:  sqli, confidence: "propagated",
		},
		{
			name:  "python guard on the sink variable passed by keyword",
			files: flask("    name = request.args.get(\"name\")\n    if not validate(value=name):\n        abort(400)", "name"),
			rule:  sqli, confidence: "guarded", want: "guard=line 5: if not validate(value=name):",
		},
		{
			name:  "go guard on a sibling key",
			files: golang(`q.Get("debug")`),
			rule:  "go-sql-dynamic-query", confidence: "propagated",
		},
		{
			name:  "go guard on the same key",
			files: golang(`q.Get("name")`),
			rule:  "go-sql-dynamic-query", confidence: "guarded", want: "guard=line 5:",
		},
		{
			name:  "ruby guard on a sibling symbol key",
			files: ruby("q[:debug]"),
			rule:  sqli, confidence: "propagated",
		},
		{
			name:  "ruby guard on the same symbol key",
			files: ruby("q[:url]"),
			rule:  sqli, confidence: "guarded", want: "unless validate(q[:url])",
		},
		{
			name:  "guard on a sibling before the variable is read from the container",
			files: js("  const q = req.query\n  if (!validate(q.debug)) return res.status(400).end()\n  const target = q.url", "target"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on the member that the variable is read from",
			files: js("  const q = req.query\n  if (!validate(q.url)) return res.status(400).end()\n  const target = q.url", "target"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 4: if (!validate(q.url))",
		},
		{
			name:  "guard on the whole container before the variable is read from it",
			files: js("  const q = req.query\n  if (!validate(q)) return res.status(400).end()\n  const target = q.url", "target"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 4: if (!validate(q))",
		},
		{
			name:  "guard on a sibling before the variable is destructured",
			files: js("  const q = req.query\n  if (!validate(q.debug)) return res.status(400).end()\n  const { url: target } = q", "target"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on the member that is destructured",
			files: js("  const q = req.query\n  if (!validate(q.url)) return res.status(400).end()\n  const { url: target } = q", "target"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 4: if (!validate(q.url))",
		},
		{
			name:  "guard on the member that is destructured by a quoted key",
			files: js("  const q = req.query\n  if (!validate(q.url)) return res.status(400).end()\n  const { 'url': target } = q", "target"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 4: if (!validate(q.url))",
		},
		{
			name:  "guard on a variable read from a sibling member",
			files: js("  const q = req.query\n  const debug = q.debug\n  if (!validate(debug)) return res.status(400).end()", "q.url"),
			rule:  ssrf, confidence: "propagated",
		},
		{
			name:  "guard on a variable read from the same member",
			files: js("  const q = req.query\n  const u = q.url\n  if (!validate(u)) return res.status(400).end()", "q.url"),
			rule:  ssrf, confidence: "guarded", want: "guard=line 5: if (!validate(u))",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for path, src := range tc.files {
				writeFile(t, root, path, src)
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
				switch {
				case tc.confidence == "!guarded":
					if f.DataFlowConfidence == "guarded" || f.ValidationDisposition == "needs-review-counterevidence" {
						t.Fatalf("an unrelated guard counted: %s / %s; evidence: %s", f.DataFlowConfidence, f.ValidationDisposition, f.DataFlowEvidence)
					}
				case f.DataFlowConfidence != tc.confidence:
					t.Fatalf("confidence = %q, want %q; evidence: %s", f.DataFlowConfidence, tc.confidence, f.DataFlowEvidence)
				case tc.confidence == "propagated" && f.ValidationDisposition != "needs-runtime-proof":
					t.Fatalf("disposition = %q, want needs-runtime-proof; evidence: %s", f.ValidationDisposition, f.DataFlowEvidence)
				case !strings.Contains(f.DataFlowEvidence, tc.want):
					t.Fatalf("evidence %q, want %q", f.DataFlowEvidence, tc.want)
				}
			}
			if !found {
				t.Fatalf("no %s finding", tc.rule)
			}
		})
	}
}

func TestMemberReads(t *testing.T) {
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"fetch(q.url)", []string{"url"}},
		{`f(q?.url, q["debug"], q[:next], q.get("a"), q.Get("b"))`, []string{"url", "debug", "next", "a", "b"}},
		{"validate(q)", nil},
		{"validate(q, q.url)", nil},
		{"validate(q[key])", nil},
		{"validate(cfg.q, q.debug)", []string{"debug"}}, // a member named q is another value
		{"validate(cfg.q.url, q.debug)", []string{"debug"}},
		{"validate(sq.url)", nil},
	} {
		if got := memberReads("q", tc.line); !slices.Equal(got, tc.want) {
			t.Errorf("memberReads(q, %q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}
