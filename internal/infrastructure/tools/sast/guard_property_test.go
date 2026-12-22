package sast

import (
	"context"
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
