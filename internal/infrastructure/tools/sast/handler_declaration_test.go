package sast

import (
	"context"
	"testing"
)

func TestHandlerOpeningLineDeclaration(t *testing.T) {
	const router = `router.get("/p", async (req, res) => { `
	for _, tc := range []struct{ name, opening, guard, sink, want string }{
		{"same property", router + "const q = req.query", "q.url", "q.url", "guarded"},
		{"whole container", router + "const q = req.query", "q", "q.url", "guarded"},
		{"sibling", router + "const q = req.query", "q.debug", "q.url", "propagated"},
		{"unrelated", router + "const q = req.query", "debug", "q.url", "propagated"},
		{"no guard", router + "const q = req.query", "", "q.url", "propagated"},
		{"scalar", router + "const target = req.query.target", "target", "target", "guarded"},
		{"single parameter", `router.get("/p", req=>{let q = req.query`, "q.url", "q.url", "guarded"},
		{"after closed callback", `run(() => { const unused = 1 }); ` + router + "const q = req.query", "q.url", "q.url", "guarded"},
		{"nested object", router + "const q = req.query || { label: '}' }", "q.url", "q.url", "guarded"},
		{"own line", router + "\n  const q = req.query", "q.url", "q.url", "guarded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.opening + "\n"
			if tc.guard != "" {
				src += "  if (!validate(" + tc.guard + ")) return res.end()\n"
			}
			root := t.TempDir()
			writeFile(t, root, "routes/proxy.js", src+"  const r = await fetch("+tc.sink+")\n})\n")
			got, err := New().AnalyzeSource(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].RuleID != "ssrf-fetch-user-url" {
				t.Fatalf("want one ssrf-fetch-user-url finding, got %v", got)
			}
			disposition := "needs-runtime-proof"
			if tc.want == "guarded" {
				disposition = "needs-review-counterevidence"
			}
			f := got[0]
			if f.DataFlowConfidence != tc.want || f.ValidationDisposition != disposition {
				t.Fatalf("got %s / %s, want %s / %s; evidence: %s", f.DataFlowConfidence, f.ValidationDisposition, tc.want, disposition, f.DataFlowEvidence)
			}
		})
	}
}

// A callback that closes on the same line keeps its locals to itself: its declaration must not
// escape into the enclosing handler and become tracked taint on a later sink.
func TestClosedCallbackDeclarationDoesNotEscape(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"closed callback", "run(async () => { const q = req.query })\n  const r = await fetch(q.url)"},
		{"following block", "run(async () => { const q = req.query }); if (debug) {\n    const r = await fetch(q.url)\n  }"},
		{"trailing comment", "run(async () => { const q = req.query }) // {\n  const r = await fetch(q.url)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "router.get(\"/p\", async (req, res) => {\n  " + tc.body + "\n})\n"
			root := t.TempDir()
			writeFile(t, root, "routes/proxy.js", src)
			got, err := New().AnalyzeSource(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].RuleID != "ssrf-fetch-user-url" {
				t.Fatalf("want one ssrf-fetch-user-url finding, got %v", got)
			}
			if got[0].DataFlowConfidence != "variable-derived" || got[0].ValidationDisposition != "needs-runtime-proof" {
				t.Fatalf("a closed callback local leaked into the enclosing flow: %s / %s; evidence: %s",
					got[0].DataFlowConfidence, got[0].ValidationDisposition, got[0].DataFlowEvidence)
			}
		})
	}
}

// An arrow-looking string in an assignment value must not be mistaken for an arrow handler body.
func TestArrowInsideStringDoesNotHideDeclaration(t *testing.T) {
	const src = `router.get("/p", async (req, res) => {
  const target = req.query.url || "default => { fallback"
  if (!validate(target)) return res.end()
  const r = await fetch(target)
})
`
	root := t.TempDir()
	writeFile(t, root, "routes/proxy.js", src)
	got, err := New().AnalyzeSource(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].RuleID != "ssrf-fetch-user-url" {
		t.Fatalf("want one ssrf-fetch-user-url finding, got %v", got)
	}
	if got[0].DataFlowConfidence != "guarded" || got[0].ValidationDisposition != "needs-review-counterevidence" {
		t.Fatalf("got %s / %s, want guarded / needs-review-counterevidence; evidence: %s",
			got[0].DataFlowConfidence, got[0].ValidationDisposition, got[0].DataFlowEvidence)
	}
}
