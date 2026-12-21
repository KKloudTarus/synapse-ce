package ast

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeinventory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"

	"github.com/KKloudTarus/synapse-ce/internal/domain/pythonprogram"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A missing sidecar binary must degrade to available=false with no error (the provider is optional
// enrichment), so a caller falls back to its own counting rather than failing.
func TestProviderUnavailableWhenBinaryMissing(t *testing.T) {
	p := New("/nonexistent/synapse-ast-does-not-exist")
	counts, available, err := p.FunctionCounts(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("missing binary must not error, got %v", err)
	}
	if available {
		t.Errorf("missing binary must report available=false")
	}
	if counts != nil {
		t.Errorf("missing binary must return nil counts, got %v", counts)
	}
}

func TestProviderEmptyRoot(t *testing.T) {
	_, available, err := New("").FunctionCounts(context.Background(), "")
	if err != nil || available {
		t.Errorf("empty root: want (unavailable, no error), got available=%v err=%v", available, err)
	}
}

func TestBugsUnavailableWhenBinaryMissing(t *testing.T) {
	p := New("/nonexistent/synapse-ast-does-not-exist")
	bugs, available, err := p.Bugs(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("missing binary must not error, got %v", err)
	}
	if available || len(bugs.Findings) != 0 {
		t.Errorf("missing binary must report unavailable + no bugs, got available=%v bugs=%d", available, len(bugs.Findings))
	}
}

func TestComplexityUnavailableWhenBinaryMissing(t *testing.T) {
	p := New("/nonexistent/synapse-ast-does-not-exist")
	report, available, err := p.Complexity(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("missing binary must not error, got %v", err)
	}
	if available {
		t.Errorf("missing binary must report available=false")
	}
	if len(report.Functions) != 0 {
		t.Errorf("missing binary must return an empty report, got %+v", report)
	}
}

func TestAnalyzeUnavailableWhenBinaryMissing(t *testing.T) {
	report, err := New("/nonexistent/synapse-ast-does-not-exist").Analyze(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("missing binary must not error, got %v", err)
	}
	if len(report.Findings) != 0 || report.Truncated || !report.Unavailable {
		t.Errorf("missing binary must report unavailable, got %+v", report)
	}
}

func TestQualityBackendOutcome(t *testing.T) {
	failure := errors.New("runner failed")
	for _, tc := range []struct {
		name        string
		runner      fakeRunner
		unavailable bool
		failed      bool
	}{
		{"backend absent", fakeRunner{result: ports.ToolResult{ExitCode: 3}}, true, false},
		{"binary missing", fakeRunner{err: os.ErrNotExist}, true, false},
		{"runner error", fakeRunner{err: failure}, false, true},
		{"timeout", fakeRunner{result: ports.ToolResult{TimedOut: true}, stdout: []byte(`{"findings":[]}`)}, false, true},
		{"abnormal exit", fakeRunner{result: ports.ToolResult{ExitCode: 2}}, false, true},
		{"completed empty", fakeRunner{stdout: []byte(`{"findings":[]}`)}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New("synapse-ast").WithRunner(tc.runner)
			got, err := p.Analyze(t.Context(), t.TempDir())
			if got.Unavailable != tc.unavailable || (err != nil) != tc.failed {
				t.Fatalf("analysis = %+v, error = %v", got, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := New(os.Args[0]).Analyze(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("direct cancellation = %v", err)
	}
}

func TestQualityRejectsWrongDocument(t *testing.T) {
	for _, wire := range []string{"null", "{}", `{"findings":null,"functions":null,"bugs":null}`, `{"findings":[{"kind":"quality","rule":"python-star-import","file":"app.py","line":1}]}`} {
		p := New("synapse-ast").WithRunner(fakeRunner{stdout: []byte(wire)})
		svc := codequality.New(codeanalysis.New(), codequality.WithStructuralAnalyzer(p), codequality.WithComplexity(p, 15), codequality.WithBugs(p))
		rep, err := svc.BuildReport(t.Context(), t.TempDir())
		if err == nil || len(rep.ASTCoverage) != 3 {
			t.Fatalf("invalid response %s: outcomes=%v err=%v", wire, rep.ASTCoverage, err)
		}
		validStructural := strings.Contains(wire, "python-star-import")
		for _, outcome := range rep.ASTCoverage {
			if outcome.Dimension == "structural" && validStructural {
				if outcome.Status != "completed" || len(rep.Findings) != 1 || rep.Findings[0].RuleKey != "python-star-import" {
					t.Fatalf("lost valid structural result: %+v", rep)
				}
			} else if outcome.Status != "failed" || outcome.Reason != "analysis_failed" {
				t.Fatalf("invalid response %s: %+v", wire, outcome)
			}
		}
	}
}

func TestAnalyzePropagatesTruncated(t *testing.T) {
	p := New("synapse-ast").WithRunner(fakeRunner{stdout: []byte(`{"findings":[{"kind":"quality","rule":"swift:force-unwrap","file":"a.swift","line":1}],"truncated":true}`)})
	report, err := p.Analyze(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !report.Truncated || len(report.Findings) != 1 {
		t.Fatalf("report = %+v, want truncated report with one finding", report)
	}
}

func TestAnalyzeMalformedJSON(t *testing.T) {
	p := New("synapse-ast").WithRunner(fakeRunner{stdout: []byte("not json")})
	if _, err := p.Analyze(context.Background(), t.TempDir()); err == nil {
		t.Fatal("malformed quality JSON must error")
	}
}

func TestAnalyzeCanceledRunner(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := New("synapse-ast").WithRunner(fakeRunner{err: context.Canceled})
	if _, err := p.Analyze(ctx, t.TempDir()); err != context.Canceled {
		t.Fatalf("canceled analysis error = %v, want context.Canceled", err)
	}
}

func TestAnalyzeTimedOutRunner(t *testing.T) {
	want := context.DeadlineExceeded
	p := New("synapse-ast").WithRunner(fakeRunner{result: ports.ToolResult{TimedOut: true}, err: want})
	if _, err := p.Analyze(context.Background(), t.TempDir()); err != want {
		t.Fatalf("timed-out analysis error = %v, want %v", err, want)
	}
}

func TestPythonFactsValidatesSidecarDocument(t *testing.T) {
	document := pythonprogram.Document{
		SchemaVersion: pythonprogram.SchemaVersion,
		FilesSeen:     1,
		FilesParsed:   1,
		Modules: []pythonprogram.Module{{
			Name: "app", File: "app.py", Pos: pythonprogram.Position{File: "app.py", Line: 1},
		}},
		Symbols: []pythonprogram.Symbol{{
			ID: "python:app:<module>", Module: "app", QualifiedName: "<module>", Name: "app",
			Kind: pythonprogram.SymbolModule, Pos: pythonprogram.Position{File: "app.py", Line: 1},
		}},
	}
	wire, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	p := New("synapse-ast").WithRunner(fakeRunner{stdout: wire})
	got, available, err := p.PythonFacts(context.Background(), t.TempDir())
	if err != nil || !available {
		t.Fatalf("PythonFacts: available=%v err=%v", available, err)
	}
	if got.SchemaVersion != pythonprogram.SchemaVersion || !got.Complete() {
		t.Fatalf("PythonFacts document = %+v", got)
	}
}

func TestPythonFactsRejectsUntrustedWireData(t *testing.T) {
	for _, wire := range [][]byte{
		[]byte("not json"),
		[]byte(`{"schema_version":1,"files_seen":1,"files_parsed":1,"modules":[{"name":"app","file":"../app.py","pos":{"file":"../app.py","line":1}}]}`),
	} {
		p := New("synapse-ast").WithRunner(fakeRunner{stdout: wire})
		if _, available, err := p.PythonFacts(context.Background(), t.TempDir()); err == nil || available {
			t.Fatalf("untrusted wire must fail closed: available=%v err=%v", available, err)
		}
	}
}

func TestPythonFactsUnavailableWhenBinaryMissing(t *testing.T) {
	document, available, err := New("/nonexistent/synapse-ast-does-not-exist").PythonFacts(context.Background(), t.TempDir())
	if err != nil || available || document.SchemaVersion != 0 {
		t.Fatalf("missing sidecar: document=%+v available=%v err=%v", document, available, err)
	}
}

func TestProviderRejectsTruncatedSidecarOutput(t *testing.T) {
	p := New("synapse-ast").WithRunner(fakeRunner{result: ports.ToolResult{
		Stdout: []byte(`{"schema_version":1}`), Truncated: true,
	}})
	if _, available, err := p.PythonFacts(context.Background(), t.TempDir()); err == nil || available {
		t.Fatalf("truncated sidecar output must fail closed: available=%v err=%v", available, err)
	}
}

func TestBoundedOutputCapsBufferedBytesAndDrainsWrites(t *testing.T) {
	w := boundedOutput{limit: 4}
	if n, err := w.Write([]byte("abcdef")); err != nil || n != 6 {
		t.Fatalf("Write = (%d, %v), want (6, nil)", n, err)
	}
	if got := w.buf.String(); got != "abcd" || !w.truncated {
		t.Fatalf("bounded output = %q truncated=%v", got, w.truncated)
	}
	if n, err := w.Write([]byte("more")); err != nil || n != 4 || w.buf.Len() != 4 {
		t.Fatalf("drain write = (%d, %v), buffered=%d", n, err, w.buf.Len())
	}
}

type fakeRunner struct {
	stdout []byte
	result ports.ToolResult
	err    error
}

func (r fakeRunner) Run(context.Context, ports.ToolSpec) (ports.ToolResult, error) {
	r.result.Stdout = r.stdout
	return r.result, r.err
}

func TestInventoryOnlyUsesCompleteFunctionCounts(t *testing.T) {
	for _, tc := range []struct {
		wire  string
		known bool
		count int
	}{
		{`{"functions":{"Python":1},"truncated":true}`, false, 0},
		{`{"functions":{"Python":0}}`, true, 0},
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("x = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		provider := New("synapse-ast").WithRunner(fakeRunner{stdout: []byte(tc.wire)})
		inventory, err := codeinventory.New(codeinventory.WithASTProvider(provider)).Inventory(context.Background(), root)
		if err != nil || len(inventory.Languages) != 1 || inventory.Languages[0].FunctionsKnown != tc.known || inventory.Languages[0].Functions != tc.count {
			t.Fatalf("wire %s, inventory %+v, error %v", tc.wire, inventory, err)
		}
	}
}

func TestQualityReportPreservesPartialBugPass(t *testing.T) {
	root := t.TempDir()
	provider := New("synapse-ast").WithRunner(fakeRunner{stdout: []byte(`{"bugs":[{"file":"a.go","line":7,"rule":"reliability-unreachable-code","message":"unreachable"}],"truncated":true}`)})
	report, err := codequality.New(codeanalysis.New(), codequality.WithBugs(provider)).BuildReport(context.Background(), root)
	if err != nil || !report.Truncated || len(report.Findings) != 1 {
		t.Fatalf("quality report=%+v, err=%v", report, err)
	}
}
