// Package ast adapts the synapse-ast sidecar to the ports.ASTProvider port: it shells out (argv only, no
// shell) to the binary, which parses the target with tree-sitter and returns per-language function counts
// as JSON. This adapter is pure Go and imports no tree-sitter, so the server and CLI that use it stay
// CGO-free; the sidecar is the only binary that links the grammars. Mirrors the taintcallgraph builder's
// exec/sandbox shape.
package ast

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/javaprogram"
	"github.com/KKloudTarus/synapse-ce/internal/domain/jsprogram"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/pythonprogram"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// exitUnavailable is the sidecar's exit code when it was built without the tree-sitter backend (CGO-free
// build). It maps to available=false, not an error, so callers degrade to their own counting.
const exitUnavailable = 3

const maxASTOutputBytes = 32 << 20 // 32 MiB per stream; semantic facts are decoded in the API process.

// Provider runs the synapse-ast binary. bin is the executable (path or name); runner, when set, confines
// it in the sandbox (the sidecar parses UNTRUSTED source with C grammars, so production should set it).
type Provider struct {
	bin    string
	runner ports.ToolRunner
}

// New returns a provider using the given synapse-ast binary. An empty bin triggers zero-setup discovery
// (resolveSidecar): the sidecar shipped ALONGSIDE the running executable is used automatically, so a
// distribution that bundles synapse-cli + synapse-ast "just works" with no SYNAPSE_AST_BIN and no PATH
// entry; otherwise it falls back to "synapse-ast" resolved on PATH by exec.
func New(bin string) *Provider {
	if strings.TrimSpace(bin) == "" {
		bin = resolveSidecar()
	}
	return &Provider{bin: bin}
}

// sidecarName is the sidecar executable's basename for the current OS.
func sidecarName() string {
	if runtime.GOOS == "windows" {
		return "synapse-ast.exe"
	}
	return "synapse-ast"
}

// resolveSidecar finds the synapse-ast sidecar with zero configuration. It prefers a copy sitting next to
// the running executable (the common "bundled distribution" layout), then the plain name for a PATH
// lookup at exec time. Returning the bare name (not "") keeps the existing behavior when nothing is
// bundled: a missing binary later degrades to available=false, never an error.
func resolveSidecar() string {
	exe, err := os.Executable()
	if err != nil {
		return sidecarName()
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return resolveSidecarIn(filepath.Dir(exe))
}

// ResolveSidecar exposes the same zero-configuration sidecar discovery used by Provider. It is useful for
// read-only preflight surfaces that need to report whether a bundled synapse-ast binary is discoverable
// without actually parsing a target tree.
func ResolveSidecar() string {
	return resolveSidecar()
}

// resolveSidecarIn returns the bundled sidecar path if a runnable copy exists in exeDir, else the bare
// name (PATH lookup at exec time). Split out from resolveSidecar so the discovery logic is unit-testable.
// It requires a regular, executable file: a non-executable stub (0-byte / partial download / wrong perms)
// next to the launcher must NOT shadow a working copy on PATH — falling through lets PATH still resolve.
func resolveSidecarIn(exeDir string) string {
	cand := filepath.Join(exeDir, sidecarName())
	if fi, err := os.Stat(cand); err == nil && fi.Mode().IsRegular() {
		if runtime.GOOS == "windows" || fi.Mode().Perm()&0o111 != 0 { // exec bit is meaningless on Windows
			return cand
		}
	}
	return sidecarName()
}

// WithRunner confines the sidecar via a ToolRunner (the SandboxRunner) – recommended in production, since
// the binary parses untrusted target source. nil keeps the direct-exec dev path. The target is bound
// read-only. Unlike synapse-callgraph, cgo is NOT disabled: the tree-sitter backend requires it.
func (p *Provider) WithRunner(r ports.ToolRunner) *Provider { p.runner = r; return p }

var (
	_ ports.ASTProvider         = (*Provider)(nil)
	_ ports.CodeMetricsProvider = (*Provider)(nil)
	_ ports.BugDetector         = (*Provider)(nil)
	_ ports.CodeAnalyzer        = (*Provider)(nil)
	_ ports.PythonFactsProvider = (*Provider)(nil)
	_ ports.JsFactsProvider     = (*Provider)(nil)
	_ ports.JavaFactsProvider   = (*Provider)(nil)
)

// PythonFacts runs `synapse-ast python-facts <root>`. The wire document is validated here because the
// sidecar is outside the application trust boundary and parses attacker-controlled repositories.
func (p *Provider) PythonFacts(ctx context.Context, root string) (pythonprogram.Document, bool, error) {
	if strings.TrimSpace(root) == "" {
		return pythonprogram.Document{}, false, nil
	}
	out, exit, err := p.run(ctx, "python-facts", root)
	if exit == exitUnavailable {
		return pythonprogram.Document{}, false, nil
	}
	if err != nil {
		return pythonprogram.Document{}, false, err
	}
	var document pythonprogram.Document
	if err := json.Unmarshal(out, &document); err != nil {
		return pythonprogram.Document{}, false, fmt.Errorf("parse synapse-ast python facts: %w", err)
	}
	if err := document.Validate(); err != nil {
		return pythonprogram.Document{}, false, fmt.Errorf("validate synapse-ast python facts: %w", err)
	}
	return document, true, nil
}

// JavaFacts runs `synapse-ast java-facts <root>`. The wire document is validated here because the sidecar
// is outside the trust boundary; exitUnavailable (a CGO-free build) degrades to unavailable, not an error.
func (p *Provider) JavaFacts(ctx context.Context, root string) (javaprogram.Document, bool, error) {
	if strings.TrimSpace(root) == "" {
		return javaprogram.Document{}, false, nil
	}
	out, exit, err := p.run(ctx, "java-facts", root)
	if exit == exitUnavailable {
		return javaprogram.Document{}, false, nil
	}
	if err != nil {
		return javaprogram.Document{}, false, err
	}
	var document javaprogram.Document
	if err := json.Unmarshal(out, &document); err != nil {
		return javaprogram.Document{}, false, fmt.Errorf("parse synapse-ast java facts: %w", err)
	}
	if err := document.Validate(); err != nil {
		return javaprogram.Document{}, false, fmt.Errorf("validate synapse-ast java facts: %w", err)
	}
	return document, true, nil
}

// JsFacts runs `synapse-ast js-facts <root>`. The wire document is validated here because the sidecar is
// outside the application trust boundary and parses attacker-controlled repositories.
func (p *Provider) JsFacts(ctx context.Context, root string) (jsprogram.Document, bool, error) {
	if strings.TrimSpace(root) == "" {
		return jsprogram.Document{}, false, nil
	}
	out, exit, err := p.run(ctx, "js-facts", root)
	if exit == exitUnavailable {
		return jsprogram.Document{}, false, nil
	}
	if err != nil {
		return jsprogram.Document{}, false, err
	}
	var document jsprogram.Document
	if err := json.Unmarshal(out, &document); err != nil {
		return jsprogram.Document{}, false, fmt.Errorf("parse synapse-ast js facts: %w", err)
	}
	if err := document.Validate(); err != nil {
		return jsprogram.Document{}, false, fmt.Errorf("validate synapse-ast js facts: %w", err)
	}
	return document, true, nil
}

// FunctionCounts runs `synapse-ast functions <root>` and returns per-language function counts. A sidecar
// built without the tree-sitter backend exits exitUnavailable, which maps to (nil, false, nil) so the
// caller falls back to its own counting rather than treating it as an error.
func (p *Provider) FunctionCounts(ctx context.Context, root string) (map[string]int, bool, error) {
	if strings.TrimSpace(root) == "" {
		return nil, false, nil
	}
	out, exit, err := p.run(ctx, "functions", root)
	if exit == exitUnavailable {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var res struct {
		Functions map[string]int `json:"functions"`
		Truncated bool           `json:"truncated"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, false, fmt.Errorf("parse synapse-ast output: %w", err)
	}
	if res.Truncated {
		return nil, true, nil
	} // backend available, but no per-language total is known
	return res.Functions, true, nil
}

// Complexity runs `synapse-ast metrics <root>` and returns per-function cyclomatic + cognitive complexity.
// A sidecar built without the tree-sitter backend (or an absent binary) maps to available=false so the
// caller degrades rather than erroring.
func (p *Provider) Complexity(ctx context.Context, root string) (measure.ComplexityReport, bool, error) {
	if strings.TrimSpace(root) == "" {
		return measure.ComplexityReport{}, false, nil
	}
	out, exit, err := p.run(ctx, "metrics", root)
	if exit == exitUnavailable {
		return measure.ComplexityReport{}, false, nil
	}
	if err != nil {
		return measure.ComplexityReport{}, false, err
	}
	var wire struct {
		Functions []measure.FunctionComplexity     `json:"functions"`
		Files     []measure.ComplexityFileCoverage `json:"files"`
		Truncated bool                             `json:"truncated"`
	}
	if err := json.Unmarshal(out, &wire); err != nil {
		return measure.ComplexityReport{}, false, fmt.Errorf("parse synapse-ast metrics: %w", err)
	}
	if wire.Functions == nil {
		return measure.ComplexityReport{}, false, errors.New("synapse-ast metrics missing functions array")
	}
	return measure.ComplexityReport{Functions: wire.Functions, Files: wire.Files, Truncated: wire.Truncated}, true, nil
}

// Bugs runs `synapse-ast bugs <root>` and returns the deterministic reliability defects. A sidecar built
// without the tree-sitter backend (or an absent binary) maps to available=false so the caller degrades.
func (p *Provider) Bugs(ctx context.Context, root string) (ports.BugReport, bool, error) {
	if strings.TrimSpace(root) == "" {
		return ports.BugReport{}, false, nil
	}
	out, exit, err := p.run(ctx, "bugs", root)
	if exit == exitUnavailable {
		return ports.BugReport{}, false, nil
	}
	if err != nil {
		return ports.BugReport{}, false, err
	}
	var wire struct {
		Truncated bool `json:"truncated"`
		Bugs      []struct {
			File    string `json:"file"`
			Line    int    `json:"line"`
			Rule    string `json:"rule"`
			Message string `json:"message"`
		} `json:"bugs"`
	}
	if err := json.Unmarshal(out, &wire); err != nil {
		return ports.BugReport{}, false, fmt.Errorf("parse synapse-ast bugs: %w", err)
	}
	if wire.Bugs == nil {
		return ports.BugReport{}, false, errors.New("synapse-ast bugs missing bugs array")
	}
	findings := make([]ports.BugFinding, 0, len(wire.Bugs))
	for _, b := range wire.Bugs {
		findings = append(findings, ports.BugFinding{Rule: b.Rule, Message: b.Message, File: b.File, Line: b.Line})
	}
	return ports.BugReport{Findings: findings, Truncated: wire.Truncated}, true, nil
}

// Analyze runs `synapse-ast quality <root>` and returns language-aware structural findings. An absent or
// CGO-free sidecar reports Unavailable, independently of the finding count.
func (p *Provider) Analyze(ctx context.Context, root string) (ports.CodeAnalysisReport, error) {
	if strings.TrimSpace(root) == "" {
		return ports.CodeAnalysisReport{Unavailable: true}, nil
	}
	out, exit, err := p.run(ctx, "quality", root)
	if exit == exitUnavailable {
		return ports.CodeAnalysisReport{Unavailable: true}, nil
	}
	if err != nil {
		return ports.CodeAnalysisReport{}, err
	}
	var wire struct {
		Findings []struct {
			Kind        string          `json:"kind"`
			Rule        string          `json:"rule"`
			CWE         string          `json:"cwe"`
			Severity    shared.Severity `json:"severity"`
			Title       string          `json:"title"`
			Description string          `json:"description"`
			File        string          `json:"file"`
			Line        int             `json:"line"`
			EndLine     int             `json:"end_line"`
			StartColumn *int            `json:"start_column"`
			EndColumn   *int            `json:"end_column"`
		} `json:"findings"`
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal(out, &wire); err != nil {
		return ports.CodeAnalysisReport{}, fmt.Errorf("parse synapse-ast quality: %w", err)
	}
	if wire.Findings == nil {
		return ports.CodeAnalysisReport{}, errors.New("synapse-ast quality missing findings array")
	}
	findings := make([]ports.CodeAnalysisRawFinding, 0, len(wire.Findings))
	for _, f := range wire.Findings {
		raw := ports.CodeAnalysisRawFinding{Kind: f.Kind, RuleID: f.Rule, CWE: f.CWE, Severity: f.Severity, Title: f.Title, Description: f.Description, File: f.File, Line: f.Line}
		if sidecarRangeUsable(f.Line, f.EndLine, f.StartColumn, f.EndColumn) {
			raw.EndLine, raw.StartColumn, raw.EndColumn = f.EndLine, f.StartColumn, f.EndColumn
		}
		findings = append(findings, raw)
	}
	return ports.CodeAnalysisReport{Findings: findings, Truncated: wire.Truncated}, nil
}

// sidecarRangeUsable accepts a sidecar source range only when it is complete and ordered. An older
// sidecar sends no range, and a partial or inverted one is dropped so the finding stays line-only
// rather than carrying invented columns.
func sidecarRangeUsable(line, endLine int, startColumn, endColumn *int) bool {
	if startColumn == nil || endColumn == nil || line < 1 || endLine < line || *startColumn < 0 || *endColumn < 0 {
		return false
	}
	return endLine > line || *endColumn >= *startColumn
}

// run executes the sidecar (sandboxed when a runner is set, else direct os/exec) and returns stdout, the
// process exit code, and any error. argv only (no shell).
func (p *Provider) run(ctx context.Context, cmd, root string) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	args := []string{cmd, root}
	quality := cmd == "quality" || cmd == "metrics" || cmd == "bugs"
	if p.runner != nil {
		res, err := p.runner.Run(ctx, ports.ToolSpec{
			Name:           p.bin,
			Args:           args,
			ReadOnlyPaths:  []string{root},
			MaxOutputBytes: maxASTOutputBytes,
		})
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		if res.TimedOut && err == nil {
			return nil, 0, context.DeadlineExceeded
		}
		if err != nil {
			if res.TimedOut || (quality && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, exec.ErrNotFound)) {
				return nil, 0, err
			}
			// The sidecar could not be run (absent binary / sandbox setup). Like the direct path, degrade
			// to unavailable rather than failing the inventory – this provider is optional enrichment.
			return nil, exitUnavailable, nil
		}
		if res.ExitCode != 0 && res.ExitCode != exitUnavailable {
			// Deliberately omit the child's stderr (mirrors the direct-exec path below): keep the
			// "parser stderr never enters logs" invariant robust even if the sidecar's stderr behaviour
			// ever changes to echo target source.
			return nil, res.ExitCode, fmt.Errorf("synapse-ast %q: exit %d", root, res.ExitCode)
		}
		if res.Truncated {
			return nil, res.ExitCode, fmt.Errorf("synapse-ast %q output exceeds %d bytes", root, maxASTOutputBytes)
		}
		return res.Stdout, res.ExitCode, nil
	}
	stdout := boundedOutput{limit: maxASTOutputBytes}
	stderr := boundedOutput{limit: maxASTOutputBytes}
	//nolint:gosec // The configured binary is executed directly with a fixed argv shape; no shell is involved.
	ec := exec.CommandContext(ctx, p.bin, args...)
	ec.Stdout = &stdout
	ec.Stderr = &stderr
	err := ec.Run()
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code := ee.ExitCode()
			if code == exitUnavailable {
				return nil, code, nil // built without cgo: not an error, just unavailable
			}
			return nil, code, fmt.Errorf("synapse-ast %q: exit %d", root, code)
		}
		if quality && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, exec.ErrNotFound) {
			return nil, 0, fmt.Errorf("start synapse-ast: %w", err)
		}
		return nil, exitUnavailable, nil
	}
	if stdout.truncated || stderr.truncated {
		return nil, 0, fmt.Errorf("synapse-ast %q output exceeds %d bytes", root, maxASTOutputBytes)
	}
	return stdout.buf.Bytes(), 0, nil
}

// boundedOutput drains the child stream after the limit so an oversized sidecar response cannot grow
// API memory without bound or deadlock the child on a full pipe.
type boundedOutput struct {
	limit     int
	buf       bytes.Buffer
	truncated bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	remaining := w.limit - w.buf.Len()
	if remaining <= 0 {
		w.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = w.buf.Write(p[:remaining])
		w.truncated = true
		return len(p), nil
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}
