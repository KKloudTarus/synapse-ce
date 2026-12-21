package ports

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// CodeAnalysisRawFinding is one deterministic source issue located at a source file:line before promotion
// to a finding.Finding. Kind is "quality", "reliability", or "sast".
type CodeAnalysisRawFinding struct {
	Kind        string // "quality" | "reliability" | "sast"
	RuleID      string
	CWE         string
	Severity    shared.Severity
	Title       string
	Description string
	File        string // path relative to the scanned root
	Line        int    // 1-based
	// EndLine, StartColumn and EndColumn narrow the location to the exact source text when the analyzer
	// knows it. Columns are UTF-8 byte offsets within their line, zero-based and end-exclusive, as in
	// finding.SourceLocation. They are zero and nil for a line-only finding.
	EndLine     int
	StartColumn *int
	EndColumn   *int
}

// CodeAnalysisReport is deterministic source-analysis output. Truncated means an analyzer cap stopped the
// scan, so Findings are incomplete and must not be used to claim a clean result.
type CodeAnalysisReport struct {
	// Unavailable distinguishes a missing optional backend from a successful empty result.
	Unavailable bool
	Findings    []CodeAnalysisRawFinding
	Truncated   bool
	// Unreadable names the directories and files below the root the analyzer would have read but could not.
	// Findings there are missing, so a non-zero total makes the report a lower bound.
	Unreadable UnreadablePaths
}

// CodeAnalyzer runs deterministic maintainability/reliability rules over a local source tree. It reads the
// tree only (never executes it) and honors context cancellation.
type CodeAnalyzer interface {
	Analyze(ctx context.Context, root string) (CodeAnalysisReport, error)
}
