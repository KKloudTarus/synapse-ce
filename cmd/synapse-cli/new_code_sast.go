package main

import (
	"context"
	"errors"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/sast"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// newCodeTimeShare is the part of the remaining scan time that the second pass may use, as a divisor. The
// secret and configuration scans run after static analysis and need the rest.
const newCodeTimeShare = 4

// newCodeSAST analyzes the whole tree and, if a limit cut that analysis short, the changed lines once more with
// a budget of their own. Without the second pass a backlog can use up the finding limit before the analyzer
// reaches the change. The whole-tree findings stay, because compliance and a recorded Project read them.
type newCodeSAST struct {
	*sast.Analyzer
	scope sast.FindingScope
	// changedLinesChecked is set when the changed lines were analyzed in full. It stays false when the analysis
	// did not run or did not finish.
	changedLinesChecked bool
}

func (a *newCodeSAST) AnalyzeSourceReport(ctx context.Context, root string) (ports.SASTSourceReport, error) {
	report, err := a.Analyzer.WithOversizedScope(a.scope).AnalyzeSourceReport(ctx, root)
	if err != nil {
		return report, err
	}
	if !report.Truncated {
		a.changedLinesChecked = report.Unreadable.Total == 0
		return report, nil
	}
	scopedCtx := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		scopedCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/newCodeTimeShare)
		defer cancel()
	}
	scoped, err := a.Analyzer.WithScope(a.scope).AnalyzeSourceReport(scopedCtx, root)
	if errors.Is(ctx.Err(), context.Canceled) {
		return ports.SASTSourceReport{}, ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return report, nil
	}
	if err != nil {
		return ports.SASTSourceReport{}, err
	}
	seen := make(map[ports.SASTRawFinding]bool, len(report.Findings))
	for _, f := range report.Findings {
		seen[f] = true
	}
	recovered := 0
	for _, f := range scoped.Findings {
		if !seen[f] {
			report.Findings = append(report.Findings, f)
			recovered++
		}
	}
	// Only an exact count includes every recovered finding. When it reaches zero, no match is left out,
	// but a file that was not retained was never searched for matches.
	if report.OmissionsExact {
		report.OmittedFindings = max(report.OmittedFindings-recovered, 0)
		report.Truncated = report.OmittedFindings > 0 || report.EntryCapReached || report.UnscannedFiles > 0
	}
	a.changedLinesChecked = scoped.Unreadable.Total == 0 && !(scoped.Truncated && report.Truncated)
	return report, nil
}
