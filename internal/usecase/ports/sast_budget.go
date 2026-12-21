package ports

import "fmt"

// Finding budget of the pattern SAST analyzer. The defaults are the measured operating point: raising the
// whole-report cap on a 26,672-file monorepo to 10,000 took the scan past 1,800 seconds, because the cap is
// also what stops the rules running once the report is full. MaxSASTFindings bounds what an operator may
// configure so the cap keeps that protection.
const (
	DefaultSASTMaxFindings        = 500
	DefaultSASTMaxFindingsPerFile = 50
	MaxSASTFindings               = 2000
)

// SASTFindingBudget is the whole-report and per-file finding cap of the pattern SAST analyzer. Each applies
// per finding class (security, quality). A zero value means the defaults.
type SASTFindingBudget struct {
	Total   int
	PerFile int
}

// DefaultSASTFindingBudget is the built-in budget.
func DefaultSASTFindingBudget() SASTFindingBudget {
	return SASTFindingBudget{Total: DefaultSASTMaxFindings, PerFile: DefaultSASTMaxFindingsPerFile}
}

// Validate reports a budget outside 1 <= PerFile <= Total <= MaxSASTFindings.
func (b SASTFindingBudget) Validate() error {
	if b.Total < 1 || b.Total > MaxSASTFindings {
		return fmt.Errorf("whole-report finding budget must be between 1 and %d (got %d)", MaxSASTFindings, b.Total)
	}
	if b.PerFile < 1 || b.PerFile > b.Total {
		return fmt.Errorf("per-file finding budget must be between 1 and the whole-report budget %d (got %d)", b.Total, b.PerFile)
	}
	return nil
}
