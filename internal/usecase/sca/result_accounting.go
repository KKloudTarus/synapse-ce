package sca

import (
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ResultAccounting keeps an engine's input, evaluation, retained-output and omission counts apart, so a
// bounded result says what it left out. ResultsRetained counts the analyzer's output before the
// severity floor and suppression policy run, which have their own counters.
//
// Complete is the completeness verdict and does not depend on how many results are shown: a result can
// hold fewer than ResultLimit entries and still be incomplete, or exactly ResultLimit and be complete.
// ResultsOmitted is exact only when OmissionsExact is true; otherwise it is a lower bound because the
// rules stopped early on some input and the matches after that point were never counted.
//
// InputsAtInputLimit counts evaluated inputs where a per-input class share refused at least one match. An
// input whose share holds exactly the limit and refused nothing is not counted. Only InputsStoppedEarly of
// them were abandoned; the rest dropped further matches of the full class and kept being evaluated, which
// is why their omissions can still be exact.
type ResultAccounting struct {
	Engine             string `json:"engine"`
	InputsRetained     int    `json:"inputs_retained"`
	InputsEvaluated    int    `json:"inputs_evaluated"`
	InputsNotEvaluated int    `json:"inputs_not_evaluated"`
	InputsAtInputLimit int    `json:"inputs_at_input_limit"`
	InputsStoppedEarly int    `json:"inputs_stopped_early"`
	InputsUnscanned    int    `json:"inputs_unscanned"`
	ResultsRetained    int    `json:"results_retained"`
	ResultLimit        int    `json:"result_limit"`
	ResultLimitReached bool   `json:"result_limit_reached"`
	ResultsOmitted     int    `json:"results_omitted"`
	OmissionsExact     bool   `json:"omissions_exact"`
	Complete           bool   `json:"complete"`
}

// sastResultAccounting derives the accounting from a SAST report. complete is the caller's completeness
// verdict, so the two can never disagree.
func sastResultAccounting(report ports.SASTSourceReport, complete bool) ResultAccounting {
	retained := len(report.Findings)
	return ResultAccounting{
		Engine:             "sast",
		InputsRetained:     report.RetainedFiles,
		InputsEvaluated:    report.EvaluatedFiles,
		InputsNotEvaluated: report.NotEvaluatedFiles,
		InputsAtInputLimit: report.FileLimitFiles,
		InputsStoppedEarly: report.StoppedEarlyFiles,
		InputsUnscanned:    report.UnscannedFiles,
		ResultsRetained:    retained,
		ResultLimit:        report.FindingLimit,
		ResultLimitReached: report.FindingLimit > 0 && (retained >= report.FindingLimit || report.NotEvaluatedFiles > 0),
		ResultsOmitted:     report.OmittedFindings,
		OmissionsExact:     report.OmissionsExact,
		Complete:           complete,
	}
}

// Summary is the one-line human form without the engine name, shared by the report and the --json
// stderr summary through the source warnings.
func (a ResultAccounting) Summary() string {
	omitted := fmt.Sprintf("%d", a.ResultsOmitted)
	switch {
	case a.OmissionsExact:
	case a.ResultsOmitted == 0:
		omitted = "an unknown number" // the rules stopped before they counted a dropped match
	default:
		omitted = "at least " + omitted
	}
	limit := "within"
	if a.ResultLimitReached {
		limit = "reached"
	}
	status := "complete"
	if !a.Complete {
		status = "incomplete"
	}
	return fmt.Sprintf("results %s: %d retained (limit %d, %s), %s omitted; rules evaluated %d of %d retained file(s), %d not evaluated, %d refused a match at a per-file class share (%d stopped early, %d kept evaluating), %d not retained",
		status, a.ResultsRetained, a.ResultLimit, limit, omitted,
		a.InputsEvaluated, a.InputsRetained, a.InputsNotEvaluated,
		a.InputsAtInputLimit, a.InputsStoppedEarly, a.InputsAtInputLimit-a.InputsStoppedEarly, a.InputsUnscanned)
}
