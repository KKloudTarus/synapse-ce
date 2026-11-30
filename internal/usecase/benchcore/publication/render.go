package publication

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
)

func num(v *float64) string {
	if v == nil {
		return "n/a"
	}
	return strconv.FormatFloat(*v, 'f', 4, 64)
}

func estimate(e *benchcore.Estimate) string {
	if e == nil {
		return "n/a"
	}
	return fmt.Sprintf("%s [%s, %s] (%d/%d)", strconv.FormatFloat(e.Value, 'f', 4, 64),
		strconv.FormatFloat(e.Lower, 'f', 4, 64), strconv.FormatFloat(e.Upper, 'f', 4, 64), e.Successes, e.Trials)
}

// RenderReport writes a standalone report for a reader. Every value comes from the report; nothing is
// recomputed here. With neutral names the engine appears only by its label, and its enrollment identity
// stays in the JSON report.
func RenderReport(w io.Writer, r benchcore.Report, names Names) error {
	var b strings.Builder
	c := r.Scorecard
	fmt.Fprintf(&b, "# Standalone scorecard: %s on %s\n\n", names.Label(c.Engine.EngineID), c.ProfileID)
	fmt.Fprintf(&b, "Report `%s`, scorecard `%s`.\n\n", r.ID, c.ID)
	b.WriteString("## Engine\n\n")
	if names.Neutral() {
		fmt.Fprintf(&b, "- engine `%s`; its adapter, version and scored component are in the JSON report\n", names.Label(c.Engine.EngineID))
	} else {
		fmt.Fprintf(&b, "- engine `%s`, adapter `%s` %s, scored component `%s`\n", c.Engine.EngineID, c.Engine.AdapterID, c.Engine.AdapterVersion, c.Engine.ScoredComponent.ID)
	}
	fmt.Fprintf(&b, "- track `%s`\n", r.Track)
	fmt.Fprintf(&b, "- run `%s` at commit `%s`, worktree dirty %t, runner `%s`\n\n", r.Receipt.RunKey, r.Receipt.ImplementationCommit, r.Receipt.WorktreeDirty, r.Receipt.RunnerIdentity)

	b.WriteString("## Evidence validity\n\n")
	fmt.Fprintf(&b, "Status: **%s**\n\n", c.Validity.Status)
	for _, reason := range c.Validity.Reasons {
		fmt.Fprintf(&b, "- %s\n", reason)
	}
	fmt.Fprintf(&b, "- manifest `%s` revision %d `%s`\n", c.Manifest.ID, c.Manifest.Revision, c.Manifest.Digest)
	fmt.Fprintf(&b, "- run-start receipt `%s`\n", c.RunStartReceiptDigest)
	fmt.Fprintf(&b, "- truth `%s` %s `%s`; scorer `%s` %s\n", c.Truth.ID, c.Truth.Version, c.Truth.Digest, c.Scorer.ID, c.Scorer.Version)
	fmt.Fprintf(&b, "- observations `%s`\n", c.ObservationDigest)
	for _, s := range c.ControlSuiteResults {
		fmt.Fprintf(&b, "- control suite `%s@%s`: passed %t\n", s.ID, s.Version, s.Passed)
	}

	b.WriteString("\n## Engine grade\n\n")
	fmt.Fprintf(&b, "Grade: **%s**\n\n", r.Assessment.Grade)
	if r.Assessment.CriteriaPublished {
		fmt.Fprintf(&b, "Criteria: recall at least %s, precision at least %s, unknown at most %s (closed world only). Minimum truth support: %d positives and %d negatives per kind.\n\n",
			strconv.FormatFloat(r.Thresholds.MinimumRecall, 'f', -1, 64), strconv.FormatFloat(r.Thresholds.MinimumPrecision, 'f', -1, 64),
			strconv.FormatFloat(r.Thresholds.MaximumUnknown, 'f', -1, 64), r.Support.Positives, r.Support.Negatives)
	} else {
		b.WriteString("The profile publishes no absolute criteria.\n\n")
	}
	b.WriteString("| Kind | Positives | Negatives | Support met | Recall | Precision | Unknown |\n| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, k := range r.Assessment.Kinds {
		cells := []string{k.UnitKind, strconv.Itoa(k.Positives), strconv.Itoa(k.Negatives), strconv.FormatBool(k.SupportMet)}
		for _, check := range k.Checks {
			status := "met"
			switch {
			case !check.Applies:
				status = "not applied"
			case !check.Met:
				status = "not met"
			}
			cells = append(cells, num(check.Observed)+" "+status)
		}
		fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | "))
	}
	if r.Assessment.OutOfScopeFails {
		fmt.Fprintf(&b, "\nOut-of-scope findings: %d (any fails this closed-world profile).\n", r.Assessment.OutOfScopeFindings)
	}

	b.WriteString("\n## Accuracy and coverage\n\n")
	fmt.Fprintf(&b, "Intervals: %s at %s; %s.\n\n", r.IntervalMethod.Method, strconv.FormatFloat(r.IntervalMethod.Confidence, 'f', -1, 64), r.IntervalMethod.Assumption)
	b.WriteString("| Kind | Cell | TP | FN | FP | TN | Unmatched | Unadjudicated | Recall | Precision |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, k := range r.Kinds {
		for _, row := range []struct {
			name string
			m    benchcore.Metrics
		}{{"end to end", k.EndToEnd}, {"assessed only", k.AssessedOnly}} {
			n := row.m.Counts
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %d | %s | %s |\n", k.UnitKind, row.name, n.TruePositives, n.FalseNegatives,
				n.FalsePositives, n.TrueNegatives, n.UnmatchedFindings, n.UnadjudicatedFindings, estimate(row.m.Recall), estimate(row.m.Precision))
		}
	}
	b.WriteString("\n| Kind | Units | Assessed | Unsupported | Unknown | Not executed | Incomplete | Execution failed | Positives not assessed |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, k := range r.Kinds {
		v := k.EndToEnd.Coverage
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d |\n", k.UnitKind, v.Units, v.Assessed, v.Unsupported, v.Unknown, v.NotExecuted, v.Incomplete, v.ExecutionFailed, v.PositivesNotAssessed)
	}
	fmt.Fprintf(&b, "\nUnmapped raw detections: %d. Out-of-scope findings: %d.\n", c.UnmappedCount, c.OutOfScopeFindings)
	renderPerformance(&b, r.Performance)
	b.WriteString("\n## Limitations\n\n")
	for _, l := range r.Limitations {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	_, err := io.WriteString(w, names.Neutralize(b.String()))
	return err
}

func optionalNumber(v *float64) string {
	if v == nil {
		return "n/a"
	}
	return strconv.FormatFloat(*v, 'f', -1, 64)
}

// renderPerformance writes the operational section. Every value comes from the report.
func renderPerformance(b *strings.Builder, p benchcore.Performance) {
	b.WriteString("\n## Performance\n\n")
	if p.Status != benchcore.PerformanceMeasured {
		fmt.Fprintf(b, "%s: %s.\n", p.Status, p.Reason)
		return
	}
	fmt.Fprintf(b, "Grade: **%s**\n\n", p.Grade)
	if p.Validity != nil {
		fmt.Fprintf(b, "Measurement validity: **%s**\n\n", p.Validity.Status)
		for _, reason := range p.Validity.Reasons {
			fmt.Fprintf(b, "- %s\n", reason)
		}
	}
	if p.Runner != nil {
		fmt.Fprintf(b, "- runner `%s`, `%s`, %d cores, %d bytes, `%s` `%s`\n", p.Runner.HostClass, p.Runner.CPUModel, p.Runner.Cores, p.Runner.MemoryBytes, p.Runner.OS, p.Runner.Kernel)
	}
	fmt.Fprintf(b, "- tool `%s`; protocol `%s`; measurement set `%s`\n", p.ToolVersionDigest, p.ProtocolDigest, p.MeasurementSetDigest)
	fmt.Fprintf(b, "- order design `%s`, setup `%s`\n", p.OrderDesign, p.Setup)
	if p.Method != nil {
		fmt.Fprintf(b, "- %s; %s, %s seed %d, %d resamples, confidence %s\n", p.Method.Quantiles, p.Method.Interval, p.Method.Generator, p.Method.Seed, p.Method.Resamples, strconv.FormatFloat(p.Method.Confidence, 'f', -1, 64))
	}
	b.WriteString("\n| Condition | Cache | Concurrency | Runs | Completed | Failed | Timed out |\n| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, c := range p.Conditions {
		fmt.Fprintf(b, "| %s | %s | %d | %d | %d | %d | %d |\n", c.Condition, c.Cache, c.Concurrency, c.Runs, c.Completed, c.Failed, c.TimedOut)
	}
	b.WriteString("\n| Condition | Metric | n | Min | Lower hinge | Median | Upper hinge | Max | Median interval |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, c := range p.Conditions {
		for _, m := range c.Metrics {
			interval := "n/a"
			if m.MedianLower != nil && m.MedianUpper != nil {
				interval = "[" + optionalNumber(m.MedianLower) + ", " + optionalNumber(m.MedianUpper) + "]"
			}
			fmt.Fprintf(b, "| %s | %s | %d | %s | %s | %s | %s | %s | %s |\n", c.Condition, m.Metric, m.N, optionalNumber(m.Minimum), optionalNumber(m.LowerHinge),
				optionalNumber(m.Median), optionalNumber(m.UpperHinge), optionalNumber(m.Maximum), interval)
		}
	}
	if len(p.Criteria) > 0 {
		b.WriteString("\n| Condition | Metric | Statistic | Maximum | Observed | Met |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, c := range p.Criteria {
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %t |\n", c.Condition, c.Metric, c.Statistic, strconv.FormatFloat(c.Maximum, 'f', -1, 64), optionalNumber(c.Observed), c.Met)
		}
	}
	if len(p.Budget) > 0 {
		b.WriteString("\n| Budget metric | Ceiling per run | Within | Over | Not completed | Met |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, c := range p.Budget {
			fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %t |\n", c.Metric, c.Ceiling, c.Within, c.Over, c.NotCompleted, c.Met)
		}
		for _, br := range p.BudgetBreaches {
			observed := "n/a"
			if br.Observed != nil {
				observed = strconv.FormatInt(*br.Observed, 10)
			}
			fmt.Fprintf(b, "- breach: position %d (%s repetition %d, %s) %s %s over ceiling %d\n", br.OrderPosition, br.Condition, br.Repetition, br.Outcome, br.Metric, observed, br.Ceiling)
		}
	}
	b.WriteString("\n| Condition | Metric | First position | First | Later median | Later runs | Difference | Relative | Exceeds tolerance |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, e := range p.OrderEffects {
		fmt.Fprintf(b, "| %s | %s | %d | %s | %s | %d | %s | %s | %t |\n", e.Condition, e.Metric, e.FirstPosition, optionalNumber(e.First), optionalNumber(e.LaterMedian), e.LaterRuns,
			optionalNumber(e.Difference), optionalNumber(e.Relative), e.Exceeds)
	}
	for _, l := range p.Limitations {
		fmt.Fprintf(b, "- %s\n", l)
	}
}

// RenderComparison writes a comparison for a reader. With neutral names every enrolled identity in it,
// participant labels and reasons included, is replaced by its label.
func RenderComparison(w io.Writer, c benchcore.Comparison, names Names) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Comparison: %s on %s\n\n", c.Mode, c.ProfileID)
	fmt.Fprintf(&b, "Comparison `%s`. Manifest `%s` revision %d `%s`; truth `%s`; corpus `%s`.\n\n", c.ID, c.Manifest.ID, c.Manifest.Revision, c.Manifest.Digest, c.TruthDigest, c.CorpusDigest)
	fmt.Fprintf(&b, "Status: **%s**\n\n", c.Status)
	for _, reason := range c.Reasons {
		fmt.Fprintf(&b, "- %s\n", reason)
	}
	b.WriteString("\n## Participants\n\n| Participant | Status | Engine | Track | Commit | Validity | Grade | Performance | Report |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, p := range c.Participants {
		engine := ""
		if p.Engine != nil {
			engine = p.Engine.EngineID
		}
		perf := p.Performance
		if p.PerformanceGrade != "" {
			perf += " (" + p.PerformanceGrade + ")"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", p.Label, p.Status, engine, p.Track, p.ImplementationCommit, p.Validity, p.Grade, perf, p.ReportID)
	}
	for _, p := range c.Participants {
		for _, reason := range p.Reasons {
			fmt.Fprintf(&b, "\n- %s: %s", p.Label, reason)
		}
	}
	b.WriteString("\n\n## Method\n\n")
	if c.Plan == nil {
		b.WriteString("The profile preregisters no comparison plan, so every difference is descriptive.\n")
	} else {
		fmt.Fprintf(&b, "%s over %s clusters, %s seed %d, %d resamples, %d tests, per-test confidence %s (family-wise %s, %s). Noninferiority margin %s, superiority margin %s, minimum clusters %d.\n",
			c.Method.Name, c.Method.Cluster, c.Method.Generator, c.Method.Seed, c.Method.Resamples, c.Method.Tests,
			strconv.FormatFloat(c.Method.PerTestConfidence, 'f', 6, 64), strconv.FormatFloat(c.Plan.Confidence, 'f', -1, 64), c.Plan.Multiplicity,
			strconv.FormatFloat(c.Plan.NoninferiorityMargin, 'f', -1, 64), strconv.FormatFloat(c.Plan.SuperiorityMargin, 'f', -1, 64), c.Plan.MinimumClusters)
	}
	b.WriteString("\n## Differences (participant minus reference, end to end)\n\n| Participant | Reference | Kind | Endpoint | Participant value | Reference value | Difference | Interval | Clusters | Decision |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, d := range c.Differences {
		interval := "n/a"
		if d.Lower != nil && d.Upper != nil {
			interval = "[" + num(d.Lower) + ", " + num(d.Upper) + "]"
		}
		decision := d.Decision
		if d.Favors != "" {
			decision += " (favors " + d.Favors + ")"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %d | %s |\n", d.Participant, d.Reference, d.UnitKind, d.Endpoint,
			num(d.ParticipantValue), num(d.ReferenceValue), num(d.Difference), interval, d.Clusters, decision)
	}
	for _, d := range c.Differences {
		for _, reason := range d.Reasons {
			fmt.Fprintf(&b, "\n- %s vs %s, %s %s: %s", d.Participant, d.Reference, d.UnitKind, d.Endpoint, reason)
		}
	}
	b.WriteString("\n\n## Limitations\n\n")
	for _, l := range c.Limitations {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	_, err := io.WriteString(w, names.Neutralize(b.String()))
	return err
}
