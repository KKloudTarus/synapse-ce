package main

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// maxIaCUnprocessedPrinted bounds the human report's list. --json carries every stored entry.
const maxIaCUnprocessedPrinted = 20

// iacExactUnprocessedTotals formats the totals only when a single outcome accounts for the named inputs.
// Unscanned files include skipped Terraform records, so only the named overlays can establish their share.
func iacExactUnprocessedTotals(outcomes []scanrun.EngineOutcome, inputs []ports.MisconfigUnprocessedInput) (string, bool) {
	var iac *scanrun.EngineOutcome
	for i := range outcomes {
		if outcomes[i].Engine != "iac" {
			continue
		}
		if iac != nil {
			return "", false
		}
		iac = &outcomes[i]
	}
	if iac == nil || len(inputs) == 0 {
		return "", false
	}
	var namedCharts, overlays int64
	for _, in := range inputs {
		switch in.Kind {
		case ports.MisconfigInputHelmChart:
			namedCharts++
		case ports.MisconfigInputKustomization:
			overlays++
		default:
			return "", false
		}
	}
	const maxEngineMeasurement = 1<<53 - 1 // Largest integer the console can represent safely.
	charts := iac.Counts[scanrun.MeasureUnrenderedCharts]
	if charts < namedCharts || charts > maxEngineMeasurement || iac.Counts[scanrun.MeasureFilesUnscanned] != overlays {
		return "", false
	}
	var parts []string
	if charts > 0 {
		parts = append(parts, fmt.Sprintf("%d unrendered Helm chart(s)", charts))
	}
	if overlays > 0 {
		parts = append(parts, fmt.Sprintf("%d unevaluated input(s)", overlays))
	}
	return strings.Join(parts, ", "), true
}

// writeIaCUnprocessedInputs names each Helm chart and Kustomize overlay the renderer did not process, the
// same list the stored result and the console show, so a reader can find the input behind an iac gap.
func writeIaCUnprocessedInputs(w io.Writer, inputs []ports.MisconfigUnprocessedInput, outcomes []scanrun.EngineOutcome) {
	if len(inputs) == 0 {
		return
	}
	// The service stores at most ports.MaxMisconfigUnprocessedInputs names, so a full list is a lower bound.
	if len(inputs) >= ports.MaxMisconfigUnprocessedInputs {
		if totals, ok := iacExactUnprocessedTotals(outcomes, inputs); ok {
			_, _ = fmt.Fprintf(w, "  rendered infrastructure-as-code inputs not processed: %d+ (only the first %d are named; exact iac totals: %s)\n",
				len(inputs), ports.MaxMisconfigUnprocessedInputs, totals)
		} else {
			_, _ = fmt.Fprintf(w, "  rendered infrastructure-as-code inputs not processed: %d+ (only the first %d are named; at least this many were not processed)\n",
				len(inputs), ports.MaxMisconfigUnprocessedInputs)
		}
	} else {
		_, _ = fmt.Fprintf(w, "  rendered infrastructure-as-code inputs not processed: %d\n", len(inputs))
	}
	for i, in := range inputs {
		if i == maxIaCUnprocessedPrinted {
			_, _ = fmt.Fprintf(w, "    ... %d more in --json (iac_unprocessed_inputs)\n", len(inputs)-i)
			return
		}
		where := in.Path
		if in.Scope == ports.MisconfigScopeImageFilesystem {
			where += " (image filesystem)"
		}
		_, _ = fmt.Fprintf(w, "    - %s [%s]: %s\n", where, in.Kind, in.Reason)
	}
}

// pushStatusWriter is where push status lines go. They sit beside the human report on stdout, but a
// machine-readable document owns stdout outright, so while one is written they go to stderr with the
// other progress lines. SARIF written to a file leaves stdout to the human report.
func pushStatusWriter(jsonOut, sbomOut, sarifOut bool, sarifPath string) io.Writer {
	if jsonOut || sbomOut || (sarifOut && sarifPath == "") {
		return os.Stderr
	}
	return os.Stdout
}

// incompleteEngines describes each required engine that did not complete, with its reason and coverage.
func incompleteEngines(res *scauc.ScanResult) []string {
	var out []string
	for _, o := range res.EngineOutcomes {
		if !o.Required || o.Execution == scanrun.EngineCompleted && o.Coverage == scanrun.CoverageComplete {
			continue
		}
		out = append(out, fmt.Sprintf("%s %s (%s), coverage %s", o.Engine, o.Execution, reasonText(o.Reason, "no reason recorded"), o.Coverage))
	}
	return out
}

// writeScanCompletionSummary closes a --json scan, or a --sarif scan that owns stdout, on stderr with what a
// reader would otherwise have to dig out of the document: whether every required engine completed, which did not and why, and the
// source warnings. It reads the structured engine outcomes and coverage, never the warning text, so an
// engine left out on purpose is reported as excluded rather than as a failure. Warnings are printed in
// full, because a truncated one is where the reason gets cut.
func writeScanCompletionSummary(w io.Writer, res *scauc.ScanResult) {
	coverage := res.EngineCoverage
	if coverage.Required == 0 {
		_, _ = fmt.Fprintf(w, "synapse-cli: engine coverage %s: no required engine outcome was recorded\n", coverage.Status)
	} else {
		_, _ = fmt.Fprintf(w, "synapse-cli: engine coverage %s: %d of %d required engine(s) completed\n", coverage.Status, coverage.Completed, coverage.Required)
	}
	var excluded []string
	for _, o := range res.EngineOutcomes {
		if !o.Required {
			excluded = append(excluded, fmt.Sprintf("%s (%s)", o.Engine, reasonText(o.Reason, "not required")))
		}
	}
	for _, engine := range incompleteEngines(res) {
		_, _ = fmt.Fprintf(w, "synapse-cli:   incomplete: %s\n", engine)
	}
	if len(excluded) > 0 {
		_, _ = fmt.Fprintf(w, "synapse-cli:   excluded from this scan: %s\n", strings.Join(excluded, ", "))
	}
	for _, warning := range reportWarnings(res) {
		_, _ = fmt.Fprintf(w, "synapse-cli: warning: %s\n", warning)
	}
	for _, note := range resultLimitNotes(res) {
		_, _ = fmt.Fprintf(w, "synapse-cli: note: %s\n", note)
	}
}

// writeSBOMCoverageDiagnostic closes a CycloneDX export on stderr when a required engine did not complete.
// The document on stdout has no field for a failed step, so a failed inventory and an empty project export
// the same metadata-only document; the recorded engine outcomes are the only thing that tells them apart.
// It decides from those outcomes, never from the component count. A complete run prints its source warnings
// alone, because the document has no field for them either.
func writeSBOMCoverageDiagnostic(w io.Writer, res *scauc.ScanResult) {
	complete := res.EngineCoverage.Complete()
	diagnostic := ""
	if res.SBOM != nil {
		diagnostic = res.SBOM.BunPeers.Diagnostic()
	}
	if diagnostic != "" && (complete || !slices.Contains(res.SourceWarnings, diagnostic)) {
		_, _ = fmt.Fprintln(w, "synapse-cli:", diagnostic)
	}
	if !complete {
		writeScanCompletionSummary(w, res)
		return
	}
	for _, warning := range res.SourceWarnings {
		if warning != diagnostic {
			_, _ = fmt.Fprintf(w, "synapse-cli: warning: %s\n", warning)
		}
	}
}

// reportWarnings fills in incomplete accounting when a saved result lacks the corresponding
// source warning. Keep the stored result intact so rendering cannot change later exports.
func reportWarnings(res *scauc.ScanResult) []string {
	warnings := slices.Clip(res.SourceWarnings)
	for _, row := range res.ResultAccounting {
		if row.Complete {
			continue
		}
		warning := resultAccountingLabel(row.Engine) + " " + row.Summary()
		if !slices.Contains(warnings, warning) {
			warnings = append(warnings, warning)
		}
	}
	return warnings
}

// resultLimitNotes returns one line for each capped engine whose result is complete but reached its
// limit. Such a row carries no source warning, because any warning marks the run partial and the row is
// complete, yet a reader of the human output must still see the reached limit and the zero omissions the
// JSON records.
func resultLimitNotes(res *scauc.ScanResult) []string {
	var notes []string
	for _, a := range res.ResultAccounting {
		if !a.Complete || !a.ResultLimitReached {
			continue
		}
		notes = append(notes, resultAccountingLabel(a.Engine)+" "+a.Summary())
	}
	return notes
}

// resultAccountingLabel names an engine the way its source warnings do.
func resultAccountingLabel(engine string) string {
	if engine == "sast" {
		return "static analysis"
	}
	return engine
}

func reasonText(reason scanrun.EngineReason, fallback string) string {
	if reason == scanrun.ReasonNone {
		return fallback
	}
	return string(reason)
}
