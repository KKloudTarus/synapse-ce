package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// resultFilters counts the findings that the scan returned and the CLI left out of its output, so a reader who has
// only the --json or SARIF document does not take the listed findings for all of them.
type resultFilters struct {
	FindingsBefore   int `json:"findings_before"`
	FindingsReported int `json:"findings_reported"`
	// Base is the git ref of --base. It is empty when the changed lines did not limit the result.
	Base                string `json:"base,omitempty"`
	OutsideChangedLines int    `json:"outside_changed_lines"`
	// ChangedLinesIncomplete is set when static analysis may have missed changed lines.
	ChangedLinesIncomplete bool   `json:"changed_lines_incomplete,omitempty"`
	MinConfidence          string `json:"min_confidence,omitempty"`
	BelowMinConfidence     int    `json:"below_min_confidence"`
	Synapseignore          int    `json:"synapseignore"`
}

const changedLinesIncompleteNote = "static analysis may not have checked every changed line, because of the scan time, a limit or an unreadable path: new findings can be missing"

// severityFloorNote names a severity floor above info. The floor drops findings of every kind before the CLI
// sees them, so their number is not known here.
func severityFloorNote(res *scauc.ScanResult) string {
	if shared.SeverityRank(res.MinSeverity) <= shared.SeverityRank(shared.SeverityInfo) {
		return ""
	}
	return fmt.Sprintf("the severity floor is %s: findings below it, of every kind, are left out", res.MinSeverity)
}

// notes returns one line for each filter that limits the output.
func (f resultFilters) notes() []string {
	var notes []string
	if f.Base != "" {
		notes = append(notes, fmt.Sprintf("--base %s limits this result to changed lines: %d finding(s) on other lines are left out", f.Base, f.OutsideChangedLines))
	}
	if f.BelowMinConfidence > 0 {
		notes = append(notes, fmt.Sprintf("--min-confidence %s left out %d finding(s)", f.MinConfidence, f.BelowMinConfidence))
	}
	if f.Synapseignore > 0 {
		notes = append(notes, fmt.Sprintf(".synapseignore left out %d finding(s)", f.Synapseignore))
	}
	return notes
}

// sastRequired reports whether the scan had to run static analysis, whether or not it did.
func sastRequired(res *scauc.ScanResult) bool {
	return slices.ContainsFunc(res.EngineOutcomes, func(o scanrun.EngineOutcome) bool { return o.Engine == "sast" && o.Required })
}

// The index labels are bounded and sanitized during acquisition. Only include the config's own
// platform if it is a valid platform argument too.
func unscannedPlatformsNotification(img *sbom.ImageInfo) string {
	if img == nil {
		return ""
	}
	var platforms []string
	for _, p := range img.UnscannedPlatforms {
		if p = strings.TrimSpace(p); p != "" {
			platforms = append(platforms, p)
		}
	}
	if len(platforms) == 0 {
		return ""
	}
	prefix := "image index"
	if idx := strings.TrimSpace(img.IndexDigest); idx != "" {
		prefix += " " + idx
	}
	msg := fmt.Sprintf("%s has platforms that were not scanned: %s", prefix, strings.Join(platforms, ", "))
	scanned := img.PlatformString()
	if _, explicit, err := acquire.ParseImagePlatform(scanned); err == nil && explicit {
		msg += "; only " + scanned + " was scanned"
	}
	return msg
}

// sarifNotifications says what the results of a SARIF document do not show. It never copies a source warning,
// which can hold a path of the runner or the text of a tool error.
func sarifNotifications(res *scauc.ScanResult, filters resultFilters) []exportuc.SARIFNotification {
	var out []exportuc.SARIFNotification
	add := func(level, text string) {
		out = append(out, exportuc.SARIFNotification{Level: level, Message: exportuc.SARIFText{Text: text}})
	}
	for _, engine := range incompleteEngines(res) {
		add("warning", "Incomplete engine: "+engine+". Results can be missing.")
	}
	for _, a := range res.ResultAccounting {
		if !a.Complete {
			add("warning", resultAccountingLabel(a.Engine)+" "+a.Summary())
		}
	}
	if note := unscannedPlatformsNotification(res.Image); note != "" {
		add("warning", note)
	}
	if note := severityFloorNote(res); note != "" {
		add("note", note)
	}
	if n := res.VulnsBelowThreshold; n > 0 {
		add("note", fmt.Sprintf("%d vulnerabilities are below the %s severity floor and are left out", n, res.MinSeverity))
	}
	if n := res.UnfixedSuppressed; n > 0 {
		add("note", fmt.Sprintf("%d vulnerabilities have no fix and are left out", n))
	}
	if filters.ChangedLinesIncomplete {
		add("warning", changedLinesIncompleteNote)
	}
	for _, note := range filters.notes() {
		add("note", note)
	}
	return out
}

// scanSARIFProperties is the run property bag of a scan: the gate, the filters and the result accounting, each
// with the fields of the --json document.
func scanSARIFProperties(res *scauc.ScanResult, gate findingGate, filters resultFilters) map[string]any {
	props := gate.sarifProperties()
	props["synapse.filters"] = filters
	if len(res.ResultAccounting) > 0 {
		props["synapse.resultAccounting"] = res.ResultAccounting
	}
	return props
}
