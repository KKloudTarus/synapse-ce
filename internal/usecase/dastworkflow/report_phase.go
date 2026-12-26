package dastworkflow

import (
	"encoding/json"
	"strings"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Evidence kinds of the sealed DAST scan phase records. A completed passive phase seals its proof
// set, a passive phase whose crawl stopped early seals EvidenceKindStoppedCrawl, and the active
// phase always seals its outcome, complete or not.
const (
	EvidenceKindScanProofs = "dast_scan_proofs"
	EvidenceKindActiveSet  = "dast_active_proofs"
)

// MaxReportPhases bounds the phase rows one report carries. Older records beyond it are counted,
// not listed.
const MaxReportPhases = 50

// reportActiveReasons is the closed set of stored active-phase reasons a report may print.
var reportActiveReasons = map[string]bool{
	"request_budget":            true,
	"request_not_authorized":    true,
	"request_failed":            true,
	"wall_clock":                true,
	"context_cancelled":         true,
	"crawl_incomplete":          true,
	"active_phase_missing":      true,
	"certificate_expired":       true,
	"certificate_not_yet_valid": true,
	"certificate_mismatched":    true,
	"certificate_untrusted":     true,
}

// reportActiveRecord is the sealed active outcome as ActiveScanResult writes it. ActiveScanResult
// always writes the flag, the three counts and an explicit proofs array, so a record that omits one
// or stores null is unreadable, never complete with a measured zero. The counts are pointers; a
// missing or null proofs list decodes to a nil slice, while an explicit [] decodes to an empty one.
type reportActiveRecord struct {
	Requests        *int              `json:"requests"`
	InsertionPoints *int              `json:"insertion_points"`
	Skipped         *int              `json:"skipped"`
	Incomplete      *bool             `json:"incomplete"`
	Reason          string            `json:"reason"`
	Proofs          []json.RawMessage `json:"proofs"`
}

// ReportPhases projects the DAST phase records in a verified evidence chain into report rows,
// oldest first. It reads only what the records store: it runs nothing and never infers a clean
// outcome from a record it cannot decode. omitted counts the oldest records dropped to keep at most
// MaxReportPhases rows.
//
// A captured attachment may carry a phase kind, because the evidence capture route accepts any
// kind. The workflow seals phase records inline, while an attachment keeps its bytes in blob
// storage and seals a StorageRef. Attachments are skipped before the cap, so one can neither show as
// a phase nor push a real record out of the bounded list.
func ReportPhases(items []evdom.Evidence) (phases []ports.ReportDASTPhase, omitted int) {
	for _, item := range items {
		if item.StorageRef != "" {
			continue
		}
		switch item.Kind {
		case EvidenceKindScanProofs:
			phases = append(phases, passivePhase(item))
		case EvidenceKindActiveSet:
			phases = append(phases, activePhase(item))
		case EvidenceKindStoppedCrawl:
			phases = append(phases, passiveIncompletePhase(item))
		}
	}
	if len(phases) > MaxReportPhases {
		omitted = len(phases) - MaxReportPhases
		phases = phases[omitted:]
	}
	return phases, omitted
}

// passivePhase reads a sealed passive proof set. The workflow seals it only after a complete crawl,
// so a record whose every element is a proof is a complete phase. An empty array is a measured
// empty set.
func passivePhase(item evdom.Evidence) ports.ReportDASTPhase {
	row := ports.ReportDASTPhase{EvidenceID: item.ID.String(), Phase: ports.ReportDASTPhasePassive}
	var proofs []json.RawMessage
	if err := json.Unmarshal(item.Content, &proofs); err != nil || proofs == nil || !storedProofs(proofs) {
		row.State, row.Reason = ports.ReportDASTPhaseUnreadable, ports.ReportDASTReasonUnknown
		return row
	}
	row.State, row.HasProofs, row.Proofs = ports.ReportDASTPhaseComplete, true, len(proofs)
	return row
}

// storedPassiveIncomplete mirrors passiveIncompleteRecord with the flag and both counts as
// pointers. passiveIncompleteRecord always writes all three, so a record that omits one or stores
// null is unreadable, never an incomplete phase with a measured zero.
type storedPassiveIncomplete struct {
	Incomplete *bool  `json:"incomplete"`
	Reason     string `json:"reason"`
	Requests   *int   `json:"requests"`
	Skipped    *int   `json:"skipped"`
}

// passiveIncompletePhase reads the record a passive phase seals when its crawl stops early. The
// record only ever stores an incomplete phase, so one that claims otherwise is unreadable.
func passiveIncompletePhase(item evdom.Evidence) ports.ReportDASTPhase {
	row := ports.ReportDASTPhase{EvidenceID: item.ID.String(), Phase: ports.ReportDASTPhasePassive}
	var stored storedPassiveIncomplete
	if err := json.Unmarshal(item.Content, &stored); err != nil ||
		stored.Incomplete == nil || !*stored.Incomplete || !measuredCount(stored.Requests) || !measuredCount(stored.Skipped) {
		row.State, row.Reason = ports.ReportDASTPhaseUnreadable, ports.ReportDASTReasonUnknown
		return row
	}
	// The record stores no insertion points and no proofs, so both stay unknown in the report.
	row.State = ports.ReportDASTPhaseIncomplete
	row.HasRequestCounts = true
	row.Requests, row.Skipped = *stored.Requests, *stored.Skipped
	switch {
	case stored.Reason == "" || stored.Reason == ports.ReportDASTReasonUnknown:
		row.Reason = ports.ReportDASTReasonUnknown
	case passiveStopReasons[stored.Reason]:
		row.Reason = stored.Reason
	default:
		row.Reason = ports.ReportDASTReasonUnrecognized
	}
	return row
}

func activePhase(item evdom.Evidence) ports.ReportDASTPhase {
	row := ports.ReportDASTPhase{EvidenceID: item.ID.String(), Phase: ports.ReportDASTPhaseActive}
	var stored reportActiveRecord
	activity, activityErr := StoredActiveActivity(item.Content)
	if err := json.Unmarshal(item.Content, &stored); err != nil || activityErr != nil || stored.Incomplete == nil ||
		!measuredCount(stored.Requests) || !measuredCount(stored.InsertionPoints) || !measuredCount(stored.Skipped) ||
		stored.Proofs == nil || !storedProofs(stored.Proofs) || (!*stored.Incomplete && stored.Reason != "") {
		row.State, row.Reason = ports.ReportDASTPhaseUnreadable, ports.ReportDASTReasonUnknown
		return row
	}
	row.HasRequestCounts, row.HasInsertionPoints, row.HasProofs = true, true, true
	row.Activity = activity
	row.Requests, row.InsertionPoints, row.Skipped, row.Proofs = *stored.Requests, *stored.InsertionPoints, *stored.Skipped, len(stored.Proofs)
	if !*stored.Incomplete {
		row.State = ports.ReportDASTPhaseComplete
		return row
	}
	row.State = ports.ReportDASTPhaseIncomplete
	row.Reason = activePresentationReason(stored.Reason)
	return row
}

// measuredCount reports whether a stored count was recorded: present, not null and not negative.
func measuredCount(count *int) bool {
	return count != nil && *count >= 0
}

// storedProofElement is the part of a sealed proof a report counts on. Both the passive and the
// active proof seal a check identifier and a content hash.
type storedProofElement struct {
	CheckID *string `json:"check_id"`
	Hash    *string `json:"hash"`
}

// storedProofs reports whether every element of a stored proof list is a proof: a JSON object
// carrying a check identifier and a hash that are not blank. A null or scalar element, an object
// without those fields, or a field holding only whitespace makes the whole record unreadable, so it
// is never counted as a proof.
func storedProofs(proofs []json.RawMessage) bool {
	for _, raw := range proofs {
		if !isJSONObject(raw) {
			return false
		}
		var element storedProofElement
		if err := json.Unmarshal(raw, &element); err != nil ||
			blankField(element.CheckID) || blankField(element.Hash) {
			return false
		}
	}
	return true
}

// blankField reports whether a stored string field is absent, null, empty or only whitespace.
func blankField(field *string) bool {
	return field == nil || strings.TrimSpace(*field) == ""
}

// isJSONObject reports whether raw holds a JSON object, ignoring leading whitespace.
func isJSONObject(raw json.RawMessage) bool {
	for _, c := range raw {
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		case '{':
			return true
		default:
			return false
		}
	}
	return false
}
