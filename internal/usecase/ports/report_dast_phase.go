package ports

import "github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"

// DAST scan phases a report can show from stored evidence.
const (
	ReportDASTPhasePassive = "passive"
	ReportDASTPhaseActive  = "active"
)

// Stored DAST phase states. Unreadable covers a record whose sealed content cannot be decoded or
// contradicts itself; it never reads as complete.
const (
	ReportDASTPhaseComplete   = "complete"
	ReportDASTPhaseIncomplete = "incomplete"
	ReportDASTPhaseUnreadable = "unreadable"
)

// Reasons a report shows for a phase whose stored reason is missing or outside the closed set.
const (
	ReportDASTReasonUnknown      = "unknown"
	ReportDASTReasonUnrecognized = "unrecognized"
)

// ReportDASTPhase is one recorded DAST scan phase, read from a sealed evidence record in the
// verified chain. Every field is an id, a closed token or a count, so a report never repeats free
// text from the record.
type ReportDASTPhase struct {
	// EvidenceID is the sealed record the row was read from.
	EvidenceID string
	Phase      string
	State      string
	// Reason is empty for a complete phase.
	Reason string
	// Each Has flag is true when the record stores that count. A report prints a count whose flag
	// is false as unknown, never as a measured zero. HasRequestCounts covers Requests and Skipped,
	// which both the active record and the stopped passive crawl store. Only the active record
	// stores InsertionPoints. The active record and the complete passive proof set store Proofs.
	HasRequestCounts   bool
	HasInsertionPoints bool
	HasProofs          bool
	Requests           int
	InsertionPoints    int
	Skipped            int
	Proofs             int
	// Activity splits an active record's requests into preparation and check work. It is empty for a
	// passive or unreadable record, and its status is unknown when the record stores no usable split.
	Activity dastcheck.ActiveActivity
}
