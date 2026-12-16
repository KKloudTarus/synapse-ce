package ports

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
	// HasRequestCounts is true when the record stores request counts (the active phase).
	HasRequestCounts bool
	Requests         int
	InsertionPoints  int
	Skipped          int
	Proofs           int
}
