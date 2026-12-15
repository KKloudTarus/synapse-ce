package detection

import (
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// SourceGap is the bounded reason an evidence event has no durable source event. The set is closed so
// a record can never carry free-form text in place of provenance.
type SourceGap string

const (
	// SourceGapNotDurable: the durable sensor observed the event but could not normalize, redact,
	// encode or persist it as telemetry, so no source event exists to reference.
	SourceGapNotDurable SourceGap = "telemetry_not_durable"
	// SourceGapNotRecorded: the event reached the detection engine without any source annotation, for
	// example from a sensor that does not write telemetry first. Nothing is known about its source.
	SourceGapNotRecorded SourceGap = "not_recorded"
)

// Valid reports whether g is one of the closed gap reasons.
func (g SourceGap) Valid() bool {
	switch g {
	case SourceGapNotDurable, SourceGapNotRecorded:
		return true
	}
	return false
}

// EventSource identifies the durable telemetry record an observed event was persisted as, or states
// why there is none. EventID is the canonical telemetry envelope id, which is derived from the stream
// and sequence coordinates, so two distinct observations with the same timestamp keep distinct ids.
// Digest is the shipped-bytes digest of that envelope (fleetagent.TelemetryEventDigest), which the
// transport needs to bind a reference to the stored event.
//
// It is never inferred from a timestamp, a host or rendered evidence: either the producer knew the
// source event and recorded it, or the record carries a gap.
type EventSource struct {
	EventID shared.ID `json:"event_id,omitempty"`
	Digest  string    `json:"digest,omitempty"`
	Gap     SourceGap `json:"gap,omitempty"`
}

// IsZero reports whether no source fact was recorded at all.
func (s EventSource) IsZero() bool { return s == EventSource{} }

// Validate requires exactly one of a complete source reference (id and digest) or a known gap.
func (s EventSource) Validate() error {
	hasID := !s.EventID.IsZero() || strings.TrimSpace(s.Digest) != ""
	switch {
	case hasID && s.Gap != "":
		return fmt.Errorf("%w: event source cannot carry both a source event and a gap", shared.ErrValidation)
	case hasID:
		if s.EventID.IsZero() || strings.TrimSpace(s.Digest) == "" {
			return fmt.Errorf("%w: event source needs both a source event id and its digest", shared.ErrValidation)
		}
		return nil
	case s.Gap == "":
		return fmt.Errorf("%w: event source has neither a source event nor a gap", shared.ErrValidation)
	case !s.Gap.Valid():
		return fmt.Errorf("%w: event source has an unknown gap reason %q", shared.ErrValidation, s.Gap)
	}
	return nil
}
