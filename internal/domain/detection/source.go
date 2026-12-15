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
	// ObservationID distinguishes undurable observations locally. It is never a telemetry reference.
	ObservationID string `json:"observation_id,omitempty"`
}

// IsZero reports whether no source fact was recorded at all.
func (s EventSource) IsZero() bool { return s == EventSource{} }

// Validate requires exactly one of two shapes, with nothing from the other:
//   - a source reference: a non-blank EventID with no surrounding whitespace, and a Digest that is the
//     lowercase hex SHA-256 fleetagent.TelemetryEventDigest produces, with Gap empty;
//   - a gap: one of the closed SourceGap reasons, with EventID and Digest both empty. Whitespace counts
//     as content here, so a gap record cannot carry a blank-looking reference.
func (s EventSource) Validate() error {
	if s.ObservationID != "" && (s.Gap != SourceGapNotDurable || !isSourceDigest(s.ObservationID)) {
		return fmt.Errorf("%w: invalid local observation identity", shared.ErrValidation)
	}
	hasRef := s.EventID != "" || s.Digest != ""
	switch {
	case hasRef && s.Gap != "":
		return fmt.Errorf("%w: event source cannot carry both a source event and a gap", shared.ErrValidation)
	case hasRef:
		id := string(s.EventID)
		if strings.TrimSpace(id) == "" || s.Digest == "" {
			return fmt.Errorf("%w: event source needs both a source event id and its digest", shared.ErrValidation)
		}
		if strings.TrimSpace(id) != id {
			return fmt.Errorf("%w: event source id has surrounding whitespace", shared.ErrValidation)
		}
		if !isSourceDigest(s.Digest) {
			return fmt.Errorf("%w: event source digest is not a lowercase hex-encoded SHA-256", shared.ErrValidation)
		}
		return nil
	case s.Gap == "":
		return fmt.Errorf("%w: event source has neither a source event nor a gap", shared.ErrValidation)
	case !s.Gap.Valid():
		return fmt.Errorf("%w: event source has an unknown gap reason %q", shared.ErrValidation, s.Gap)
	}
	return nil
}

// sourceDigestLen is the length of a hex-encoded SHA-256 digest.
const sourceDigestLen = 64

// isSourceDigest reports whether d has the shape fleetagent.TelemetryEventDigest returns: hex.EncodeToString
// of a SHA-256 sum, so exactly 64 lowercase hex characters. The detection package cannot import
// fleetagent (fleetagent imports detection), so the shape is checked here.
func isSourceDigest(d string) bool {
	if len(d) != sourceDigestLen {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
