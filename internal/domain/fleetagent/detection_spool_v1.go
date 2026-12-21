package fleetagent

import (
	"encoding/json"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// DetectionSpoolV1 is the payload of an ordinary (schema version 1) detection WAL record: the
// detection exactly as it is transported, plus the source event of each evidence event in the same
// order. The embedded detection keeps its flat JSON shape, so a reader that decodes the payload as a
// plain detection.Detection still works and ignores EvidenceSources; records written before source
// recording existed simply have no EvidenceSources.
type DetectionSpoolV1 struct {
	detection.Detection
	EvidenceSources       []detection.EventSource `json:"evidence_sources,omitempty"`
	Rulepack              *RulepackReference      `json:"source_rulepack,omitempty"`
	RedactionPolicyDigest string                  `json:"source_policy_digest,omitempty"`
}

// NewDetectionSpoolV1 records the source of every evidence event. An evidence event with no source
// annotation is recorded as detection.SourceGapNotRecorded, so the record states the gap instead of
// leaving it implicit.
func NewDetectionSpoolV1(value detection.Detection) (DetectionSpoolV1, error) {
	sources := make([]detection.EventSource, len(value.Evidence))
	for i, event := range value.Evidence {
		source := event.Source
		if source.IsZero() {
			source = detection.EventSource{Gap: detection.SourceGapNotRecorded}
		}
		if err := source.Validate(); err != nil {
			return DetectionSpoolV1{}, fmt.Errorf("detection evidence[%d] source: %w", i, err)
		}
		sources[i] = source
	}
	return DetectionSpoolV1{Detection: value, EvidenceSources: sources}, nil
}

// SourceDisposition classifies how completely a queued v1 detection names its source events. The set
// is closed; every queued record maps to exactly one value.
type SourceDisposition string

const (
	// SourceDispositionAttributed: every evidence event names a durable source event.
	SourceDispositionAttributed SourceDisposition = "attributed"
	// SourceDispositionPartial: some evidence events name a source event and the rest carry a gap.
	SourceDispositionPartial SourceDisposition = "partial"
	// SourceDispositionUnattributed: every evidence event carries a gap.
	SourceDispositionUnattributed SourceDisposition = "unattributed"
	// SourceDispositionLegacy: the record was written before source recording and lists no sources.
	SourceDispositionLegacy SourceDisposition = "legacy"
	// SourceDispositionInconsistent: the record lists sources that do not match its evidence (wrong
	// count, an invalid or undecodable entry, a source list that is not a JSON array, or one event ID
	// bound to two different digests). The sources are discarded rather than repaired or guessed.
	SourceDispositionInconsistent SourceDisposition = "inconsistent"
)

// DecodedDetectionSpoolV1 is a decoded v1 record. Sources is either one entry per evidence event or
// nil; it is never padded, reordered or synthesized.
type DecodedDetectionSpoolV1 struct {
	Detection             detection.Detection
	Sources               []detection.EventSource
	Disposition           SourceDisposition
	Rulepack              *RulepackReference
	RedactionPolicyDigest string
}

// DecodeDetectionSpoolV1 decodes a v1 detection WAL payload. Only an undecodable detection is an error:
// a record whose source list is missing, malformed or inconsistent still returns its detection, so a
// record with insufficient attribution is accounted for by its disposition and never blocks the records
// behind it. The detection and the optional source list decode separately for that reason: a source list
// of the wrong JSON type must not fail the detection it annotates.
func DecodeDetectionSpoolV1(payload []byte) (DecodedDetectionSpoolV1, error) {
	var value detection.Detection
	if err := json.Unmarshal(payload, &value); err != nil {
		return DecodedDetectionSpoolV1{}, fmt.Errorf("%w: decode detection WAL record: %v", shared.ErrValidation, err)
	}
	out := DecodedDetectionSpoolV1{Detection: value}
	var envelope struct {
		EvidenceSources       json.RawMessage    `json:"evidence_sources"`
		Rulepack              *RulepackReference `json:"source_rulepack,omitempty"`
		RedactionPolicyDigest string             `json:"source_policy_digest,omitempty"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		// The payload already decoded as a JSON object, so this does not fail in practice. If it does,
		// the detection is kept and its sources are not.
		out.Disposition = SourceDispositionInconsistent
		return out, nil
	}
	if len(envelope.EvidenceSources) == 0 || string(envelope.EvidenceSources) == "null" {
		out.Disposition = SourceDispositionLegacy
		return out, nil
	}
	var sources []detection.EventSource
	if err := json.Unmarshal(envelope.EvidenceSources, &sources); err != nil || len(sources) != len(value.Evidence) {
		out.Disposition = SourceDispositionInconsistent
		return out, nil
	}
	attributed := 0
	digestByEvent := make(map[shared.ID]string, len(sources))
	for _, source := range sources {
		if source.Validate() != nil {
			out.Disposition = SourceDispositionInconsistent
			return out, nil
		}
		if source.Gap != "" {
			continue
		}
		// One telemetry event has one digest. Two evidence events may cite the same source event, but
		// two digests for one event ID cannot both be the stored record.
		if digest, seen := digestByEvent[source.EventID]; seen && digest != source.Digest {
			out.Disposition = SourceDispositionInconsistent
			return out, nil
		}
		digestByEvent[source.EventID] = source.Digest
		attributed++
	}
	out.Sources = sources
	out.Rulepack, out.RedactionPolicyDigest = envelope.Rulepack, envelope.RedactionPolicyDigest
	for i := range out.Detection.Evidence {
		out.Detection.Evidence[i].Source = out.Sources[i]
	}
	switch attributed {
	case len(out.Sources):
		out.Disposition = SourceDispositionAttributed
	case 0:
		out.Disposition = SourceDispositionUnattributed
	default:
		out.Disposition = SourceDispositionPartial
	}
	return out, nil
}
