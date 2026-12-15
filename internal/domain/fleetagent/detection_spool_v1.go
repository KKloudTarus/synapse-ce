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
	EvidenceSources []detection.EventSource `json:"evidence_sources,omitempty"`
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
	// count or an invalid entry). The sources are discarded rather than repaired or guessed.
	SourceDispositionInconsistent SourceDisposition = "inconsistent"
)

// DecodedDetectionSpoolV1 is a decoded v1 record. Sources is either one entry per evidence event or
// nil; it is never padded, reordered or synthesized.
type DecodedDetectionSpoolV1 struct {
	Detection   detection.Detection
	Sources     []detection.EventSource
	Disposition SourceDisposition
}

// DecodeDetectionSpoolV1 decodes a v1 detection WAL payload. Only an undecodable payload is an error:
// a record whose source list is missing or inconsistent still returns its detection, so a record with
// insufficient attribution is accounted for by its disposition and never blocks the records behind it.
func DecodeDetectionSpoolV1(payload []byte) (DecodedDetectionSpoolV1, error) {
	var record DetectionSpoolV1
	if err := json.Unmarshal(payload, &record); err != nil {
		return DecodedDetectionSpoolV1{}, fmt.Errorf("%w: decode detection WAL record: %v", shared.ErrValidation, err)
	}
	out := DecodedDetectionSpoolV1{Detection: record.Detection}
	if record.EvidenceSources == nil {
		out.Disposition = SourceDispositionLegacy
		return out, nil
	}
	if len(record.EvidenceSources) != len(record.Evidence) {
		out.Disposition = SourceDispositionInconsistent
		return out, nil
	}
	attributed := 0
	for _, source := range record.EvidenceSources {
		if source.Validate() != nil {
			out.Disposition = SourceDispositionInconsistent
			return out, nil
		}
		if source.Gap == "" {
			attributed++
		}
	}
	out.Sources = append([]detection.EventSource(nil), record.EvidenceSources...)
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
