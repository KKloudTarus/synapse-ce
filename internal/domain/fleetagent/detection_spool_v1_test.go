package fleetagent

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

var spoolV1Now = time.Date(2026, 12, 15, 1, 2, 3, 0, time.UTC)

func spoolV1Detection(sources ...detection.EventSource) detection.Detection {
	evidence := make([]detection.Event, len(sources))
	for i, source := range sources {
		evidence[i] = detection.Event{Class: detection.ClassProcess, At: spoolV1Now, Host: "asset-1",
			Process: &detection.ProcessEvent{PID: 10 + i, Comm: "curl", Path: "/usr/bin/curl"}, Source: source}
	}
	return detection.Detection{RuleID: "proc.curl", RuleVersion: 1, Class: detection.ClassProcess,
		Severity: shared.SeverityHigh, HostID: "asset-1", AgentID: "agent-1",
		Evidence: evidence, ObservedCount: len(evidence), Observed: spoolV1Now}
}

func TestNewDetectionSpoolV1RecordsEverySource(t *testing.T) {
	durable := detection.EventSource{EventID: "evt-1", Digest: TelemetryEventDigest([]byte("evt-1"), "asset-1")}
	notDurable := detection.EventSource{Gap: detection.SourceGapNotDurable}
	record, err := NewDetectionSpoolV1(spoolV1Detection(durable, notDurable, detection.EventSource{}))
	if err != nil {
		t.Fatal(err)
	}
	want := []detection.EventSource{durable, notDurable, {Gap: detection.SourceGapNotRecorded}}
	if !reflect.DeepEqual(record.EvidenceSources, want) {
		t.Fatalf("sources = %+v, want %+v", record.EvidenceSources, want)
	}
	if _, err := NewDetectionSpoolV1(spoolV1Detection(detection.EventSource{EventID: "evt-1"})); err == nil {
		t.Fatal("a source event without its digest was recorded")
	}
	if _, err := NewDetectionSpoolV1(spoolV1Detection(detection.EventSource{EventID: "evt-1", Digest: "not-a-digest"})); err == nil {
		t.Fatal("a source event with a malformed digest was recorded")
	}
}

func TestDecodeDetectionSpoolV1Dispositions(t *testing.T) {
	a := detection.EventSource{EventID: "evt-a", Digest: TelemetryEventDigest([]byte("evt-a"), "asset-1")}
	b := detection.EventSource{EventID: "evt-b", Digest: TelemetryEventDigest([]byte("evt-b"), "asset-1")}
	gap := detection.EventSource{Gap: detection.SourceGapNotDurable}
	encode := func(t *testing.T, value any) []byte {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	// withRawSources appends a raw evidence_sources value to the bare detection JSON, so a case can
	// write a source list no Go value would marshal to.
	withRawSources := func(t *testing.T, value detection.Detection, raw string) []byte {
		t.Helper()
		body := encode(t, value)
		return append(append(body[:len(body)-1], `,"evidence_sources":`+raw...), '}')
	}
	conflicting := detection.EventSource{EventID: a.EventID, Digest: TelemetryEventDigest([]byte("evt-a-other"), "asset-1")}
	record := func(t *testing.T, value detection.Detection) []byte {
		t.Helper()
		spooled, err := NewDetectionSpoolV1(value)
		if err != nil {
			t.Fatal(err)
		}
		return encode(t, spooled)
	}
	for _, tc := range []struct {
		name        string
		payload     func(t *testing.T) []byte
		want        SourceDisposition
		wantSources []detection.EventSource
	}{
		{"all attributed", func(t *testing.T) []byte { return record(t, spoolV1Detection(a, b)) }, SourceDispositionAttributed, []detection.EventSource{a, b}},
		{"partial", func(t *testing.T) []byte { return record(t, spoolV1Detection(a, gap)) }, SourceDispositionPartial, []detection.EventSource{a, gap}},
		{"unattributed", func(t *testing.T) []byte { return record(t, spoolV1Detection(gap, detection.EventSource{})) }, SourceDispositionUnattributed,
			[]detection.EventSource{gap, {Gap: detection.SourceGapNotRecorded}}},
		// A record written by the previous sink is the bare detection JSON.
		{"legacy record", func(t *testing.T) []byte { return encode(t, spoolV1Detection(a, b)) }, SourceDispositionLegacy, nil},
		{"fewer sources than evidence", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a, b), EvidenceSources: []detection.EventSource{a}})
		}, SourceDispositionInconsistent, nil},
		{"invalid source entry", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a), EvidenceSources: []detection.EventSource{{EventID: "evt-a"}}})
		}, SourceDispositionInconsistent, nil},
		{"unknown gap reason", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a), EvidenceSources: []detection.EventSource{{Gap: "near_in_time"}}})
		}, SourceDispositionInconsistent, nil},
		// A matching entry whose digest is not the hex SHA-256 TelemetryEventDigest produces cannot bind
		// a reference, so the record is inconsistent, never attributed.
		{"malformed digest", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a), EvidenceSources: []detection.EventSource{{EventID: "evt-a", Digest: "not-a-digest"}}})
		}, SourceDispositionInconsistent, nil},
		{"uppercase digest", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a), EvidenceSources: []detection.EventSource{{EventID: "evt-a", Digest: strings.ToUpper(a.Digest)}}})
		}, SourceDispositionInconsistent, nil},
		{"one malformed entry among valid ones", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a, b), EvidenceSources: []detection.EventSource{a, {EventID: "evt-b", Digest: "db"}}})
		}, SourceDispositionInconsistent, nil},
		// A gap must carry nothing of a reference, whitespace included: the alternatives are exclusive.
		{"gap with whitespace digest", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a), EvidenceSources: []detection.EventSource{{Digest: "   ", Gap: detection.SourceGapNotDurable}}})
		}, SourceDispositionInconsistent, nil},
		{"gap with whitespace event id", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a), EvidenceSources: []detection.EventSource{{EventID: " ", Gap: detection.SourceGapNotRecorded}}})
		}, SourceDispositionInconsistent, nil},
		{"gap with a valid reference", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a), EvidenceSources: []detection.EventSource{{EventID: a.EventID, Digest: a.Digest, Gap: detection.SourceGapNotDurable}}})
		}, SourceDispositionInconsistent, nil},
		// The source list is optional metadata: a value of the wrong JSON type is classified, and the
		// detection it annotates is kept.
		{"source list is a number", func(t *testing.T) []byte { return withRawSources(t, spoolV1Detection(a), `42`) }, SourceDispositionInconsistent, nil},
		{"source entry is a number", func(t *testing.T) []byte { return withRawSources(t, spoolV1Detection(a), `[42]`) }, SourceDispositionInconsistent, nil},
		{"source list is a string", func(t *testing.T) []byte { return withRawSources(t, spoolV1Detection(a), `"evt-a"`) }, SourceDispositionInconsistent, nil},
		{"source entry field of the wrong type", func(t *testing.T) []byte {
			return withRawSources(t, spoolV1Detection(a), `[{"event_id":7,"digest":"`+a.Digest+`"}]`)
		}, SourceDispositionInconsistent, nil},
		{"null source list", func(t *testing.T) []byte { return withRawSources(t, spoolV1Detection(a, b), `null`) }, SourceDispositionLegacy, nil},
		// One event ID bound to two well-formed digests cannot name one stored record.
		{"one event id with two digests", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a, conflicting), EvidenceSources: []detection.EventSource{a, conflicting}})
		}, SourceDispositionInconsistent, nil},
		{"one event id with two digests beside a gap", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a, gap, conflicting), EvidenceSources: []detection.EventSource{a, gap, conflicting}})
		}, SourceDispositionInconsistent, nil},
		// Two evidence events may cite the same stored event; the binding agrees, so it stands.
		{"one event cited twice", func(t *testing.T) []byte {
			return encode(t, DetectionSpoolV1{Detection: spoolV1Detection(a, a), EvidenceSources: []detection.EventSource{a, a}})
		}, SourceDispositionAttributed, []detection.EventSource{a, a}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decoded, err := DecodeDetectionSpoolV1(tc.payload(t))
			if err != nil {
				t.Fatal(err)
			}
			if decoded.Disposition != tc.want {
				t.Fatalf("disposition = %s, want %s", decoded.Disposition, tc.want)
			}
			if !reflect.DeepEqual(decoded.Sources, tc.wantSources) {
				t.Fatalf("sources = %+v, want %+v", decoded.Sources, tc.wantSources)
			}
			// The detection always survives, valid, so the record can progress whatever its attribution.
			if err := decoded.Detection.Validate(); err != nil {
				t.Fatalf("decoded detection invalid: %v", err)
			}
			for i, event := range decoded.Detection.Evidence {
				var want detection.EventSource
				if tc.wantSources != nil {
					want = tc.wantSources[i]
				}
				if event.Source != want {
					t.Fatalf("evidence[%d] source = %+v, want %+v (never invented)", i, event.Source, want)
				}
			}
		})
	}
	if _, err := DecodeDetectionSpoolV1([]byte("{not json")); err == nil {
		t.Fatal("an undecodable record was accepted")
	}
}

// Readers that predate source recording decode the record as a plain detection. They must see the same
// detection, so its transported bytes and content hash do not depend on the recorded sources.
func TestDetectionSpoolV1KeepsTheTransportedDetectionUnchanged(t *testing.T) {
	value := spoolV1Detection(detection.EventSource{EventID: "evt-a", Digest: TelemetryEventDigest([]byte("evt-a"), "asset-1")})
	spooled, err := NewDetectionSpoolV1(value)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(spooled)
	if err != nil {
		t.Fatal(err)
	}
	var legacyReader detection.Detection
	if err := json.Unmarshal(payload, &legacyReader); err != nil {
		t.Fatalf("plain-detection reader rejected the record: %v", err)
	}
	transported, _ := json.Marshal(legacyReader)
	bare, _ := json.Marshal(value)
	if string(transported) != string(bare) {
		t.Fatalf("transported detection changed:\nwith sources %s\nwithout      %s", transported, bare)
	}
	if DetectionContentHash(transported, value.HostID) != DetectionContentHash(bare, value.HostID) {
		t.Fatal("recorded sources changed the detection content hash")
	}
}
