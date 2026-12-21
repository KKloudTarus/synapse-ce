package detection

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestEventSourceValidate(t *testing.T) {
	// testDigest has the shape fleetagent.TelemetryEventDigest returns: lowercase hex of a SHA-256 sum.
	const testDigest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for _, tc := range []struct {
		name    string
		source  EventSource
		wantErr bool
	}{
		{"source event with digest", EventSource{EventID: "evt-1", Digest: testDigest}, false},
		{"not durable gap", EventSource{Gap: SourceGapNotDurable}, false},
		{"local observation", EventSource{Gap: SourceGapNotDurable, ObservationID: testDigest}, false},
		{"malformed observation", EventSource{Gap: SourceGapNotDurable, ObservationID: "unbounded"}, true},
		{"unknown observation", EventSource{Gap: SourceGapNotRecorded, ObservationID: testDigest}, true},
		{"durable observation", EventSource{EventID: "evt-1", Digest: testDigest, ObservationID: testDigest}, true},
		{"not recorded gap", EventSource{Gap: SourceGapNotRecorded}, false},
		{"empty", EventSource{}, true},
		{"id without digest", EventSource{EventID: "evt-1"}, true},
		{"digest without id", EventSource{Digest: testDigest}, true},
		{"blank id", EventSource{EventID: "   ", Digest: testDigest}, true},
		{"id with surrounding whitespace", EventSource{EventID: " evt-1", Digest: testDigest}, true},
		{"blank digest", EventSource{EventID: "evt-1", Digest: "  "}, true},
		{"digest not hex", EventSource{EventID: "evt-a", Digest: "not-a-digest"}, true},
		{"digest too short", EventSource{EventID: "evt-1", Digest: testDigest[:63]}, true},
		{"digest too long", EventSource{EventID: "evt-1", Digest: testDigest + "0"}, true},
		{"digest uppercase hex", EventSource{EventID: "evt-1", Digest: strings.ToUpper(testDigest)}, true},
		{"digest padded", EventSource{EventID: "evt-1", Digest: " " + testDigest[1:]}, true},
		{"id and gap", EventSource{EventID: "evt-1", Digest: testDigest, Gap: SourceGapNotDurable}, true},
		{"digest and gap", EventSource{Digest: testDigest, Gap: SourceGapNotRecorded}, true},
		{"whitespace digest and gap", EventSource{Digest: "  ", Gap: SourceGapNotDurable}, true},
		{"whitespace id and gap", EventSource{EventID: " ", Gap: SourceGapNotRecorded}, true},
		{"unknown gap", EventSource{Gap: "guessed_from_timestamp"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.source.Validate(); (err != nil) != tc.wantErr {
				t.Fatalf("Validate(%+v) error = %v, wantErr %v", tc.source, err, tc.wantErr)
			}
		})
	}
}

// The source is in-process only: it must not change the detection wire format or its content hash,
// and it must survive the defensive copy a detection makes of its evidence.
func TestEventSourceStaysOutOfDetectionJSONAndSurvivesClone(t *testing.T) {
	at := time.Date(2026, 12, 15, 1, 2, 3, 0, time.UTC)
	event := Event{Class: ClassProcess, At: at, Host: "asset-1",
		Process: &ProcessEvent{PID: 7, Comm: "curl", Path: "/usr/bin/curl"}}
	plain, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	event.Source = EventSource{EventID: "evt-1", Digest: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}
	annotated, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != string(annotated) {
		t.Fatalf("source changed the event JSON:\nplain     %s\nannotated %s", plain, annotated)
	}
	if strings.Contains(string(annotated), "evt-1") {
		t.Fatalf("source leaked into event JSON: %s", annotated)
	}
	if got := event.clone().Source; got != event.Source {
		t.Fatalf("clone source = %+v, want %+v", got, event.Source)
	}
}
