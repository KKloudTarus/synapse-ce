package detection

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestEventSourceValidate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		source  EventSource
		wantErr bool
	}{
		{"source event with digest", EventSource{EventID: "evt-1", Digest: "abc"}, false},
		{"not durable gap", EventSource{Gap: SourceGapNotDurable}, false},
		{"not recorded gap", EventSource{Gap: SourceGapNotRecorded}, false},
		{"empty", EventSource{}, true},
		{"id without digest", EventSource{EventID: "evt-1"}, true},
		{"digest without id", EventSource{Digest: "abc"}, true},
		{"blank digest", EventSource{EventID: "evt-1", Digest: "  "}, true},
		{"id and gap", EventSource{EventID: "evt-1", Digest: "abc", Gap: SourceGapNotDurable}, true},
		{"digest and gap", EventSource{Digest: "abc", Gap: SourceGapNotRecorded}, true},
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
	event.Source = EventSource{EventID: "evt-1", Digest: "abc"}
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
