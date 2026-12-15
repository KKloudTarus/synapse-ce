package detect

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// #1914: every evidence event keeps the source identity its producer recorded, for a plain rule (the
// context window) and for a windowed rule (the burst the evaluator retained), so the queue record can
// name the originating telemetry of each one.
func TestEngineEvidenceKeepsProducerSourceIdentity(t *testing.T) {
	sourceFor := func(i int) detection.EventSource {
		return detection.EventSource{EventID: shared.ID(fmt.Sprintf("evt-%d", i)), Digest: fmt.Sprintf("digest-%d", i)}
	}
	t.Run("plain rule context window", func(t *testing.T) {
		sensor, sink := newFakeSensor(), &fakeSink{}
		e := newEngine(t, sensor, sink, Options{Classes: []detection.Class{detection.ClassProcess}})
		quiet := procEvent("true")
		quiet.Source = sourceFor(1)
		trigger := procEvent("ps", "-ef")
		trigger.Source = sourceFor(2)
		e.process(context.Background(), quiet)
		e.process(context.Background(), trigger)
		got := sink.detections()
		if len(got) != 1 || len(got[0].Evidence) != 2 {
			t.Fatalf("detections = %+v", got)
		}
		for i, event := range got[0].Evidence {
			if event.Source != sourceFor(i+1) {
				t.Fatalf("evidence[%d] source = %+v, want %+v", i, event.Source, sourceFor(i+1))
			}
		}
	})
	t.Run("windowed rule burst", func(t *testing.T) {
		sensor, sink := newFakeSensor(), &fakeSink{}
		e := newEngine(t, sensor, sink, Options{Classes: []detection.Class{detection.ClassNetwork}})
		rule, ok := detection.Lookup("det.suspicious_dns_beacon")
		if !ok {
			t.Fatal("dns beacon rule missing")
		}
		t0 := time.Unix(1_000, 0)
		for i := 0; i < rule.Window.Count; i++ {
			event := dnsEvent(t0.Add(time.Duration(i)*100*time.Millisecond), "10.0.0.53")
			event.Source = sourceFor(i)
			e.process(context.Background(), event)
		}
		got := sink.detections()
		if len(got) != 1 {
			t.Fatalf("detections = %d", len(got))
		}
		seen := map[shared.ID]bool{}
		for i, event := range got[0].Evidence {
			if err := event.Source.Validate(); err != nil || event.Source.Gap != "" {
				t.Fatalf("burst evidence[%d] lost its source: %+v", i, event.Source)
			}
			if seen[event.Source.EventID] {
				t.Fatalf("burst evidence repeats source %s", event.Source.EventID)
			}
			seen[event.Source.EventID] = true
		}
	})
}
