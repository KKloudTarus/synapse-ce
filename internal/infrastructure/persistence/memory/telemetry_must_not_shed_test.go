package memory

import (
	"context"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func classEvent(c detection.Class, at time.Time) detection.Event {
	e := detection.Event{Class: c, At: at.UTC(), Host: "host-1"}
	switch c {
	case detection.ClassPrivilege:
		e.Privilege = &detection.PrivilegeEvent{PID: 1, Comm: "su", FromUID: 1000, ToUID: 0, Kind: "setuid"}
	case detection.ClassFile:
		e.File = &detection.FileEvent{Path: "/etc/shadow", Op: "read", PID: 1, Comm: "cat"}
	default:
		e.Process = &detection.ProcessEvent{PID: 1, Comm: "p", Path: "/usr/bin/p"}
	}
	return e
}

// TestTelemetryWarmDownsampleKeepsMustNotShedClasses: the warm down-sample never drops a class
// telemetry.MustNotShed protects. Those rows move to warm at full fidelity and keep their rate, while
// sheddable classes in the same window are down-sampled and reported sampled.
func TestTelemetryWarmDownsampleKeepsMustNotShedClasses(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	tenant := shared.ID("tenant-mns")
	ctx := shared.WithTenant(context.Background(), tenant)
	warmAt := now.Add(-90 * time.Minute)
	for seq, c := range []detection.Class{detection.ClassPrivilege, detection.ClassFile, detection.ClassProcess} {
		events := make([]detection.Event, 4)
		for i := range events {
			events[i] = classEvent(c, warmAt.Add(time.Duration(i)*time.Second))
		}
		if err := store.Ingest(ctx, ports.TelemetryBatch{TenantID: tenant, HostID: "host-1", AssetID: "asset-1",
			AgentID: "agent:1", Class: c, Sequence: uint64(seq + 1), SampleRate: 1, Events: events}); err != nil {
			t.Fatalf("ingest %s: %v", c, err)
		}
	}

	for round := 1; round <= 2; round++ {
		rep, err := store.RetentionSweep(ctx, now)
		if err != nil {
			t.Fatalf("sweep %d: %v", round, err)
		}
		wantDropped := int64(2)
		if round == 2 {
			wantDropped = 0
		}
		if rep.WarmDownsampled != wantDropped || rep.Expired != 0 {
			t.Fatalf("sweep %d report = %+v, want %d downsampled (process only), 0 expired", round, rep, wantDropped)
		}
		for _, tc := range []struct {
			class    detection.Class
			events   int
			sampled  bool
			complete bool
			rate     int
			losses   int
		}{
			{detection.ClassPrivilege, 4, false, true, 1, 0},
			{detection.ClassFile, 4, false, true, 1, 0},
			{detection.ClassProcess, 2, true, false, 2, 1}, // one sampled loss for the thinned batch
		} {
			res, err := store.Query(ctx, ports.HuntQuery{HostID: "host-1", Class: tc.class, Since: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)})
			if err != nil {
				t.Fatalf("sweep %d: query %s: %v", round, tc.class, err)
			}
			if len(res.Events) != tc.events || res.Sampled != tc.sampled || res.Complete != tc.complete || res.MaxSampleRate != tc.rate {
				t.Errorf("sweep %d: %s warm window = %d events sampled=%v complete=%v rate=%d, want %d events sampled=%v complete=%v rate=%d",
					round, tc.class, len(res.Events), res.Sampled, res.Complete, res.MaxSampleRate, tc.events, tc.sampled, tc.complete, tc.rate)
			}
			if len(res.Losses) != tc.losses {
				t.Errorf("sweep %d: %s warm window losses = %+v, want %d", round, tc.class, res.Losses, tc.losses)
			}
		}
	}

	// Protected rows still expire at the warm cutoff.
	rep, err := store.RetentionSweep(ctx, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("expiry sweep: %v", err)
	}
	if rep.Expired != 10 {
		t.Errorf("expiry sweep expired %d rows, want all 10 survivors", rep.Expired)
	}
}
