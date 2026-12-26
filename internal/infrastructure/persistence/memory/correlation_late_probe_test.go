package memory

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestCorrelationLateProbeHonorsAssignmentsAndTenant(t *testing.T) {
	records, state := NewDetectionRecordStore(), NewCorrelationStateStore()
	probe := NewCorrelationLateProbe(records, state)
	ctx := ctxT("t1")
	upper := correlation.SourcePosition{RecordedAt: time.Unix(1000, 0), ID: "z"}
	state.ledger["t1"] = map[shared.ID]map[shared.ID]struct{}{"e1": {}}
	for i := 0; i < 10000; i++ {
		id := fmt.Sprintf("a%05d", i)
		r := drRecord(t, id, "t1", "e1", "agent:1", 1, time.Time{})
		if err := records.AppendDetection(ctx, r); err != nil {
			t.Fatal(err)
		}
		state.ledger["t1"]["e1"][shared.ID(id)] = struct{}{}
	}
	check := func(want bool) {
		t.Helper()
		found, err := probe.HasLateCorrelationDetection(ctx, "e1", upper, upper.RecordedAt)
		if err != nil || found != want {
			t.Fatalf("found %v, err %v, want %v", found, err, want)
		}
	}
	check(false)
	if len(records.pending["t1"]["e1"]) != 0 {
		t.Fatal("assigned records remain pending after idle probe")
	}
	check(false)
	late := drRecord(t, "late", "t1", "e1", "agent:1", 1, time.Time{})
	late.RecordedAt = upper.RecordedAt.Add(-25 * time.Hour)
	if err := records.AppendDetection(ctx, late); err != nil {
		t.Fatal(err)
	}
	check(true)
	late.RecordedAt = late.RecordedAt.Add(-time.Nanosecond)
	records.DeleteDetection(ctx, "e1", "late")
	if err := records.AppendDetection(ctx, late); err != nil {
		t.Fatal(err)
	}
	check(true)
	late.RecordedAt = upper.RecordedAt
	late.ExpiresAt = upper.RecordedAt
	records.DeleteDetection(ctx, "e1", "late")
	if err := records.AppendDetection(ctx, late); err != nil {
		t.Fatal(err)
	}
	check(false)
	if cache := records.expired[expiredKey{"t1", "e1"}]; cache == nil || len(cache.ids) != 1 {
		t.Fatal("expired record was not cached")
	}
	found, err := probe.HasLateCorrelationDetection(ctx, "e1", upper, upper.RecordedAt.Add(-time.Second))
	if err != nil || !found {
		t.Fatalf("earlier retention time: found %v, err %v", found, err)
	}
	late.ExpiresAt = time.Time{}
	records.DeleteDetection(ctx, "e1", "late")
	late.TenantID = "t2"
	if err := records.AppendDetection(ctxT("t2"), late); err != nil {
		t.Fatal(err)
	}
	check(false)
	if _, err := records.DeleteDetection(ctxT("t2"), "e1", "late"); err != nil {
		t.Fatal(err)
	}
	if _, ok := records.pending["t2"]; ok {
		t.Fatal("empty tenant bucket retained")
	}

}

func BenchmarkCorrelationExpiredProbe(b *testing.B) {
	records, state := NewDetectionRecordStore(), NewCorrelationStateStore()
	now := time.Unix(1000, 0).UTC()
	records.byTenant["t1"] = make(map[recKey]detection.Record, 10000)
	records.pending["t1"] = map[shared.ID]map[shared.ID]struct{}{"e1": make(map[shared.ID]struct{}, 10000)}
	for i := 0; i < 10000; i++ {
		id := shared.ID(fmt.Sprintf("a%05d", i))
		records.byTenant["t1"][recKey{eng: "e1", id: id}] = detection.Record{ID: id, EngagementID: "e1", RecordedAt: now, ExpiresAt: now}
		records.pending["t1"]["e1"][id] = struct{}{}
	}
	probe := NewCorrelationLateProbe(records, state)
	ctx := ctxT("t1")
	upper := correlation.SourcePosition{RecordedAt: now, ID: "z"}
	if found, err := probe.HasLateCorrelationDetection(ctx, "e1", upper, now); found || err != nil {
		b.Fatal(found, err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		found, err := probe.HasLateCorrelationDetection(ctx, "e1", upper, now)
		if err != nil || found {
			b.Fatal(found, err)
		}
	}
}

func TestExpiredProbeDeletionAndReinsertion(t *testing.T) {
	records, state := NewDetectionRecordStore(), NewCorrelationStateStore()
	ctx := ctxT("t1")
	now := time.Unix(1000, 0).UTC()
	upper := correlation.SourcePosition{RecordedAt: now, ID: "z"}
	r := drRecord(t, "a", "t1", "e1", "agent:1", 1, now)
	if err := records.AppendDetection(ctx, r); err != nil {
		t.Fatal(err)
	}
	probe := NewCorrelationLateProbe(records, state)
	if found, err := probe.HasLateCorrelationDetection(ctx, "e1", upper, now); found || err != nil {
		t.Fatal(found, err)
	}
	if _, err := records.DeleteDetection(ctx, "e1", "a"); err != nil {
		t.Fatal(err)
	}
	if len(records.expired) != 0 {
		t.Fatal("expired cache remains after deletion")
	}
	r.ExpiresAt = time.Time{}
	if err := records.AppendDetection(ctx, r); err != nil {
		t.Fatal(err)
	}
	if found, err := probe.HasLateCorrelationDetection(ctx, "e1", upper, now); !found || err != nil {
		t.Fatal(found, err)
	}
}

func BenchmarkCorrelationProbeWithConcurrentWrites(b *testing.B) {
	records, state := NewDetectionRecordStore(), NewCorrelationStateStore()
	now := time.Unix(1000, 0).UTC()
	rule, ok := detection.Lookup("det.process_enumeration")
	if !ok {
		b.Fatal("missing detection rule")
	}
	event := detection.Event{Class: detection.ClassProcess, At: now, Host: "host-1", Process: &detection.ProcessEvent{PID: 1, Comm: "ps", Path: "/usr/bin/ps"}}
	detected, err := detection.NewDetection(rule, "host-1", "agent:1", []detection.Event{event}, now)
	if err != nil {
		b.Fatal(err)
	}
	ctx := ctxT("t1")
	for i := 0; i < 10000; i++ {
		id := shared.ID(fmt.Sprintf("a%05d", i))
		r := detection.Record{ID: id, TenantID: "t1", EngagementID: "e1", AssetID: "asset-1", AgentID: "agent:1", EvidenceID: "ev", BatchSeq: 1, RecordedAt: now, Detection: detected}
		if err := records.AppendDetection(ctx, r); err != nil {
			b.Fatal(err)
		}
	}
	state.ledger["t1"] = map[shared.ID]map[shared.ID]struct{}{"e1": {}}
	for key := range records.byTenant["t1"] {
		state.ledger["t1"]["e1"][key.id] = struct{}{}
	}
	probe := NewCorrelationLateProbe(records, state)
	upper := correlation.SourcePosition{RecordedAt: now, ID: "z"}
	var seq atomic.Uint64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			id := shared.ID(fmt.Sprintf("w%016d", seq.Add(1)))
			r := detection.Record{ID: id, TenantID: "t1", EngagementID: "e1", AssetID: "asset-1", AgentID: "agent:1", EvidenceID: "ev", BatchSeq: 1, RecordedAt: now.Add(-time.Second), ExpiresAt: now, Detection: detected}
			if err := records.AppendDetection(ctx, r); err != nil {
				b.Error(err)
				return
			}
			if _, err := probe.HasLateCorrelationDetection(ctx, "e1", upper, now); err != nil {
				b.Error(err)
				return
			}
			if _, err := records.DeleteDetection(ctx, "e1", id); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkCorrelationLateProbe(b *testing.B) {
	records, state := NewDetectionRecordStore(), NewCorrelationStateStore()
	now := time.Unix(1000, 0).UTC()
	records.byTenant["t1"] = make(map[recKey]detection.Record, 10000)
	records.pending["t1"] = map[shared.ID]map[shared.ID]struct{}{"e1": make(map[shared.ID]struct{}, 10000)}
	state.ledger["t1"] = map[shared.ID]map[shared.ID]struct{}{"e1": make(map[shared.ID]struct{}, 10000)}
	for i := 0; i < 10000; i++ {
		id := shared.ID(fmt.Sprintf("a%05d", i))
		records.byTenant["t1"][recKey{eng: "e1", id: id}] = detection.Record{ID: id, EngagementID: "e1", RecordedAt: now}
		records.pending["t1"]["e1"][id] = struct{}{}
		state.ledger["t1"]["e1"][id] = struct{}{}
	}
	probe := NewCorrelationLateProbe(records, state)
	ctx := ctxT("t1")
	upper := correlation.SourcePosition{RecordedAt: now, ID: "z"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		found, err := probe.HasLateCorrelationDetection(ctx, "e1", upper, now)
		if err != nil || found {
			b.Fatal(found, err)
		}
	}
}
