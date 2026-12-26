package correlationuc

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/file"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type stepTransactionKey struct{}

// countingTransactions marks the context of each transaction and counts them.
type countingTransactions struct{ n int }

func (c *countingTransactions) Run(ctx context.Context, _ shared.ID, fn func(context.Context) error) error {
	c.n++
	return fn(context.WithValue(ctx, stepTransactionKey{}, c.n))
}

// transactionAudit remembers in which transaction each entry was written; 0 is none.
type transactionAudit struct{ in []int }

func (a *transactionAudit) Record(ctx context.Context, _ ports.AuditEntry) error {
	n, _ := ctx.Value(stepTransactionKey{}).(int)
	a.in = append(a.in, n)
	return nil
}

// Beginning a snapshot, staging a page and consuming one each write their audit entry in the transaction of
// the step. A run that finds nothing to do changes nothing and needs no transaction.
func TestEveryStepIsAuditedInItsOwnTransaction(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	audit, transactions := &transactionAudit{}, &countingTransactions{}
	svc, err := newTestService(fakeDetections{recs: []detection.Record{rec("d1", "host-1", base)}}, memory.NewDetectionProvenanceStore(), memory.NewEndpointTimelineStore(), memory.NewCorrelationStateStore(), &fakeIncidents{}, nil,
		correlation.Config{Window: time.Hour, MaxPerIncident: 10}, audit, func() time.Time { return base.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	svc.SetTransactionRunner(transactions)
	ctx := shared.WithTenant(t.Context(), "t1")
	for _, want := range []correlation.Phase{correlation.PhaseSource, correlation.PhaseConsume, "", ""} {
		result, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1")
		if err != nil || result.Phase != want {
			t.Fatalf("step = %+v, %v; want phase %q", result, err, want)
		}
	}
	if want := []int{1, 2, 3, 0}; len(audit.in) != 4 || [4]int(audit.in) != [4]int(want) || transactions.n != 3 {
		t.Fatalf("audit entries in transactions %v of %d; want %v of 3", audit.in, transactions.n, want)
	}
}

// conflictOnce is a store in which another process begins the snapshot first, once.
type conflictOnce struct {
	ports.CorrelationStateStore
	begun int
}

func (c *conflictOnce) BeginCorrelationSnapshot(ctx context.Context, engagementID shared.ID, expected uint64, upper correlation.SourcePosition, asOf time.Time, digest string) (correlation.Checkpoint, error) {
	if c.begun++; c.begun == 1 {
		return correlation.Checkpoint{}, shared.ErrConflict
	}
	return c.CorrelationStateStore.BeginCorrelationSnapshot(ctx, engagementID, expected, upper, asOf, digest)
}

func TestASnapshotLostToAnotherProcessIsTriedAgain(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	state, audit := &conflictOnce{CorrelationStateStore: memory.NewCorrelationStateStore()}, &fakeAudit{}
	svc, err := newTestService(fakeDetections{recs: []detection.Record{rec("d1", "host-1", base)}}, memory.NewDetectionProvenanceStore(), memory.NewEndpointTimelineStore(), state, &fakeIncidents{}, nil,
		correlation.Config{Window: time.Hour, MaxPerIncident: 10}, audit, func() time.Time { return base.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.CorrelateEngagement(shared.WithTenant(t.Context(), "t1"), "agent:1", "eng-1")
	if err != nil || result.Phase != correlation.PhaseSource || state.begun != 2 || audit.n != 1 {
		t.Fatalf("step = %+v, %v after %d attempts with %d audit entries; want 2 and 1", result, err, state.begun, audit.n)
	}
}

// lastEntryAudit keeps the last entry and returns err.
type lastEntryAudit struct {
	entry ports.AuditEntry
	err   error
}

func (a *lastEntryAudit) Record(_ context.Context, entry ports.AuditEntry) error {
	a.entry = entry
	return a.err
}

// Without a transaction runner a step whose entry is lost stays, so its incident is still scored.
func TestAStepWithoutATransactionIsFinishedBeforeItsAuditErrorIsReturned(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	audit, reassessor := &lastEntryAudit{}, &fakeReassessor{}
	svc, err := newTestService(fakeDetections{recs: []detection.Record{rec("d1", "host-1", base), rec("d2", "host-1", base.Add(time.Minute)), rec("d3", "host-1", base.Add(2*time.Minute))}},
		memory.NewDetectionProvenanceStore(), memory.NewEndpointTimelineStore(), memory.NewCorrelationStateStore(), &fakeIncidents{}, reassessor,
		correlation.Config{Window: time.Hour, MaxPerIncident: 2}, audit, func() time.Time { return base.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(t.Context(), "t1")
	for range 2 {
		if _, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1"); err != nil {
			t.Fatal(err)
		}
	}
	audit.err = errors.New("audit unavailable")
	if _, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1"); !errors.Is(err, audit.err) {
		t.Fatalf("consume step = %v, want the audit error", err)
	}
	if reassessor.calls != 1 {
		t.Fatalf("%d incidents scored, want 1", reassessor.calls)
	}
	want := map[string]string{"created": "1", "updated": "0", "too_late": "0", "suppressed": "1", "evicted": "0", "timeline_skipped": "0"}
	if !maps.Equal(audit.entry.Metadata, want) {
		t.Fatalf("audit entry = %v, want %v", audit.entry.Metadata, want)
	}
}

// An audit failure must leave every phase unchanged, so retry can safely commit it once.
func TestMemoryCorrelationRollsBackEveryStepWhenAuditFails(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	state := memory.NewCorrelationStateStore()
	events := memory.NewIncidentEventStore()
	incidents, err := incidentuc.NewService(events)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	audit := file.NewAuditLog(filepath.Join(dir, "audit.jsonl"))
	svc, err := newTestService(fakeDetections{recs: []detection.Record{rec("d1", "host-1", base)}}, memory.NewDetectionProvenanceStore(), memory.NewEndpointTimelineStore(), state, incidents, nil, correlation.Config{Window: time.Hour, MaxPerIncident: 10}, audit, func() time.Time { return base.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	svc.SetTransactionRunner(memory.NewCorrelationTransactionRunner(state, events))
	ctx := shared.WithTenant(t.Context(), "t1")
	var pathError *os.PathError
	phases := []correlation.Phase{correlation.PhaseSource, correlation.PhaseConsume, ""}
	for _, phase := range phases {
		before, err := state.LoadCorrelationState(ctx, "eng-1", []shared.ID{"d1"}, 100)
		if err != nil {
			t.Fatal(err)
		}
		var stagedBefore []correlation.Signal
		if !before.Checkpoint.Snapshot.RecordedAt.IsZero() {
			stagedBefore, _, err = state.ListStagedCorrelationSignals(ctx, "eng-1", before.Checkpoint.Snapshot, correlation.SignalPosition{}, 100)
			if err != nil {
				t.Fatal(err)
			}
		}
		svc.audit = file.NewAuditLog(dir) // A directory cannot accept a JSONL append.
		if _, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1"); !errors.As(err, &pathError) {
			t.Fatalf("phase %q failure = %v", phase, err)
		}
		after, err := state.LoadCorrelationState(ctx, "eng-1", []shared.ID{"d1"}, 100)
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Fatalf("phase %q state changed after audit failure: before %+v after %+v error %v", phase, before, after, err)
		}
		if !before.Checkpoint.Snapshot.RecordedAt.IsZero() {
			stagedAfter, _, err := state.ListStagedCorrelationSignals(ctx, "eng-1", before.Checkpoint.Snapshot, correlation.SignalPosition{}, 100)
			if err != nil || !reflect.DeepEqual(stagedBefore, stagedAfter) {
				t.Fatalf("phase %q staged signals changed: %v", phase, err)
			}
		}
		ids, err := events.ListIncidentIDs(ctx, ports.IncidentQuery{Limit: -1})
		if err != nil || len(ids) != 0 {
			t.Fatalf("phase %q left incident IDs %v: %v", phase, ids, err)
		}
		svc.audit = audit
		result, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1")
		if err != nil || result.Phase != phase {
			t.Fatalf("phase %q retry = %+v, %v", phase, result, err)
		}
	}
	ids, err := events.ListIncidentIDs(ctx, ports.IncidentQuery{Limit: -1})
	if err != nil || len(ids) != 1 {
		t.Fatalf("incidents after retry = %v, %v", ids, err)
	}
	beforeEvents, err := events.LoadEvents(ctx, ids[0])
	if err != nil || len(beforeEvents) == 0 {
		t.Fatalf("incident events = %v, %v", beforeEvents, err)
	}
	entries, err := audit.List(ctx, 10)
	if err != nil || len(entries) != len(phases) {
		t.Fatalf("committed audit entries = %d, want %d: %v", len(entries), len(phases), err)
	}
	if _, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1"); err != nil {
		t.Fatal(err)
	}
	afterEvents, err := events.LoadEvents(ctx, ids[0])
	if err != nil || !reflect.DeepEqual(beforeEvents, afterEvents) {
		t.Fatalf("retry changed incident events: %v", err)
	}
}

type cancelAfterAudit struct{ cancel context.CancelFunc }

func (a cancelAfterAudit) Record(_ context.Context, _ ports.AuditEntry) error { a.cancel(); return nil }

// A completed audit must not be followed by a rollback caused only by cancellation.
func TestMemoryCorrelationCommitsWhenContextCancelledAfterAudit(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	state := memory.NewCorrelationStateStore()
	events := memory.NewIncidentEventStore()
	incidents, err := incidentuc.NewService(events)
	if err != nil {
		t.Fatal(err)
	}
	baseCtx, cancel := context.WithCancel(shared.WithTenant(t.Context(), "t1"))
	defer cancel()
	svc, err := newTestService(fakeDetections{recs: []detection.Record{rec("d1", "host-1", base)}}, memory.NewDetectionProvenanceStore(), memory.NewEndpointTimelineStore(), state, incidents, nil, correlation.Config{Window: time.Hour, MaxPerIncident: 10}, cancelAfterAudit{cancel}, func() time.Time { return base.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	svc.SetTransactionRunner(memory.NewCorrelationTransactionRunner(state, events))
	if _, err := svc.CorrelateEngagement(baseCtx, "agent:1", "eng-1"); err != nil {
		t.Fatalf("completed audit: %v", err)
	}
	got, err := state.LoadCorrelationState(shared.WithTenant(t.Context(), "t1"), "eng-1", nil, 100)
	if err != nil || got.Checkpoint.Phase != correlation.PhaseSource || got.Checkpoint.Revision != 1 {
		t.Fatalf("completed audit left checkpoint %+v: %v", got.Checkpoint, err)
	}
}
