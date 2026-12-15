package telemetryretention

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

type tenantList struct {
	ids []shared.ID
	err error
}

func (l tenantList) ListTenantIDs(context.Context) ([]shared.ID, error) { return l.ids, l.err }

type call struct {
	tenant shared.ID
	q      ports.TelemetryBatchExpiry
}

// scriptedStore replays per-tenant results in order and records every call with its tenant.
type scriptedStore struct {
	mu      sync.Mutex
	results map[shared.ID][]ports.TelemetryBatchExpiryResult
	errs    map[shared.ID]error
	block   map[shared.ID]bool
	calls   []call
}

func (s *scriptedStore) ExpireBatchEvents(ctx context.Context, q ports.TelemetryBatchExpiry) (ports.TelemetryBatchExpiryResult, error) {
	tenant, ok := shared.TenantFrom(ctx)
	if !ok {
		return ports.TelemetryBatchExpiryResult{}, errors.New("no tenant in context")
	}
	s.mu.Lock()
	s.calls = append(s.calls, call{tenant: tenant, q: q})
	if s.block[tenant] {
		s.mu.Unlock()
		<-ctx.Done()
		return ports.TelemetryBatchExpiryResult{}, ctx.Err()
	}
	defer s.mu.Unlock()
	if err := s.errs[tenant]; err != nil {
		return ports.TelemetryBatchExpiryResult{}, err
	}
	queue := s.results[tenant]
	if len(queue) == 0 {
		return ports.TelemetryBatchExpiryResult{Next: q.After, Done: true}, nil
	}
	s.results[tenant] = queue[1:]
	return queue[0], nil
}

type recordingAudit struct {
	entries []ports.AuditEntry
	tenants []shared.ID
	err     error
}

func (a *recordingAudit) Record(ctx context.Context, e ports.AuditEntry) error {
	if a.err != nil {
		return a.err
	}
	tenant, _ := shared.TenantFrom(ctx)
	a.entries = append(a.entries, e)
	a.tenants = append(a.tenants, tenant)
	return nil
}

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func cursorAt(minutes int) ports.TelemetryBatchCursor {
	return ports.TelemetryBatchCursor{ReceivedAt: now.Add(time.Duration(-minutes) * time.Minute), AgentID: "agent", StreamID: "stream", Epoch: 1, Sequence: uint64(minutes), EventID: "event"}
}

func newRunner(t *testing.T, tenants ports.TenantLister, store ports.TelemetryBatchRetentionStore, audit ports.AuditLogger, cfg Config) *Runner {
	t.Helper()
	r, err := New(tenants, store, nil, audit, fixedClock{t: now}, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestNewRejectsBadConfiguration(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, audit, tenants, clock := &scriptedStore{}, &recordingAudit{}, tenantList{}, fixedClock{t: now}
	for name, cfg := range map[string]Config{
		"zero retention":     {},
		"negative retention": {Retention: -time.Hour},
		"negative batch":     {Retention: time.Hour, BatchSize: -1},
		"batch above max":    {Retention: time.Hour, BatchSize: ports.MaxTelemetryBatchExpiryLimit + 1},
		"negative budget":    {Retention: time.Hour, TenantBudget: -time.Second},
	} {
		if _, err := New(tenants, store, nil, audit, clock, log, cfg); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%s: err = %v, want validation", name, err)
		}
	}
	if _, err := New(nil, store, nil, audit, clock, log, Config{Retention: time.Hour}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("missing tenant lister: err = %v, want validation", err)
	}
	r, err := New(tenants, store, nil, audit, clock, log, Config{Retention: time.Hour})
	if err != nil || r.cfg.BatchSize != DefaultBatchSize || r.cfg.TenantBudget != DefaultTenantBudget {
		t.Fatalf("defaults = %+v, %v", r, err)
	}
}

// TestRunOnceStepsEachTenantFromItsCursor (#2052): every step runs in its tenant's context with the
// cutoff now minus the retention and the configured limit, carries the cursor from step to step, and
// resets it once the window is exhausted. Only a tenant whose steps deleted something is audited.
func TestRunOnceStepsEachTenantFromItsCursor(t *testing.T) {
	store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {
			{Examined: 3, Deleted: 2, Retained: 1, Next: cursorAt(90)},
			{Examined: 3, Deleted: 3, Next: cursorAt(60)},
			{Examined: 1, Deleted: 0, Retained: 1, Next: cursorAt(30), Done: true},
		},
		"tenant-b": {{Examined: 2, Retained: 2, Next: cursorAt(10), Done: true}},
	}}
	audit := &recordingAudit{}
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a", "", "tenant-b"}}, store, audit, Config{Retention: 48 * time.Hour, BatchSize: 3})

	report, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cutoff := now.Add(-48 * time.Hour)
	if report != (Report{Cutoff: cutoff, Tenants: 2, Examined: 9, Deleted: 5, Retained: 4}) {
		t.Fatalf("report = %+v", report)
	}
	wantAfter := []struct {
		tenant shared.ID
		after  ports.TelemetryBatchCursor
	}{
		{"tenant-a", ports.TelemetryBatchCursor{}}, {"tenant-a", cursorAt(90)}, {"tenant-a", cursorAt(60)},
		{"tenant-b", ports.TelemetryBatchCursor{}},
	}
	if len(store.calls) != len(wantAfter) {
		t.Fatalf("calls = %+v", store.calls)
	}
	for i, want := range wantAfter {
		got := store.calls[i]
		if got.tenant != want.tenant || !got.q.After.Equal(want.after) || !got.q.Cutoff.Equal(cutoff) || got.q.Limit != 3 {
			t.Fatalf("call %d = %+v, want tenant %s after %+v, cutoff %s, limit 3", i, got, want.tenant, want.after, cutoff)
		}
	}
	if len(r.cursors) != 0 {
		t.Fatalf("exhausted windows kept cursors: %+v", r.cursors)
	}
	if len(audit.entries) != 1 || audit.tenants[0] != "tenant-a" || audit.entries[0].Action != "telemetry.batch_retention" ||
		audit.entries[0].Metadata["deleted"] != "5" || audit.entries[0].Metadata["retained"] != "2" {
		t.Fatalf("audit = %+v for %v, want one tenant-a entry with 5 deleted and 2 retained", audit.entries, audit.tenants)
	}
}

// TestRunOnceKeepsTheCursorWhenTheBudgetEnds: a tenant whose budget ends mid-window keeps its cursor,
// and the next run resumes from it instead of rescanning from the start.
func TestRunOnceKeepsTheCursorWhenTheBudgetEnds(t *testing.T) {
	store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {{Examined: 2, Deleted: 2, Next: cursorAt(40)}},
	}}
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a"}}, &blockingAfter{scriptedStore: store, tenant: "tenant-a"}, &recordingAudit{},
		Config{Retention: time.Hour, BatchSize: 2, TenantBudget: 50 * time.Millisecond})
	r.cursors["tenant-a"] = cursorAt(50) // left by an earlier run

	report, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("a budget that ends is not a failure: %v", err)
	}
	if report.Deleted != 2 || !r.cursors["tenant-a"].Equal(cursorAt(40)) {
		t.Fatalf("report %+v cursor %+v, want 2 deleted and the cursor kept at the last committed step", report, r.cursors["tenant-a"])
	}
	if len(store.calls) != 2 || !store.calls[0].q.After.Equal(cursorAt(50)) || !store.calls[1].q.After.Equal(cursorAt(40)) {
		t.Fatalf("calls = %+v, want a resume from the saved cursor", store.calls)
	}
}

// blockingAfter answers the first step from the script and blocks every later step until its context
// ends, as a step does when the tenant budget runs out inside it.
type blockingAfter struct {
	*scriptedStore
	tenant shared.ID
	served int
}

func (b *blockingAfter) ExpireBatchEvents(ctx context.Context, q ports.TelemetryBatchExpiry) (ports.TelemetryBatchExpiryResult, error) {
	b.served++
	if b.served > 1 {
		b.block = map[shared.ID]bool{b.tenant: true}
	}
	return b.scriptedStore.ExpireBatchEvents(ctx, q)
}

// TestRunOnceContinuesPastAFailedTenant: one tenant's failure is reported and logged, its cursor is
// left where the last committed step put it, and the other tenants still run.
func TestRunOnceContinuesPastAFailedTenant(t *testing.T) {
	boom := errors.New("database unavailable")
	store := &scriptedStore{
		results: map[shared.ID][]ports.TelemetryBatchExpiryResult{"tenant-b": {{Examined: 1, Deleted: 1, Next: cursorAt(5), Done: true}}},
		errs:    map[shared.ID]error{"tenant-a": boom},
	}
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a", "tenant-b"}}, store, &recordingAudit{}, Config{Retention: time.Hour})
	report, err := r.RunOnce(context.Background())
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the tenant failure", err)
	}
	if report.Deleted != 1 || report.Tenants != 2 {
		t.Fatalf("report = %+v, want tenant-b's deletion", report)
	}
}

func TestRunOnceRejectsACursorThatDoesNotAdvance(t *testing.T) {
	store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {{Examined: 2, Retained: 2, Next: ports.TelemetryBatchCursor{}}},
	}}
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a"}}, store, &recordingAudit{}, Config{Retention: time.Hour, BatchSize: 2})
	if _, err := r.RunOnce(context.Background()); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("err = %v, want a conflict for a stalled cursor", err)
	}
	if len(store.calls) != 1 {
		t.Fatalf("a stalled cursor looped: %d calls", len(store.calls))
	}
}

func TestRunOnceReportsAnAuditFailure(t *testing.T) {
	store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {{Examined: 1, Deleted: 1, Next: cursorAt(5), Done: true}},
	}}
	audit := &recordingAudit{err: errors.New("audit sink unavailable")}
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a"}}, store, audit, Config{Retention: time.Hour})
	if _, err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("an unaudited deletion must fail the run")
	}
}

func TestRunOnceDropsCursorsOfRemovedTenants(t *testing.T) {
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a"}}, &scriptedStore{}, &recordingAudit{}, Config{Retention: time.Hour})
	r.cursors["gone"] = cursorAt(1)
	if _, err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.cursors["gone"]; ok {
		t.Fatal("a removed tenant kept its cursor")
	}
}

func TestRunOnceFailsWhenTenantsCannotBeListed(t *testing.T) {
	r := newRunner(t, tenantList{err: errors.New("down")}, &scriptedStore{}, &recordingAudit{}, Config{Retention: time.Hour})
	if _, err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("want the listing error")
	}
}
