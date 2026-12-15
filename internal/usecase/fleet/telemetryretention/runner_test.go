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

// scriptedStore replays per-tenant results in order and records every call with its tenant. A scripted
// result that deleted events commits its audit obligation, as the real store does in the delete
// transaction, unless omitAudit is set; obligations stay pending until acknowledged.
type scriptedStore struct {
	mu        sync.Mutex
	results   map[shared.ID][]ports.TelemetryBatchExpiryResult
	errs      map[shared.ID]error
	block     map[shared.ID]bool
	calls     []call
	omitAudit bool
	pending   map[shared.ID][]ports.FleetAuditIntent
	acked     []string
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
	res := queue[0]
	if res.Deleted > 0 && !s.omitAudit {
		intent, err := ports.TelemetryBatchExpiryAudit(tenant, q, res)
		if err != nil {
			return ports.TelemetryBatchExpiryResult{}, err
		}
		s.commitPending(tenant, intent)
		res.Audit = &intent
	}
	return res, nil
}

func (s *scriptedStore) commitPending(tenant shared.ID, intent ports.FleetAuditIntent) {
	if s.pending == nil {
		s.pending = map[shared.ID][]ports.FleetAuditIntent{}
	}
	s.pending[tenant] = append(s.pending[tenant], intent)
}

func (s *scriptedStore) ListPendingFleetAudits(ctx context.Context) ([]ports.FleetAuditIntent, error) {
	tenant, ok := shared.TenantFrom(ctx)
	if !ok {
		return nil, errors.New("no tenant in context")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ports.FleetAuditIntent(nil), s.pending[tenant]...), nil
}

func (s *scriptedStore) AcknowledgeFleetAudit(ctx context.Context, id string) error {
	tenant, ok := shared.TenantFrom(ctx)
	if !ok {
		return errors.New("no tenant in context")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.pending[tenant][:0]
	found := false
	for _, intent := range s.pending[tenant] {
		if intent.ID == id {
			found = true
			continue
		}
		kept = append(kept, intent)
	}
	if !found {
		return shared.ErrNotFound
	}
	s.pending[tenant] = kept
	s.acked = append(s.acked, id)
	return nil
}

func (s *scriptedStore) pendingFor(tenant shared.ID) []ports.FleetAuditIntent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ports.FleetAuditIntent(nil), s.pending[tenant]...)
}

// recordingAudit stands in for the audit chain. RecordOnce dedupes on the idempotency key, as the
// chain does, and fails while err is set.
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

func (a *recordingAudit) RecordOnce(ctx context.Context, e ports.AuditEntry) error {
	if a.err != nil {
		return a.err
	}
	for _, existing := range a.entries {
		if existing.Metadata["idempotency_key"] == e.Metadata["idempotency_key"] {
			return nil
		}
	}
	return a.Record(ctx, e)
}

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func cursorAt(minutes int) ports.TelemetryBatchCursor {
	return ports.TelemetryBatchCursor{ReceivedAt: now.Add(time.Duration(-minutes) * time.Minute), AgentID: "agent", StreamID: "stream", Epoch: 1, Sequence: uint64(minutes), EventID: "event"}
}

func newRunner(t *testing.T, tenants ports.TenantLister, store ports.TelemetryBatchRetentionStore, audit ports.IdempotentAuditLogger, cfg Config) *Runner {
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

// TestRunOnceStepsEachTenantFromItsCursor: every step runs in its tenant's context with the cutoff now
// minus the retention, the configured limit and the audit time, carries the cursor from step to step,
// and resets it once the window is exhausted. Each deleting step's committed obligation is delivered
// and acknowledged; steps that deleted nothing are not audited.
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
		if got.tenant != want.tenant || !got.q.After.Equal(want.after) || !got.q.Cutoff.Equal(cutoff) || got.q.Limit != 3 || !got.q.AuditAt.Equal(now) {
			t.Fatalf("call %d = %+v, want tenant %s after %+v, cutoff %s, limit 3, audit time %s", i, got, want.tenant, want.after, cutoff, now)
		}
	}
	if len(r.cursors) != 0 {
		t.Fatalf("exhausted windows kept cursors: %+v", r.cursors)
	}
	if len(audit.entries) != 2 || audit.tenants[0] != "tenant-a" || audit.tenants[1] != "tenant-a" {
		t.Fatalf("audit = %+v for %v, want one entry per deleting tenant-a step", audit.entries, audit.tenants)
	}
	for i, want := range []struct{ deleted, retained string }{{"2", "1"}, {"3", "0"}} {
		e := audit.entries[i]
		if e.Action != ports.TelemetryBatchRetentionAuditAction || e.Metadata["deleted"] != want.deleted || e.Metadata["retained"] != want.retained {
			t.Fatalf("audit entry %d = %+v, want %s deleted and %s retained", i, e, want.deleted, want.retained)
		}
	}
	if len(store.pendingFor("tenant-a")) != 0 || len(store.acked) != 2 {
		t.Fatalf("pending %+v acked %v, want both obligations delivered and acknowledged", store.pendingFor("tenant-a"), store.acked)
	}
}

// TestRunOnceKeepsTheCursorWhenTheBudgetEnds: a tenant whose budget ends inside a step keeps its
// cursor at the last committed step, and the next run resumes from it instead of rescanning from the
// start. The cut-off step's error is kept and marked unknown, because a lost commit acknowledgement
// cannot be told from a rollback. The committed step's obligation is delivered inside the budget.
func TestRunOnceKeepsTheCursorWhenTheBudgetEnds(t *testing.T) {
	store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {{Examined: 2, Deleted: 2, Next: cursorAt(40)}},
	}}
	audit := &recordingAudit{}
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a"}}, &blockingAfter{scriptedStore: store, tenant: "tenant-a"}, audit,
		Config{Retention: time.Hour, BatchSize: 2, TenantBudget: 50 * time.Millisecond})
	r.cursors["tenant-a"] = cursorAt(50) // left by an earlier run

	report, err := r.RunOnce(context.Background())
	if !errors.Is(err, ErrStepOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the cut-off step reported as unknown with its cause kept", err)
	}
	if report.Deleted != 2 || !r.cursors["tenant-a"].Equal(cursorAt(40)) {
		t.Fatalf("report %+v cursor %+v, want 2 deleted and the cursor kept at the last committed step", report, r.cursors["tenant-a"])
	}
	if len(store.calls) != 2 || !store.calls[0].q.After.Equal(cursorAt(50)) || !store.calls[1].q.After.Equal(cursorAt(40)) {
		t.Fatalf("calls = %+v, want a resume from the saved cursor", store.calls)
	}
	if len(audit.entries) != 1 || len(store.pendingFor("tenant-a")) != 0 {
		t.Fatalf("entries %+v pending %+v, want the committed step audited inside the budget", audit.entries, store.pendingFor("tenant-a"))
	}
}

// TestRunOnceLeavesWorkPastTheBudgetForTheNextRun: a step that finishes after the budget ended is
// committed, so the run reports no failure. Its obligation is not delivered on a spent budget; it
// stays pending, and the next run delivers it before stepping again.
func TestRunOnceLeavesWorkPastTheBudgetForTheNextRun(t *testing.T) {
	store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {{Examined: 2, Deleted: 2, Next: cursorAt(40)}},
	}}
	audit := &recordingAudit{}
	tenants := tenantList{ids: []shared.ID{"tenant-a"}}
	cfg := Config{Retention: time.Hour, BatchSize: 2, TenantBudget: 20 * time.Millisecond}
	r := newRunner(t, tenants, &slowStep{scriptedStore: store, delay: 80 * time.Millisecond}, audit, cfg)

	report, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("a step that committed past the budget is not a failure: %v", err)
	}
	if report.Deleted != 2 || !r.cursors["tenant-a"].Equal(cursorAt(40)) || len(store.calls) != 1 {
		t.Fatalf("report %+v cursor %+v calls %d, want one committed step and the cursor after it", report, r.cursors["tenant-a"], len(store.calls))
	}
	if len(audit.entries) != 0 || len(store.pendingFor("tenant-a")) != 1 {
		t.Fatalf("entries %+v pending %+v, want the obligation left pending on a spent budget", audit.entries, store.pendingFor("tenant-a"))
	}

	next := newRunner(t, tenants, store, audit, cfg)
	if _, err := next.RunOnce(context.Background()); err != nil {
		t.Fatalf("next run: %v", err)
	}
	if len(audit.entries) != 1 || audit.entries[0].Metadata["deleted"] != "2" || len(store.pendingFor("tenant-a")) != 0 {
		t.Fatalf("entries %+v pending %+v, want the deferred obligation delivered once", audit.entries, store.pendingFor("tenant-a"))
	}
}

// slowStep answers from the script after a delay it does not cut short, as a step whose statement
// is already committing when the budget ends.
type slowStep struct {
	*scriptedStore
	delay time.Duration
}

func (s *slowStep) ExpireBatchEvents(ctx context.Context, q ports.TelemetryBatchExpiry) (ports.TelemetryBatchExpiryResult, error) {
	time.Sleep(s.delay)
	return s.scriptedStore.ExpireBatchEvents(ctx, q)
}

// TestRunOnceKeepsALostCommitAcknowledgementPending: the store commits the step and its obligation,
// then the budget ends before the acknowledgement arrives. The run reports the step as unknown, does
// not move the cursor, and the next run delivers the committed obligation from the pending table.
func TestRunOnceKeepsALostCommitAcknowledgementPending(t *testing.T) {
	store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {{Examined: 3, Deleted: 3, Next: cursorAt(40)}},
	}}
	audit := &recordingAudit{}
	tenants := tenantList{ids: []shared.ID{"tenant-a"}}
	cfg := Config{Retention: time.Hour, BatchSize: 3, TenantBudget: 50 * time.Millisecond}
	r := newRunner(t, tenants, &lostAck{scriptedStore: store}, audit, cfg)
	r.cursors["tenant-a"] = cursorAt(50)

	if _, err := r.RunOnce(context.Background()); !errors.Is(err, ErrStepOutcomeUnknown) {
		t.Fatalf("err = %v, want the lost acknowledgement reported as unknown", err)
	}
	if !r.cursors["tenant-a"].Equal(cursorAt(50)) {
		t.Fatalf("cursor = %+v, want it unmoved after an unknown outcome", r.cursors["tenant-a"])
	}
	pending := store.pendingFor("tenant-a")
	if len(pending) != 1 || pending[0].Entry.Metadata["deleted"] != "3" || len(audit.entries) != 0 {
		t.Fatalf("pending %+v entries %+v, want the committed obligation pending and undelivered", pending, audit.entries)
	}

	next := newRunner(t, tenants, store, audit, cfg)
	if _, err := next.RunOnce(context.Background()); err != nil {
		t.Fatalf("next run: %v", err)
	}
	if len(audit.entries) != 1 || audit.entries[0].Metadata["idempotency_key"] != pending[0].ID {
		t.Fatalf("entries %+v, want exactly the committed obligation", audit.entries)
	}
}

// lostAck commits the scripted step, obligation included, and then loses the acknowledgement: it
// waits for the budget and returns the context error.
type lostAck struct {
	*scriptedStore
}

func (l *lostAck) ExpireBatchEvents(ctx context.Context, q ports.TelemetryBatchExpiry) (ports.TelemetryBatchExpiryResult, error) {
	if _, err := l.scriptedStore.ExpireBatchEvents(ctx, q); err != nil {
		return ports.TelemetryBatchExpiryResult{}, err
	}
	<-ctx.Done()
	return ports.TelemetryBatchExpiryResult{}, ctx.Err()
}

// TestRunOnceBoundsABlockedAuditDeliveryToItsTenant: an audit sink that blocks for one tenant holds up
// that tenant for its budget only. The next tenant still sweeps and is audited, and the blocked
// tenant's obligations stay pending. Both the pending delivery and the delivery of a new step's
// obligation run under the budget.
func TestRunOnceBoundsABlockedAuditDeliveryToItsTenant(t *testing.T) {
	for name, seedPending := range map[string]bool{"pending obligation": true, "new obligation": false} {
		t.Run(name, func(t *testing.T) {
			store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
				"tenant-a": {{Examined: 1, Deleted: 1, Next: cursorAt(20), Done: true}},
				"tenant-b": {{Examined: 1, Deleted: 1, Next: cursorAt(10), Done: true}},
			}}
			if seedPending {
				intent, err := ports.TelemetryBatchExpiryAudit("tenant-a", ports.TelemetryBatchExpiry{Cutoff: now.Add(-time.Hour), Limit: 1, AuditAt: now.Add(-time.Hour)},
					ports.TelemetryBatchExpiryResult{Examined: 1, Deleted: 1, Next: cursorAt(90), Done: true})
				if err != nil {
					t.Fatal(err)
				}
				store.commitPending("tenant-a", intent)
			}
			audit := &blockingAudit{recordingAudit: &recordingAudit{}, tenant: "tenant-a"}
			r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a", "tenant-b"}}, store, audit,
				Config{Retention: time.Hour, TenantBudget: 50 * time.Millisecond})

			done := make(chan error, 1)
			go func() {
				_, err := r.RunOnce(context.Background())
				done <- err
			}()
			var err error
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("a blocked audit delivery held up the run past the tenant budget")
			}
			if err == nil {
				t.Fatal("a blocked delivery must be reported")
			}
			if len(audit.entries) != 1 || audit.tenants[0] != "tenant-b" {
				t.Fatalf("entries %+v for %v, want tenant-b audited", audit.entries, audit.tenants)
			}
			if len(store.pendingFor("tenant-a")) == 0 || len(store.pendingFor("tenant-b")) != 0 {
				t.Fatalf("pending a=%+v b=%+v, want tenant-a's obligation pending and tenant-b's delivered", store.pendingFor("tenant-a"), store.pendingFor("tenant-b"))
			}
		})
	}
}

// blockingAudit blocks every delivery for one tenant until its context ends.
type blockingAudit struct {
	*recordingAudit
	tenant shared.ID
}

func (a *blockingAudit) RecordOnce(ctx context.Context, e ports.AuditEntry) error {
	if tenant, _ := shared.TenantFrom(ctx); tenant == a.tenant {
		<-ctx.Done()
		return ctx.Err()
	}
	return a.recordingAudit.RecordOnce(ctx, e)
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

// TestRunOnceRecoversAFailedAuditWrite: when the audit write fails after a deletion committed, the run
// fails, the obligation the store committed with the deletion stays pending with the step's counts, and
// a later run delivers it exactly once. The later run uses a new Runner, as a restarted worker would,
// so recovery rests on the committed obligation alone and not on in-memory state.
func TestRunOnceRecoversAFailedAuditWrite(t *testing.T) {
	store := &scriptedStore{results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {{Examined: 4, Deleted: 3, Retained: 1, Next: cursorAt(5), Done: true}},
	}}
	audit := &recordingAudit{err: errors.New("audit sink unavailable")}
	tenants := tenantList{ids: []shared.ID{"tenant-a"}}
	r := newRunner(t, tenants, store, audit, Config{Retention: time.Hour})
	if _, err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("an undelivered audit must fail the run")
	}
	pending := store.pendingFor("tenant-a")
	if len(pending) != 1 || pending[0].Entry.Metadata["deleted"] != "3" || pending[0].Entry.Metadata["examined"] != "4" || len(audit.entries) != 0 {
		t.Fatalf("pending = %+v, entries = %+v; want the committed obligation for 3 of 4 events, still undelivered", pending, audit.entries)
	}

	audit.err = nil
	restarted := newRunner(t, tenants, store, audit, Config{Retention: time.Hour})
	report, err := restarted.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("recovery run: %v", err)
	}
	if report.Deleted != 0 {
		t.Fatalf("recovery run deleted %d more events; it only had to deliver the obligation", report.Deleted)
	}
	if len(audit.entries) != 1 || audit.entries[0].Metadata["deleted"] != "3" || audit.entries[0].Metadata["idempotency_key"] != pending[0].ID {
		t.Fatalf("entries = %+v, want exactly the recovered obligation", audit.entries)
	}
	if left := store.pendingFor("tenant-a"); len(left) != 0 {
		t.Fatalf("recovered obligation still pending: %+v", left)
	}
	if _, err := restarted.RunOnce(context.Background()); err != nil || len(audit.entries) != 1 {
		t.Fatalf("a third run re-audited: entries = %d, err = %v", len(audit.entries), err)
	}
}

// TestRunOnceLeavesOtherFleetObligationsToTheReconciler: the runner delivers only retention
// obligations; another fleet action's pending intent stays for the fleet audit reconciler.
func TestRunOnceLeavesOtherFleetObligationsToTheReconciler(t *testing.T) {
	store := &scriptedStore{}
	store.commitPending("tenant-a", ports.FleetAuditIntent{ID: "privacy-1", Entry: ports.AuditEntry{
		Actor: "operator", Action: "fleet.privacy_policy", Target: "policy", At: now,
		Metadata: map[string]string{"idempotency_key": "privacy-1"},
	}})
	audit := &recordingAudit{}
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a"}}, store, audit, Config{Retention: time.Hour})
	if _, err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(audit.entries) != 0 || len(store.pendingFor("tenant-a")) != 1 {
		t.Fatalf("entries %+v pending %+v, want the foreign obligation untouched", audit.entries, store.pendingFor("tenant-a"))
	}
}

// TestRunOnceRefusesADeletionWithoutAnObligation: a store that reports deletions without the committed
// obligation would hide unaudited deletions, so the run fails with a conflict.
func TestRunOnceRefusesADeletionWithoutAnObligation(t *testing.T) {
	store := &scriptedStore{omitAudit: true, results: map[shared.ID][]ports.TelemetryBatchExpiryResult{
		"tenant-a": {{Examined: 1, Deleted: 1, Next: cursorAt(5), Done: true}},
	}}
	r := newRunner(t, tenantList{ids: []shared.ID{"tenant-a"}}, store, &recordingAudit{}, Config{Retention: time.Hour})
	if _, err := r.RunOnce(context.Background()); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("err = %v, want a conflict for a deletion without its audit obligation", err)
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
