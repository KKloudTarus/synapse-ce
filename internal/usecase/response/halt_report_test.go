package response

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/responsesaga"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

// haltStatusReadFailureStore fails the halt readback reads while leaving every other store call intact.
type haltStatusReadFailureStore struct {
	ports.ResponseAuditStore
	generationErr error
	attemptsErr   error
	actionErr     error
}

func (s haltStatusReadFailureStore) Get(ctx context.Context, id shared.ID) (Record, bool, error) {
	if s.actionErr != nil {
		return Record{}, false, s.actionErr
	}
	return s.ResponseAuditStore.Get(ctx, id)
}

func (s haltStatusReadFailureStore) CurrentHaltGeneration(ctx context.Context) (int64, error) {
	if s.generationErr != nil {
		return 0, s.generationErr
	}
	return s.ResponseAuditStore.CurrentHaltGeneration(ctx)
}

func (s haltStatusReadFailureStore) ListAttemptsByState(ctx context.Context, states ...responsesaga.SagaState) ([]responsesaga.ResponseAttempt, error) {
	if s.attemptsErr != nil {
		return nil, s.attemptsErr
	}
	return s.ResponseAuditStore.ListAttemptsByState(ctx, states...)
}

// failingHaltWriter cannot confirm the durable fence write.
type failingHaltWriter struct{ err error }

func (w failingHaltWriter) CurrentHaltGeneration(context.Context) (int64, error) { return 0, nil }

func (w failingHaltWriter) AdvanceHaltGenerationWithAudit(context.Context, int64, ports.ResponseAuditIntent) (int64, ports.ResponseAuditIntent, ports.ResponseHaltDispatch, error) {
	return 0, ports.ResponseAuditIntent{}, ports.ResponseHaltDispatch{}, w.err
}

// seedWaitingAction records an action suspended for a second human approval: nothing was dispatched.
func seedWaitingAction(t *testing.T, h *harness, id shared.ID) {
	t.Helper()
	h.admit.err = safety.ErrPendingApproval
	if _, err := h.svc.Apply(tctx(), "eng-1", act(string(id)), target(), fingerprint(), "alice"); !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatalf("seed waiting action %s: %v", id, err)
	}
	h.admit.err = nil
}

// seedCommandAwaitingVerification dispatches a simulated command whose effect has no signed
// post-condition yet, so its attempt stays in StateVerifying.
func seedCommandAwaitingVerification(t *testing.T, h *harness, id shared.ID) {
	t.Helper()
	previous := h.svc.verify
	h.svc.verify = &fakeVerifier{outcome: VerificationPending, err: errors.New("no target-bound telemetry observed yet")}
	if _, err := h.svc.Apply(tctx(), "eng-1", act(string(id)), target(), fingerprint(), "alice"); !errors.Is(err, ErrVerificationPending) {
		t.Fatalf("seed command %s awaiting verification: %v", id, err)
	}
	h.svc.verify = previous
	attempt, found, err := h.store.GetAttempt(tctx(), responseAttemptKey(act(string(id)), false))
	if err != nil || !found || attempt.State != responsesaga.StateVerifying {
		t.Fatalf("seeded attempt=%+v found=%t err=%v", attempt, found, err)
	}
}

// TestHaltReportSeparatesDurableDispatchFromPendingVerification covers a halt with commands still awaiting verification and one without, for a
// first and a repeated halt, and compares the report with the stored state each time.
func TestHaltReportSeparatesDurableDispatchFromPendingVerification(t *testing.T) {
	type want struct {
		generation int64
		halted     int
		pending    []shared.ID
		clean      bool
	}
	tests := []struct {
		name   string
		seed   func(*testing.T, *harness)
		first  want
		repeat want
	}{
		{
			name:   "waiting only",
			seed:   func(t *testing.T, h *harness) { seedWaitingAction(t, h, "waiting") },
			first:  want{generation: 1, halted: 1, clean: true},
			repeat: want{generation: 2, halted: 0, clean: true},
		},
		{
			name: "prior command awaiting verification",
			seed: func(t *testing.T, h *harness) {
				seedCommandAwaitingVerification(t, h, "prior")
				seedWaitingAction(t, h, "waiting")
			},
			first:  want{generation: 1, halted: 2, pending: []shared.ID{"prior"}},
			repeat: want{generation: 2, halted: 1, pending: []shared.ID{"prior"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.seed(t, h)
			for i, w := range []want{tc.first, tc.repeat} {
				report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch")
				if report.DispatchHalt != ports.ResponseDispatchHaltConfirmed || report.Generation != w.generation {
					t.Fatalf("request %d: dispatch=%q generation=%d, want confirmed at %d", i+1, report.DispatchHalt, report.Generation, w.generation)
				}
				if report.Halted != w.halted || report.Failures != 0 || !report.VerificationKnown {
					t.Fatalf("request %d: report=%+v", i+1, report)
				}
				if got := pendingIDs(report.PendingVerification); !equalIDs(got, w.pending) {
					t.Fatalf("request %d: pending=%v, want %v", i+1, got, w.pending)
				}
				if w.clean && err != nil {
					t.Fatalf("request %d: clean halt returned %v", i+1, err)
				}
				// The aggregate contract: pending verification is not a proven-safe halt.
				if !w.clean && !errors.Is(err, shared.ErrSaturated) {
					t.Fatalf("request %d: halt with pending verification returned %v, want saturated", i+1, err)
				}
				stored, err := h.store.CurrentHaltGeneration(tctx())
				if err != nil || stored != report.Generation {
					t.Fatalf("request %d: stored generation=%d err=%v, report says %d", i+1, stored, err, report.Generation)
				}
				waiting, found, err := h.store.Get(tctx(), "waiting")
				if err != nil || !found || waiting.State != StateCancelled {
					t.Fatalf("request %d: waiting action=%+v found=%t err=%v", i+1, waiting, found, err)
				}
			}
			if len(tc.first.pending) > 0 {
				// The halt never claims the endpoint effect succeeded: the command stays unverified.
				attempt, _, _ := h.store.GetAttempt(tctx(), responseAttemptKey(act("prior"), false))
				rec, _, _ := h.store.Get(tctx(), "prior")
				if attempt.State != responsesaga.StateVerifying || rec.Verification != VerificationPending {
					t.Fatalf("halt changed the unverified command: attempt=%s verification=%s", attempt.State, rec.Verification)
				}
				if h.audit.has("response.verified") {
					t.Fatal("halt recorded a verification it did not perform")
				}
			}
		})
	}
}

// TestEarlierUnresolvedVerificationKeepsTheAggregate compares the aggregate an existing client reads
// with the details the report adds, for a tenant whose only unresolved command predates the halt and
// sits in a direction the halt does not touch. The wrapper keeps the earlier (0, nil) result on the
// first and the repeated halt; the report and the readback still list the command.
func TestEarlierUnresolvedVerificationKeepsTheAggregate(t *testing.T) {
	h := newHarness(t)
	h.svc.verify = &fakeVerifier{outcome: VerificationUnknown}
	if _, err := h.svc.Apply(tctx(), "eng-1", act("prior"), target(), fingerprint(), "alice"); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("unverified command: %v", err)
	}
	want := ports.ResponsePendingVerification{ActionID: "prior", State: responsesaga.StateVerificationUnknown}
	generation := int64(0)
	for round := 1; round <= 2; round++ {
		// The aggregate an existing client reads.
		halted, err := h.svc.HaltResponses(tctx(), "t1", "operator", "stop")
		generation++
		if halted != 0 || err != nil {
			t.Fatalf("round %d: HaltResponses=(%d, %v), want (0, nil)", round, halted, err)
		}
		// The details the report adds, with the same aggregate.
		report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator", "stop")
		generation++
		if err != nil || !report.VerificationKnown || report.Generation != generation ||
			report.DispatchHalt != ports.ResponseDispatchHaltConfirmed || report.Halted != 0 || report.Failures != 0 ||
			len(report.PendingVerification) != 1 || report.PendingVerification[0] != want {
			t.Fatalf("round %d: report=%+v err=%v", round, report, err)
		}
		restarted, err := newService(&fakeAdmitter{}, &fakeExec{}, h.store, &fakeAudit{}, fixedClock{t: time.Unix(2000, 0)})
		if err != nil {
			t.Fatal(err)
		}
		status, err := restarted.HaltStatus(tctx(), "t1")
		if err != nil || !status.VerificationKnown || status.Generation != generation || status.DispatchHalt != report.DispatchHalt ||
			len(status.PendingVerification) != 1 || status.PendingVerification[0] != want {
			t.Fatalf("round %d: readback=%+v err=%v", round, status, err)
		}
	}
	if h.audit.has("response.halt_failed") || !h.audit.has("response.halted") {
		t.Fatalf("halt audit outcome changed: %v", h.audit.actions)
	}
	// The command itself is untouched: the halt neither retracts nor verifies it.
	attempt, _, _ := h.store.GetAttempt(tctx(), responseAttemptKey(act("prior"), false))
	if attempt.State != responsesaga.StateVerificationUnknown {
		t.Fatalf("halt changed the earlier command: %s", attempt.State)
	}
}

// TestHaltStatusSurvivesRestart reads the stored state through a service built fresh over the same
// store, standing in for a process restart.
func TestHaltStatusSurvivesRestart(t *testing.T) {
	h := newHarness(t)
	before, err := h.svc.HaltStatus(context.Background(), "t1")
	if err != nil || before.DispatchHalt != ports.ResponseDispatchHaltAbsent || before.Generation != 0 || !before.VerificationKnown || len(before.PendingVerification) != 0 {
		t.Fatalf("status before any halt=%+v err=%v", before, err)
	}
	seedCommandAwaitingVerification(t, h, "prior")
	if _, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch"); !errors.Is(err, shared.ErrSaturated) {
		t.Fatalf("halt err=%v", err)
	}
	restarted, err := newService(&fakeAdmitter{}, &fakeExec{}, h.store, &fakeAudit{}, fixedClock{t: time.Unix(2000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	status, err := restarted.HaltStatus(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	if status.DispatchHalt != ports.ResponseDispatchHaltConfirmed || status.Generation != 1 || !status.VerificationKnown {
		t.Fatalf("restarted status=%+v", status)
	}
	if got := pendingIDs(status.PendingVerification); !equalIDs(got, []shared.ID{"prior"}) || status.PendingVerification[0].State != responsesaga.StateVerifying {
		t.Fatalf("restarted pending=%+v", status.PendingVerification)
	}
	// A tenant with no halt reads absent, not the other tenant's fence.
	other, err := restarted.HaltStatus(context.Background(), "t2")
	if err != nil || other.DispatchHalt != ports.ResponseDispatchHaltAbsent || len(other.PendingVerification) != 0 {
		t.Fatalf("other tenant status=%+v err=%v", other, err)
	}
}

type interleavedHaltStore struct {
	ports.ResponseAuditStore
	beforeList func()
}

func (s interleavedHaltStore) ListAttemptsByState(ctx context.Context, states ...responsesaga.SagaState) ([]responsesaga.ResponseAttempt, error) {
	s.beforeList()
	return s.ResponseAuditStore.ListAttemptsByState(ctx, states...)
}

func TestHaltStatusRetriesWhenGenerationAdvancesDuringRead(t *testing.T) {
	for _, reversal := range []bool{false, true} {
		state := responsesaga.StateExecuting
		if reversal {
			state = responsesaga.StateRollingBack
		}
		t.Run(string(state), func(t *testing.T) {
			h := newHarness(t)
			seedAttemptState(t, h, state, reversal)
			h.svc.store = interleavedHaltStore{h.store, sync.OnceFunc(func() {
				if _, _, _, err := h.svc.advanceHaltGeneration(tctx(), "t1", "operator", "stop"); err != nil {
					t.Fatal(err)
				}
			})}
			status, err := h.svc.HaltStatus(tctx(), "t1")
			want := []ports.ResponsePendingVerification{{ActionID: "a1", Reversal: reversal, State: state}}
			if err != nil || status.DispatchHalt != ports.ResponseDispatchHaltConfirmed || status.Generation != 1 ||
				!status.VerificationKnown || !equalPending(status.PendingVerification, want) {
				t.Fatalf("status=%+v err=%v", status, err)
			}
		})
	}
}

func TestHaltStatusRejectsRepeatedGenerationChanges(t *testing.T) {
	h := newHarness(t)
	h.svc.store = interleavedHaltStore{h.store, func() {
		if _, _, _, err := h.svc.advanceHaltGeneration(tctx(), "t1", "operator", "stop"); err != nil {
			t.Fatal(err)
		}
	}}
	status, err := h.svc.HaltStatus(tctx(), "t1")
	if !errors.Is(err, shared.ErrSaturated) || status.DispatchHalt != ports.ResponseDispatchHaltUnknown ||
		status.VerificationKnown || len(status.PendingVerification) != 0 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestHaltReportDropsReconciledFailuresFromPending(t *testing.T) {
	for _, tc := range []struct {
		from, to responsesaga.SagaState
		reversal bool
	}{
		{responsesaga.StateOutcomeUnknown, responsesaga.StateCommandFailed, false},
		{responsesaga.StateRollbackUnknown, responsesaga.StateRollbackFailed, true},
	} {
		t.Run(string(tc.to), func(t *testing.T) {
			h := newHarness(t)
			attempt := seedAttemptState(t, h, tc.from, tc.reversal)
			reads := 0
			h.svc.store = interleavedHaltStore{h.store, func() {
				reads++
				if reads == 2 {
					if _, err := h.svc.transitionAttempt(tctx(), attempt, tc.from, tc.to); err != nil {
						t.Fatal(err)
					}
				}
			}}
			report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator", "stop")
			if !errors.Is(err, shared.ErrSaturated) || report.Halted != 1 || report.Failures != 1 ||
				!report.VerificationKnown || len(report.PendingVerification) != 0 {
				t.Fatalf("report=%+v err=%v", report, err)
			}
			status, err := h.svc.HaltStatus(tctx(), "t1")
			if err != nil || !status.VerificationKnown || !equalPending(report.PendingVerification, status.PendingVerification) {
				t.Fatalf("status=%+v err=%v", status, err)
			}
		})
	}
}

// TestHaltStatusUnavailableReadAssertsNothing: a failed read reports unknown, never confirmed or absent.
func TestHaltStatusUnavailableReadAssertsNothing(t *testing.T) {
	unavailable := errors.New("database unavailable")
	tests := []struct {
		name              string
		store             func(ports.ResponseAuditStore) ports.ResponseAuditStore
		wantDispatch      ports.ResponseDispatchHaltState
		wantVerifyKnown   bool
		wantPendingLength int
	}{
		{
			name: "generation read fails",
			store: func(s ports.ResponseAuditStore) ports.ResponseAuditStore {
				return haltStatusReadFailureStore{ResponseAuditStore: s, generationErr: unavailable}
			},
			wantDispatch: ports.ResponseDispatchHaltUnknown,
		},
		{
			name: "generation recheck fails",
			store: func(s ports.ResponseAuditStore) ports.ResponseAuditStore {
				store := &haltStatusReadFailureStore{ResponseAuditStore: s}
				return interleavedHaltStore{store, func() { store.generationErr = unavailable }}
			},
			wantDispatch: ports.ResponseDispatchHaltUnknown,
		},
		{
			name: "attempt journal read fails",
			store: func(s ports.ResponseAuditStore) ports.ResponseAuditStore {
				return haltStatusReadFailureStore{ResponseAuditStore: s, attemptsErr: unavailable}
			},
			wantDispatch: ports.ResponseDispatchHaltConfirmed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			seedCommandAwaitingVerification(t, h, "prior")
			_, _ = h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch")
			h.svc.store = tc.store(h.store)
			status, err := h.svc.HaltStatus(context.Background(), "t1")
			if !errors.Is(err, unavailable) {
				t.Fatalf("err=%v, want the read failure", err)
			}
			if status.DispatchHalt != tc.wantDispatch || status.VerificationKnown != tc.wantVerifyKnown || len(status.PendingVerification) != tc.wantPendingLength {
				t.Fatalf("status=%+v", status)
			}
		})
	}
}

// TestHaltReportUnconfirmedFenceIsUnknown: when the fence write cannot be confirmed the report says
// unknown rather than absent, and nothing downstream runs.
func TestHaltReportUnconfirmedFenceIsUnknown(t *testing.T) {
	h := newHarness(t)
	seedWaitingAction(t, h, "waiting")
	if err := h.svc.SetHaltWriter(failingHaltWriter{err: errors.New("connection reset after commit")}); err != nil {
		t.Fatal(err)
	}
	report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch")
	if err == nil || report.DispatchHalt != ports.ResponseDispatchHaltUnknown || report.VerificationKnown {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if rec, _, _ := h.store.Get(tctx(), "waiting"); rec.State != StatePending {
		t.Fatalf("waiting action changed without a confirmed fence: %s", rec.State)
	}
}

// TestHaltReportRefusedRequestAssertsNothing: a request refused before any storage access reports
// unknown, because it read nothing that could show the fence present or absent.
func TestHaltReportRefusedRequestAssertsNothing(t *testing.T) {
	h := newHarness(t)
	report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", " ")
	if !errors.Is(err, shared.ErrValidation) || report.DispatchHalt != ports.ResponseDispatchHaltUnknown {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if generation, _ := h.store.CurrentHaltGeneration(tctx()); generation != 0 {
		t.Fatalf("refused request advanced the fence to %d", generation)
	}
}

// TestHaltReportJournalReadFailureKeepsConfirmedFence: the fence is durable before the journal is read,
// so a later read failure keeps it confirmed and marks the pending list as possibly incomplete.
func TestHaltReportJournalReadFailureKeepsConfirmedFence(t *testing.T) {
	h := newHarness(t)
	seedCommandAwaitingVerification(t, h, "prior")
	h.svc.store = haltStatusReadFailureStore{ResponseAuditStore: h.store, attemptsErr: errors.New("journal unavailable")}
	report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch")
	if !errors.Is(err, shared.ErrSaturated) {
		t.Fatalf("err=%v, want saturated", err)
	}
	if report.DispatchHalt != ports.ResponseDispatchHaltConfirmed || report.Generation != 1 || report.VerificationKnown || report.Failures == 0 {
		t.Fatalf("report=%+v", report)
	}
}

func TestHaltReportCountsExecutorAndJournalFailures(t *testing.T) {
	h := newHarness(t)
	h.exec.haltErr = errors.New("remote fence unavailable")
	h.svc.store = haltStatusReadFailureStore{ResponseAuditStore: h.store, attemptsErr: errors.New("journal unavailable")}
	report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator", "stop")
	if !errors.Is(err, shared.ErrSaturated) || report.DispatchHalt != ports.ResponseDispatchHaltConfirmed ||
		report.VerificationKnown || report.Failures != 2 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
}

func TestHaltReportPreservesJournalWhenActionReadFails(t *testing.T) {
	h := newHarness(t)
	seedCommandAwaitingVerification(t, h, "prior")
	h.svc.store = haltStatusReadFailureStore{ResponseAuditStore: h.store, actionErr: errors.New("projection unavailable")}
	report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator", "stop")
	want := ports.ResponsePendingVerification{ActionID: "prior", State: responsesaga.StateVerifying}
	if !errors.Is(err, shared.ErrSaturated) || report.Failures != 1 || !report.VerificationKnown ||
		len(report.PendingVerification) != 1 || report.PendingVerification[0] != want {
		t.Fatalf("report=%+v err=%v", report, err)
	}
}

// TestHaltReportFailureStaysSeparateFromPending: an outright failure is counted as a failure, and the
// command awaiting verification is still listed beside it.
func TestHaltReportFailureStaysSeparateFromPending(t *testing.T) {
	h := newHarness(t)
	seedCommandAwaitingVerification(t, h, "prior")
	h.exec.haltErr = errors.New("remote fence unavailable")
	report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch")
	if !errors.Is(err, shared.ErrSaturated) {
		t.Fatalf("err=%v", err)
	}
	if report.DispatchHalt != ports.ResponseDispatchHaltConfirmed || report.Failures != 1 || !equalIDs(pendingIDs(report.PendingVerification), []shared.ID{"prior"}) {
		t.Fatalf("report=%+v", report)
	}
}

// TestConcurrentHaltReportsAreConsistent: concurrent halts each confirm a distinct generation and each
// see the same command awaiting verification.
func TestConcurrentHaltReportsAreConsistent(t *testing.T) {
	h := newHarness(t)
	seedCommandAwaitingVerification(t, h, "prior")
	const workers = 8
	reports := make([]ports.ResponseHaltReport, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			reports[i], errs[i] = h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch")
		}(i)
	}
	wg.Wait()
	seen := map[int64]bool{}
	for i, report := range reports {
		if !errors.Is(errs[i], shared.ErrSaturated) || report.DispatchHalt != ports.ResponseDispatchHaltConfirmed || report.Failures != 0 {
			t.Fatalf("worker %d: report=%+v err=%v", i, report, errs[i])
		}
		if !equalIDs(pendingIDs(report.PendingVerification), []shared.ID{"prior"}) {
			t.Fatalf("worker %d: pending=%+v", i, report.PendingVerification)
		}
		if seen[report.Generation] {
			t.Fatalf("generation %d confirmed twice", report.Generation)
		}
		seen[report.Generation] = true
	}
	stored, err := h.store.CurrentHaltGeneration(tctx())
	if err != nil || stored != workers {
		t.Fatalf("stored generation=%d err=%v, want %d", stored, err, workers)
	}
}

// TestHaltReportInFlightExecutionIsPendingVerification: a command interrupted mid-dispatch may have
// taken effect, so it is listed as awaiting verification (OutcomeUnknown), not as a dispatch failure.
func TestHaltReportInFlightExecutionIsPendingVerification(t *testing.T) {
	h := newHarness(t)
	exec := &blockingExec{started: make(chan struct{}), release: make(chan struct{})}
	svc, err := newService(h.admit, exec, h.store, h.audit, fixedClock{t: time.Unix(1000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	applyDone := make(chan error, 1)
	go func() {
		_, err := svc.Apply(tctx(), "eng-1", act("a1"), target(), fingerprint(), "alice")
		applyDone <- err
	}()
	<-exec.started
	report, err := svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch")
	if !errors.Is(err, shared.ErrSaturated) {
		t.Fatalf("err=%v, want saturated", err)
	}
	if applyErr := <-applyDone; applyErr == nil {
		t.Fatal("interrupted apply reported success")
	}
	if report.DispatchHalt != ports.ResponseDispatchHaltConfirmed || report.Failures != 0 || len(report.PendingVerification) != 1 {
		t.Fatalf("report=%+v", report)
	}
	if p := report.PendingVerification[0]; p.ActionID != "a1" || p.Reversal || p.State != responsesaga.StateOutcomeUnknown {
		t.Fatalf("pending=%+v", p)
	}
}

// journalWriteFailureStore fails every attempt-journal write while reads keep working.
type journalWriteFailureStore struct {
	ports.ResponseAuditStore
	err error
}

func (s journalWriteFailureStore) TransitionAttemptWithAudit(context.Context, responsesaga.ResponseAttempt, responsesaga.SagaState, ports.ResponseAuditIntent) (responsesaga.ResponseAttempt, bool, ports.ResponseAuditIntent, error) {
	return responsesaga.ResponseAttempt{}, false, ports.ResponseAuditIntent{}, s.err
}

// TestHaltReportJournalWriteFailureKeepsConfirmedFence is the tier-0 invariant: once the fence is
// stored, a later journal write failure is reported as a failure and never erases the confirmed state.
// The record the halt could not journal stays uncertain in the report and in the readback through a
// service rebuilt over the same store: an interrupted dispatch is listed as pending, and an issued
// attempt leaves verification unknown.
func TestHaltReportJournalWriteFailureKeepsConfirmedFence(t *testing.T) {
	tests := []struct {
		name        string
		state       responsesaga.SagaState
		wantKnown   bool
		wantPending []ports.ResponsePendingVerification
	}{
		{name: "issued", state: responsesaga.StateIssued},
		{
			name: "interrupted", state: responsesaga.StateExecuting, wantKnown: true,
			wantPending: []ports.ResponsePendingVerification{{ActionID: "a1", State: responsesaga.StateExecuting}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			seedAttemptState(t, h, tc.state, false)
			h.svc.store = journalWriteFailureStore{ResponseAuditStore: h.store, err: errors.New("journal write rejected")}
			report, err := h.svc.HaltResponsesReport(tctx(), "t1", "operator@example.test", "kill switch")
			if !errors.Is(err, shared.ErrSaturated) {
				t.Fatalf("err=%v, want saturated", err)
			}
			if report.DispatchHalt != ports.ResponseDispatchHaltConfirmed || report.Generation != 1 || report.Failures == 0 {
				t.Fatalf("report=%+v", report)
			}
			if report.VerificationKnown != tc.wantKnown || !equalPending(report.PendingVerification, tc.wantPending) {
				t.Fatalf("report known=%t pending=%+v, want known=%t pending=%+v", report.VerificationKnown, report.PendingVerification, tc.wantKnown, tc.wantPending)
			}
			attempt, _, _ := h.store.GetAttempt(tctx(), responseAttemptKey(act("a1"), false))
			if attempt.State != tc.state {
				t.Fatalf("attempt moved despite the failed write: %s", attempt.State)
			}
			restarted, err := newService(&fakeAdmitter{}, &fakeExec{}, h.store, &fakeAudit{}, fixedClock{t: time.Unix(2000, 0)})
			if err != nil {
				t.Fatal(err)
			}
			status, err := restarted.HaltStatus(context.Background(), "t1")
			if err != nil || status.DispatchHalt != ports.ResponseDispatchHaltConfirmed || status.Generation != 1 {
				t.Fatalf("readback=%+v err=%v", status, err)
			}
			if status.VerificationKnown != tc.wantKnown || !equalPending(status.PendingVerification, tc.wantPending) {
				t.Fatalf("readback known=%t pending=%+v, want known=%t pending=%+v", status.VerificationKnown, status.PendingVerification, tc.wantKnown, tc.wantPending)
			}
		})
	}
}

// TestHaltStatusClassifiesRollbackRequestedByDirection: an apply attempt in RollbackRequested has a live,
// unreconciled effect and is pending; a reversal attempt in RollbackRequested has dispatched nothing.
func TestHaltStatusClassifiesRollbackRequestedByDirection(t *testing.T) {
	tests := []struct {
		name        string
		state       responsesaga.SagaState
		reversal    bool
		wantPending bool
	}{
		{name: "apply awaiting rollback", state: responsesaga.StateRollbackRequested, wantPending: true},
		{name: "reversal not started", state: responsesaga.StateRollbackRequested, reversal: true},
		{name: "reversal outcome unknown", state: responsesaga.StateRollbackUnknown, reversal: true, wantPending: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			seedAttemptState(t, h, tc.state, tc.reversal)
			status, err := h.svc.HaltStatus(context.Background(), "t1")
			if err != nil {
				t.Fatal(err)
			}
			if !tc.wantPending {
				if len(status.PendingVerification) != 0 {
					t.Fatalf("pending=%+v, want none", status.PendingVerification)
				}
				return
			}
			want := ports.ResponsePendingVerification{ActionID: "a1", Reversal: tc.reversal, State: tc.state}
			if len(status.PendingVerification) != 1 || status.PendingVerification[0] != want {
				t.Fatalf("pending=%+v, want %+v", status.PendingVerification, want)
			}
		})
	}
}

func pendingIDs(pending []ports.ResponsePendingVerification) []shared.ID {
	out := make([]shared.ID, 0, len(pending))
	for _, p := range pending {
		out = append(out, p.ActionID)
	}
	return out
}

func equalIDs(a, b []shared.ID) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalPending(a, b []ports.ResponsePendingVerification) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
