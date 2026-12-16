package response

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/responsesaga"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

// haltCancelStore fails or skips only the cancellation write that settles a halt-fenced apply, so a
// test can separate a confirmed halt conflict from a storage failure or an unexpected stored state.
type haltCancelStore struct {
	*memory.ResponseStore
	cancelErr  error
	skipCancel bool
}

func (s *haltCancelStore) Transition(ctx context.Context, r Record, from State) (bool, error) {
	if r.State == StateCancelled && from == StatePending {
		if s.cancelErr != nil {
			return false, s.cancelErr
		}
		if s.skipCancel {
			return false, nil
		}
	}
	return s.ResponseStore.Transition(ctx, r, from)
}

// An approval that reaches dispatch after a persisted halt is a conflict that names the halt, leaves the
// action cancelled with no execution attempt in the journal, and stays a conflict when it is repeated. A failed
// cancellation write or a stored state other than cancelled is never reported as that confirmed conflict.
func TestApprovalBlockedByPersistedHalt(t *testing.T) {
	errStorage := errors.New("response store unavailable")
	for _, tc := range []struct {
		name         string
		store        func(*memory.ResponseStore) *haltCancelStore
		wantConflict bool
		wantState    State
		wantErr      error
	}{
		{
			name:         "confirmed halt conflict",
			store:        func(m *memory.ResponseStore) *haltCancelStore { return &haltCancelStore{ResponseStore: m} },
			wantConflict: true,
			wantState:    StateCancelled,
			wantErr:      responsesaga.ErrHaltLatched,
		},
		{
			name: "cancellation write fails",
			store: func(m *memory.ResponseStore) *haltCancelStore {
				return &haltCancelStore{ResponseStore: m, cancelErr: errStorage}
			},
			wantState: StatePending,
			wantErr:   errStorage,
		},
		{
			name: "stored state is not cancelled",
			store: func(m *memory.ResponseStore) *haltCancelStore {
				return &haltCancelStore{ResponseStore: m, skipCancel: true}
			},
			wantState: StatePending,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem := memory.NewResponseStore()
			store := tc.store(mem)
			admit, exec, audit := &fakeAdmitter{}, &fakeExec{}, &fakeAudit{}
			svc, err := newService(admit, exec, store, audit, fixedClock{t: time.Unix(1000, 0)})
			if err != nil {
				t.Fatal(err)
			}
			svc.receipts = &fakeReceiptValidator{}
			if _, err := svc.HaltResponses(tctx(), "t1", "operator@example.test", "kill switch"); err != nil {
				t.Fatalf("halt: %v", err)
			}
			// The action was submitted after the halt and waits for a second human.
			pending, proposal := pendingApprovalRecord(act("a1"), "alice")
			if err := mem.Put(tctx(), pending); err != nil {
				t.Fatal(err)
			}
			svc.SetApprovalDecider(&fakeApprovalDecider{proposal: proposal, decision: agent.ApprovalDecision{ActionID: pending.ID, State: agent.ApprovalPending}})
			admit.decidedBy = "bob"

			rec, err := svc.Decide(tctx(), pending.ID, "bob", true, "scope confirmed")
			if got := errors.Is(err, shared.ErrConflict); got != tc.wantConflict {
				t.Fatalf("Decide() conflict=%v, want %v (err=%v)", got, tc.wantConflict, err)
			}
			if err == nil {
				t.Fatal("an approval blocked by a halt must not succeed")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("Decide() error = %v, want %v", err, tc.wantErr)
			}
			if !tc.wantConflict && errors.Is(err, responsesaga.ErrHaltLatched) {
				t.Fatalf("an unconfirmed cancellation must not carry the halt conflict: %v", err)
			}
			if tc.wantConflict && (rec.ID != pending.ID || rec.State != StateCancelled) {
				t.Fatalf("conflict record = %+v, want the cancelled action", rec)
			}
			if tc.wantConflict && !strings.Contains(err.Error(), "no execution attempt is journaled") {
				t.Fatalf("Decide() error = %q, want the journal-backed cancellation", err)
			}
			if exec.count() != 0 {
				t.Fatalf("halt-blocked approval executed %d times", exec.count())
			}
			stored, found, err := mem.Get(tctx(), pending.ID)
			if err != nil || !found || stored.State != tc.wantState {
				t.Fatalf("stored action = %+v found=%v err=%v, want state %s", stored, found, err, tc.wantState)
			}
			if _, found, err := mem.GetAttempt(tctx(), responseAttemptKey(pending.Action, false)); err != nil || found {
				t.Fatalf("halt-blocked approval journaled an attempt: found=%v err=%v", found, err)
			}
			if !tc.wantConflict {
				return
			}
			// The repeated request finds the cancelled action and stays a conflict with no execution.
			if _, err := svc.Decide(tctx(), pending.ID, "bob", true, "scope confirmed"); !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("repeated approval error = %v, want a conflict", err)
			}
			if exec.count() != 0 {
				t.Fatal("a repeated halt-blocked approval executed")
			}
		})
	}
}

// A reversal approved after a persisted halt is a conflict that names the halt, journals no rollback
// attempt and leaves the action applied.
func TestReversalBlockedByPersistedHalt(t *testing.T) {
	h := newHarness(t)
	h.svc.verify = &fakeVerifier{outcome: VerificationSucceeded}
	if _, err := h.svc.Apply(tctx(), "eng-1", act("a1"), target(), fingerprint(), "alice"); err != nil {
		t.Fatal(err)
	}
	runs := h.exec.count()
	if _, err := h.svc.HaltResponses(tctx(), "t1", "operator@example.test", "kill switch"); err != nil {
		t.Fatalf("halt: %v", err)
	}
	_, err := h.svc.Revert(tctx(), "a1", target(), fingerprint(), "alice")
	if !errors.Is(err, shared.ErrConflict) || !errors.Is(err, responsesaga.ErrHaltLatched) {
		t.Fatalf("Revert() error = %v, want a halt conflict", err)
	}
	if h.exec.count() != runs {
		t.Fatal("a halt-blocked reversal executed")
	}
	rec, found, err := h.store.Get(tctx(), "a1")
	if err != nil || !found || rec.State != StateApplied {
		t.Fatalf("stored action = %+v found=%v err=%v, want applied", rec, found, err)
	}
}

// Approving a pending reversal through Decide after a persisted halt is a conflict that names the halt,
// distinct from a blocked apply approval: no rollback attempt is journaled, the action stays applied and
// is never cancelled, and repeating the approval stays the same conflict.
func TestReversalDecisionBlockedByPersistedHalt(t *testing.T) {
	h := newHarness(t)
	h.svc.verify = &fakeVerifier{outcome: VerificationSucceeded}
	authorizationTarget := engagement.Target{Kind: engagement.TargetDomain, Value: "host-1"}
	applied, err := h.svc.Apply(tctx(), "eng-1", act("a1"), authorizationTarget, fingerprint(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	h.admit.err = safety.ErrPendingApproval
	if _, err := h.svc.Revert(tctx(), applied.ID, authorizationTarget, fingerprint(), "carol"); !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatalf("Revert() error = %v, want pending approval", err)
	}
	reversalID := shared.ID("revert:" + applied.ID.String())
	proposal := agent.ProposedAction{
		ID: reversalID, SessionID: shared.ID("response:" + applied.ID.String()), EngagementID: applied.EngagementID,
		Tool: "response." + string(applied.Action.Reversal.Kind), Action: "response." + string(applied.Action.Reversal.Kind),
		Target: authorizationTarget, Argv: applied.Action.Reversal.Argv, Risk: agent.RiskIntrusive,
		Rationale: "reverse response: " + applied.Action.Reversal.Description, ProposedAt: time.Unix(1000, 0),
	}
	approvals := &fakeApprovalDecider{proposal: proposal, decision: agent.ApprovalDecision{ActionID: reversalID, State: agent.ApprovalPending}}
	h.svc.SetApprovalDecider(approvals)
	h.admit.err = nil
	h.admit.decidedBy = "bob"
	runs := h.exec.count()
	if _, err := h.svc.HaltResponses(tctx(), "t1", "operator@example.test", "kill switch"); err != nil {
		t.Fatalf("halt: %v", err)
	}

	for attempt := 1; attempt <= 2; attempt++ {
		_, err := h.svc.Decide(tctx(), applied.ID, "bob", true, "rollback checked")
		if !errors.Is(err, shared.ErrConflict) || !errors.Is(err, responsesaga.ErrHaltLatched) {
			t.Fatalf("approval %d: Decide() error = %v, want a halt conflict", attempt, err)
		}
		if !strings.Contains(err.Error(), "no rollback attempt is journaled") || strings.Contains(err.Error(), "cancelled") {
			t.Fatalf("approval %d: Decide() error = %q, want the reversal outcome, not a cancellation", attempt, err)
		}
		if h.exec.count() != runs {
			t.Fatalf("approval %d: a halt-blocked reversal executed", attempt)
		}
		rec, found, err := h.store.Get(tctx(), applied.ID)
		if err != nil || !found || rec.State != StateApplied {
			t.Fatalf("approval %d: stored action = %+v found=%v err=%v, want applied", attempt, rec, found, err)
		}
		if _, found, err := h.store.GetAttempt(tctx(), responseAttemptKey(applied.Action, true)); err != nil || found {
			t.Fatalf("approval %d: halt-blocked reversal journaled a rollback attempt: found=%v err=%v", attempt, found, err)
		}
	}
	if approvals.decision.ActionID != reversalID || approvals.decision.State != agent.ApprovalApproved {
		t.Fatalf("reversal approval = %+v, want the reversal recorded as approved", approvals.decision)
	}
}

// overlapStore reproduces an overlapping request: just before the delayed request's own journal insert,
// the same action is journaled through the memory store and the halt runs. The delayed insert then meets
// the fence while the journal already holds the other request's attempt.
type overlapStore struct {
	*memory.ResponseStore
	reversal bool
	before   func(context.Context, responsesaga.ResponseAttempt)
	fired    bool
}

func (s *overlapStore) StartAttempt(ctx context.Context, a responsesaga.ResponseAttempt) (responsesaga.ResponseAttempt, bool, error) {
	if !s.fired && s.before != nil && a.IsReversal == s.reversal {
		s.fired = true
		s.before(ctx, a)
	}
	return s.ResponseStore.StartAttempt(ctx, a)
}

// overlapState is what the journal and the action held once the overlapping request and the halt ran.
type overlapState struct {
	attempt responsesaga.SagaState
	record  State
}

// journalAndHalt journals a and then halts, recording the attempt and action state the halt left.
func journalAndHalt(t *testing.T, mem *memory.ResponseStore, svc *Service, got *overlapState) func(context.Context, responsesaga.ResponseAttempt) {
	return func(ctx context.Context, a responsesaga.ResponseAttempt) {
		if _, _, err := mem.StartAttempt(ctx, a); err != nil {
			t.Errorf("overlapping request journal insert: %v", err)
			return
		}
		if _, err := svc.HaltResponses(ctx, "t1", "operator@example.test", "kill switch"); err != nil {
			t.Errorf("halt: %v", err)
			return
		}
		stored, found, err := mem.GetAttempt(ctx, a.IdempotencyKey)
		if err != nil || !found {
			t.Errorf("overlapping attempt after halt: found=%v err=%v", found, err)
			return
		}
		rec, found, err := mem.Get(ctx, a.ActionID)
		if err != nil || !found {
			t.Errorf("action after halt: found=%v err=%v", found, err)
			return
		}
		got.attempt, got.record = stored.State, rec.State
	}
}

// A delayed apply that meets the fence after an overlapping request journaled the same action must not
// claim there was no execution attempt. The conflict names the journaled attempt, and neither that
// attempt nor the stored action is rewritten by the delayed request.
func TestOverlappingApprovalBlockedByHaltKeepsJournaledAttempt(t *testing.T) {
	mem := memory.NewResponseStore()
	store := &overlapStore{ResponseStore: mem}
	admit, exec, audit := &fakeAdmitter{}, &fakeExec{}, &fakeAudit{}
	svc, err := newService(admit, exec, store, audit, fixedClock{t: time.Unix(1000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	svc.receipts = &fakeReceiptValidator{}
	var after overlapState
	store.before = journalAndHalt(t, mem, svc, &after)

	_, err = svc.Apply(tctx(), "eng-1", act("a1"), target(), fingerprint(), "alice")
	if !store.fired {
		t.Fatal("the overlapping request never ran")
	}
	if !errors.Is(err, shared.ErrConflict) || !haltFencedDispatch(err) {
		t.Fatalf("Apply() error = %v, want a halt conflict", err)
	}
	msg := err.Error()
	if strings.Contains(msg, "no execution attempt") {
		t.Fatalf("Apply() error = %q claims no attempt while the journal holds one", msg)
	}
	if !strings.Contains(msg, "this request did not dispatch") || !strings.Contains(msg, "already holds an execution attempt") ||
		!strings.Contains(msg, string(after.attempt)) {
		t.Fatalf("Apply() error = %q, want the blocked request's outcome and the journaled attempt state %s", msg, after.attempt)
	}
	if exec.count() != 0 {
		t.Fatalf("halt-blocked overlapping approval executed %d times", exec.count())
	}
	stored, found, err := mem.GetAttempt(tctx(), responseAttemptKey(act("a1"), false))
	if err != nil || !found || stored.State != after.attempt {
		t.Fatalf("journaled attempt = %+v found=%v err=%v, want state %s unchanged", stored, found, err, after.attempt)
	}
	rec, found, err := mem.Get(tctx(), "a1")
	if err != nil || !found || rec.State != after.record {
		t.Fatalf("stored action = %+v found=%v err=%v, want state %s unchanged", rec, found, err, after.record)
	}
}

// The same overlap on a reversal: the conflict names the rollback attempt the journal already holds and
// never says that none was journaled, and the delayed request rewrites neither the attempt nor the action.
func TestOverlappingReversalBlockedByHaltKeepsJournaledAttempt(t *testing.T) {
	mem := memory.NewResponseStore()
	store := &overlapStore{ResponseStore: mem, reversal: true}
	admit, exec, audit := &fakeAdmitter{}, &fakeExec{}, &fakeAudit{}
	svc, err := newService(admit, exec, store, audit, fixedClock{t: time.Unix(1000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	svc.receipts = &fakeReceiptValidator{}
	svc.verify = &fakeVerifier{outcome: VerificationSucceeded}
	if _, err := svc.Apply(tctx(), "eng-1", act("a1"), target(), fingerprint(), "alice"); err != nil {
		t.Fatal(err)
	}
	runs := exec.count()
	var after overlapState
	store.before = journalAndHalt(t, mem, svc, &after)

	_, err = svc.Revert(tctx(), "a1", target(), fingerprint(), "alice")
	if !store.fired {
		t.Fatal("the overlapping reversal never ran")
	}
	if !errors.Is(err, shared.ErrConflict) || !haltFencedDispatch(err) {
		t.Fatalf("Revert() error = %v, want a halt conflict", err)
	}
	msg := err.Error()
	if strings.Contains(msg, "no rollback attempt") {
		t.Fatalf("Revert() error = %q claims no rollback attempt while the journal holds one", msg)
	}
	if !strings.Contains(msg, "this request did not dispatch reversal") || !strings.Contains(msg, "already holds a rollback attempt") ||
		!strings.Contains(msg, string(after.attempt)) {
		t.Fatalf("Revert() error = %q, want the blocked request's outcome and the rollback attempt state %s", msg, after.attempt)
	}
	if exec.count() != runs {
		t.Fatal("a halt-blocked overlapping reversal executed")
	}
	stored, found, err := mem.GetAttempt(tctx(), responseAttemptKey(act("a1"), true))
	if err != nil || !found || stored.State != after.attempt {
		t.Fatalf("rollback attempt = %+v found=%v err=%v, want state %s unchanged", stored, found, err, after.attempt)
	}
	rec, found, err := mem.Get(tctx(), "a1")
	if err != nil || !found || rec.State != after.record {
		t.Fatalf("stored action = %+v found=%v err=%v, want state %s unchanged", rec, found, err, after.record)
	}
}
