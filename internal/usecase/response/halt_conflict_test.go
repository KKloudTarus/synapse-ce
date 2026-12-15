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
// action cancelled with no execution attempt, and stays a conflict when it is repeated. A failed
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
		if !strings.Contains(err.Error(), "no rollback attempt was journaled") || strings.Contains(err.Error(), "cancelled") {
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
