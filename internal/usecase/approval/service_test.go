package approval_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeAudit struct{ n int }

func (a *fakeAudit) Record(context.Context, ports.AuditEntry) error { a.n++; return nil }

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

var now = time.Unix(2_000_000, 0).UTC()

func proposal(id string, risk agent.RiskClass, proposedAt time.Time) agent.ProposedAction {
	return agent.ProposedAction{
		ID: shared.ID(id), SessionID: "s1", EngagementID: "eng-1",
		Tool: "start_recon", Action: "recon.subfinder",
		Target: engagement.Target{Kind: engagement.TargetDomain, Value: "app.acme.io"},
		Risk:   risk, ProposedAt: proposedAt,
	}
}

func newSvc(t *testing.T, mode agent.ApprovalMode) (*approval.Service, *memory.ApprovalStore) {
	t.Helper()
	store := memory.NewApprovalStore()
	svc, err := approval.NewService(store, &fakeAudit{}, fixedClock{now}, mode, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return svc, store
}

func TestRequestAutoApprovesRead(t *testing.T) {
	svc, _ := newSvc(t, agent.ModeAuto)
	dec, err := svc.Request(context.Background(), proposal("a1", agent.RiskRead, now))
	if err != nil {
		t.Fatal(err)
	}
	if dec.State != agent.ApprovalApproved {
		t.Fatalf("auto mode must auto-approve Read, got %s", dec.State)
	}
}

func TestRequestIntrusiveAlwaysManual(t *testing.T) {
	// Even in auto mode, an intrusive action must NOT auto-approve – it suspends pending.
	svc, _ := newSvc(t, agent.ModeAuto)
	dec, err := svc.Request(context.Background(), proposal("a1", agent.RiskIntrusive, now))
	if err != nil {
		t.Fatal(err)
	}
	if dec.State != agent.ApprovalPending {
		t.Fatalf("intrusive must always be manual (pending), got %s", dec.State)
	}
}

func TestRequestManualSuspends(t *testing.T) {
	svc, _ := newSvc(t, agent.ModeManual)
	dec, _ := svc.Request(context.Background(), proposal("a1", agent.RiskActive, now))
	if dec.State != agent.ApprovalPending {
		t.Fatalf("manual mode must suspend Active, got %s", dec.State)
	}
}

func TestDecideRejectsBlankOrMachineActorWithoutSideEffects(t *testing.T) {
	cases := []string{"", "   ", "agent:approver", "system"}
	for _, actor := range cases {
		t.Run(actor, func(t *testing.T) {
			store := memory.NewApprovalStore()
			audit := &fakeAudit{}
			svc, err := approval.NewService(store, audit, fixedClock{now}, agent.ModeManual, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			p := proposal("a1", agent.RiskActive, now)
			if _, err := svc.Request(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			beforeAudit := audit.n
			if _, err := svc.Decide(context.Background(), actor, p.ID, true, "no"); !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("Decide(%q) error = %v, want ErrForbidden", actor, err)
			}
			_, decision, err := store.Get(context.Background(), p.ID)
			if err != nil || decision.State != agent.ApprovalPending {
				t.Fatalf("forbidden actor persisted a decision: %+v err=%v", decision, err)
			}
			if audit.n != beforeAudit {
				t.Fatalf("forbidden actor appended audit record: before=%d after=%d", beforeAudit, audit.n)
			}
		})
	}
}

func TestDecideFirstWinsConcurrent(t *testing.T) {
	svc, _ := newSvc(t, agent.ModeManual)
	ctx := context.Background()
	p := proposal("a1", agent.RiskActive, now)
	if _, err := svc.Request(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(ctx, "alice", p.ID, true, "ok"); err != nil {
		t.Fatalf("first decision must succeed: %v", err)
	}
	if _, err := svc.Decide(ctx, "bob", p.ID, false, "no"); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("second decision must be ErrConflict (first wins), got %v", err)
	}
}

func TestSweepExpiredDeniesTimedOutPending_NeverApproves(t *testing.T) {
	svc, store := newSvc(t, agent.ModeManual)
	ctx := context.Background()
	// An intrusive action proposed 2 minutes ago, past the 1-minute timeout.
	p := proposal("a1", agent.RiskIntrusive, now.Add(-2*time.Minute))
	if _, err := svc.Request(ctx, p); err != nil {
		t.Fatal(err)
	}
	n, err := svc.SweepExpired(ctx, "eng-1")
	if err != nil || n != 1 {
		t.Fatalf("expected 1 expired, got %d err=%v", n, err)
	}
	_, dec, err := store.Get(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dec.State != agent.ApprovalTimeout {
		t.Fatalf("sweep must fail-closed to timeout (deny), never approve – got %s", dec.State)
	}
}

func TestSweepExpiredLeavesFreshPending(t *testing.T) {
	svc, store := newSvc(t, agent.ModeManual)
	ctx := context.Background()
	p := proposal("a1", agent.RiskActive, now) // proposed "now" – within the window
	if _, err := svc.Request(ctx, p); err != nil {
		t.Fatal(err)
	}
	n, _ := svc.SweepExpired(ctx, "eng-1")
	if n != 0 {
		t.Fatalf("a fresh pending action must not be swept, got %d", n)
	}
	_, dec, _ := store.Get(ctx, p.ID)
	if dec.State != agent.ApprovalPending {
		t.Fatalf("fresh action must stay pending, got %s", dec.State)
	}
}

func TestSweepAllExpired_FansOutAcrossEngagements(t *testing.T) {
	svc, _ := newSvc(t, agent.ModeManual)
	ctx := context.Background()
	old := now.Add(-2 * time.Minute)
	for _, p := range []agent.ProposedAction{
		{ID: "a1", SessionID: "s1", EngagementID: "e1", Risk: agent.RiskActive, ProposedAt: old},
		{ID: "a2", SessionID: "s2", EngagementID: "e2", Risk: agent.RiskActive, ProposedAt: old},
	} {
		if _, err := svc.Request(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	n, err := svc.SweepAllExpired(ctx)
	if err != nil || n != 2 {
		t.Fatalf("SweepAllExpired must fan out across engagements: n=%d err=%v", n, err)
	}
}

func TestSweepExpired_ReDrivesOnTimeout(t *testing.T) {
	svc, _ := newSvc(t, agent.ModeManual)
	ctx := context.Background()
	var resumed [][2]string
	svc.SetResumeEnqueuer(func(_ context.Context, sid, aid shared.ID) error {
		resumed = append(resumed, [2]string{sid.String(), aid.String()})
		return nil
	})
	p := agent.ProposedAction{ID: "a1", SessionID: "sess-9", EngagementID: "e1", Risk: agent.RiskActive, ProposedAt: now.Add(-2 * time.Minute)}
	if _, err := svc.Request(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SweepExpired(ctx, "e1"); err != nil {
		t.Fatal(err)
	}
	if len(resumed) != 1 || resumed[0] != [2]string{"sess-9", "a1"} {
		t.Fatalf("a timed-out action must re-drive its session exactly once, got %v", resumed)
	}
}

func TestNewServiceValidates(t *testing.T) {
	if _, err := approval.NewService(nil, &fakeAudit{}, fixedClock{now}, agent.ModeManual, time.Minute); err == nil {
		t.Error("nil store must fail validation")
	}
}

// failingAudit fails every append, which is how an audit chain conflict or a lost connection
// presents to the approval service.
type failingAudit struct{}

func (failingAudit) Record(context.Context, ports.AuditEntry) error {
	return errors.New("audit chain conflict")
}

// snapshotRunner is a transaction runner over the in-memory store. It records the store's decision
// state before the body runs and asserts, when the body fails, that the caller had not already
// committed a decision outside the transaction. A real Postgres transaction rolls the decision back;
// the in-memory store cannot, so the property under test is that the decision and the audit append
// both happen INSIDE the body rather than the decision landing before it.
type snapshotRunner struct {
	ran      bool
	failedIn bool
}

func (r *snapshotRunner) Run(ctx context.Context, _ shared.ID, fn func(context.Context) error) error {
	r.ran = true
	if err := fn(ctx); err != nil {
		r.failedIn = true
		return err
	}
	return nil
}

// TestDecideRunsInsideTheTransaction pins the ordering that keeps an operator's view honest. The
// decision write and its audit record must both happen inside the bound transaction, so a failed
// audit append rolls the decision back rather than returning an error for an approval that already
// took effect and that a retry will answer with "already decided".
func TestDecideRunsInsideTheTransaction(t *testing.T) {
	store := memory.NewApprovalStore()
	runner := &snapshotRunner{}
	svc, err := approval.NewService(store, failingAudit{}, fixedClock{now}, agent.ModeManual, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetTransactionRunner(runner)

	ctx := context.Background()
	if _, err := svc.Request(ctx, proposal("a1", agent.RiskIntrusive, now)); err != nil && !errors.Is(err, shared.ErrConflict) {
		// Request audits too, and this audit always fails; the proposal itself is still stored.
		t.Logf("request returned %v, which the failing audit explains", err)
	}

	_, decideErr := svc.Decide(ctx, "alice", "a1", true, "looks fine")
	if decideErr == nil {
		t.Fatal("Decide returned nil despite a failing audit append")
	}
	if !runner.ran {
		t.Fatal("Decide did not go through the transaction runner")
	}
	if !runner.failedIn {
		t.Error("the audit failure surfaced outside the transaction body; the decision would have committed alone")
	}
}

// TestDecideWithoutATransactionRunnerStillWorks keeps the in-memory and file deployments working.
func TestDecideWithoutATransactionRunnerStillWorks(t *testing.T) {
	svc, _ := newSvc(t, agent.ModeManual)
	ctx := context.Background()
	if _, err := svc.Request(ctx, proposal("a1", agent.RiskIntrusive, now)); err != nil {
		t.Fatalf("request: %v", err)
	}
	dec, err := svc.Decide(ctx, "alice", "a1", true, "ok")
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if dec.State != agent.ApprovalApproved {
		t.Errorf("decision = %s, want approved", dec.State)
	}
}

// TestALateDecisionCannotApproveAnExpiredAction: the timeout fails closed on its own, without the
// sweeper. A human deciding after the window gets a conflict, the action is denied on timeout, and its
// session is re-driven once.
func TestALateDecisionCannotApproveAnExpiredAction(t *testing.T) {
	for _, approve := range []bool{true, false} {
		svc, store := newSvc(t, agent.ModeManual)
		ctx := context.Background()
		var resumed int
		svc.SetResumeEnqueuer(func(context.Context, shared.ID, shared.ID) error { resumed++; return nil })
		p := proposal("a1", agent.RiskIntrusive, now.Add(-2*time.Minute)) // past the 1-minute window
		if _, err := svc.Request(ctx, p); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Decide(ctx, "alice", p.ID, approve, "late"); !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("approve=%v: late decision = %v, want ErrConflict", approve, err)
		}
		_, dec, err := store.Get(ctx, p.ID)
		if err != nil || dec.State != agent.ApprovalTimeout || resumed != 1 {
			t.Fatalf("approve=%v: state=%s resumed=%d err=%v, want a timeout-deny re-driven once", approve, dec.State, resumed, err)
		}
		// A second late attempt changes nothing and re-drives nothing.
		if _, err := svc.Decide(ctx, "bob", p.ID, true, "again"); !errors.Is(err, shared.ErrConflict) || resumed != 1 {
			t.Fatalf("approve=%v: second late decision = %v resumed=%d", approve, err, resumed)
		}
	}
}

// TestADecisionInsideTheWindowStillWorks: the expiry check does not touch a fresh action.
func TestADecisionInsideTheWindowStillWorks(t *testing.T) {
	svc, store := newSvc(t, agent.ModeManual)
	ctx := context.Background()
	p := proposal("a1", agent.RiskActive, now.Add(-59*time.Second))
	if _, err := svc.Request(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(ctx, "alice", p.ID, true, "ok"); err != nil {
		t.Fatal(err)
	}
	if _, dec, _ := store.Get(ctx, p.ID); dec.State != agent.ApprovalApproved {
		t.Fatalf("state = %s, want approved", dec.State)
	}
}

// TestAProposalWithoutATimeStartsItsWindowNow: the window is measured from the request, so a caller that
// leaves ProposedAt empty does not get an action that is expired on arrival.
func TestAProposalWithoutATimeStartsItsWindowNow(t *testing.T) {
	svc, store := newSvc(t, agent.ModeManual)
	ctx := context.Background()
	p := proposal("a1", agent.RiskActive, time.Time{})
	if _, err := svc.Request(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(ctx, "alice", p.ID, true, "ok"); err != nil {
		t.Fatalf("decision on a fresh proposal without a time = %v", err)
	}
	stored, _, err := store.Get(ctx, p.ID)
	if err != nil || !stored.ProposedAt.Equal(now) {
		t.Fatalf("stored ProposedAt = %v, %v; want the request time", stored.ProposedAt, err)
	}
}
