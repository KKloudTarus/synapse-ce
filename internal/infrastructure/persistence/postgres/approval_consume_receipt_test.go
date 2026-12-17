package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/jackc/pgx/v5"
)

type receiptAudit struct{}

func (receiptAudit) Record(context.Context, ports.AuditEntry) error { return nil }

type receiptClock struct{}

func (receiptClock) Now() time.Time { return time.Now().UTC() }

type receiptIDs struct {
	prefix string
	n      atomic.Int64
}

func (g *receiptIDs) NewID() shared.ID {
	return shared.ID(fmt.Sprintf("%s-%d", g.prefix, g.n.Add(1)))
}

type rejectingReceiptStore struct{ ports.EvidenceStore }

func (rejectingReceiptStore) Append(context.Context, []evdom.Evidence) error {
	return errors.New("receipt write failed")
}

// The approval consumption and its receipt are one tenant-bound Postgres transaction: an interrupted
// receipt leaves the decision approved and no receipt row, a committed consumption survives a fresh
// store with exactly one receipt, and racing consumers commit one consumption and one receipt.
func TestApprovalConsumptionAndReceiptCommitTogetherPostgres(t *testing.T) {
	f := newRLS817Fixture(t)
	suffix := randHex(t)
	tenant := shared.ID("consume-receipt-" + suffix)
	engagementID := shared.ID("consume-eng-" + suffix)
	action := shared.ID("consume-action-" + suffix)
	if _, err := f.owner.Exec(context.Background(), `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Exec(context.Background(), `INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,'Consume')`, engagementID, tenant); err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(context.Background(), tenant)
	if err := WithTenant(ctx, f.runtime, tenant.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO agent_approvals (action_id,tenant_id,session_id,engagement_id,tool,action,argv,egress_preview,risk,proposed_at,decision_state,decided_by,decided_at)
			VALUES ($1,$2,'session',$3,'run_dast_verifier','dast.safe_http_probe','[]','[]','intrusive',now(),'approved','reviewer',now())`, action, tenant, engagementID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ids := &receiptIDs{prefix: "receipt-" + suffix}
	newEvidence := func(t *testing.T, store ports.EvidenceStore) *evidence.Service {
		t.Helper()
		ev, err := evidence.NewService(store, nil, receiptAudit{}, receiptClock{}, ids)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	runner := NewTenantTransactionRunner(f.runtime)
	consumeAndSeal := func(approvals *ApprovalStore, ev *evidence.Service, after error) error {
		return runner.RunIndependent(ctx, tenant, func(txCtx context.Context) error {
			if err := approvals.Consume(txCtx, action); err != nil {
				return err
			}
			if _, err := ev.Seal(txCtx, engagementID, "agent_approval_consumed", []byte(`{"action_id":"`+action.String()+`"}`), "operator"); err != nil {
				return err
			}
			return after
		})
	}
	state := func(t *testing.T) agent.ApprovalState {
		t.Helper()
		_, decision, err := NewApprovalStore(f.runtime).Get(ctx, action)
		if err != nil {
			t.Fatal(err)
		}
		return decision.State
	}
	receipts := func(t *testing.T) int {
		t.Helper()
		var n int
		if err := WithTenant(ctx, f.runtime, tenant.String(), func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM evidence WHERE engagement_id=$1 AND kind='agent_approval_consumed'`, engagementID).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}

	approvals := NewApprovalStore(f.runtime)
	working := newEvidence(t, NewEvidenceStore(f.runtime))
	if err := consumeAndSeal(approvals, newEvidence(t, rejectingReceiptStore{NewEvidenceStore(f.runtime)}), nil); err == nil {
		t.Fatal("consumption committed without its receipt")
	}
	interrupted := errors.New("acknowledgement lost before commit")
	if err := consumeAndSeal(approvals, working, interrupted); !errors.Is(err, interrupted) {
		t.Fatalf("interrupted transaction error = %v", err)
	}
	if got := state(t); got != agent.ApprovalApproved {
		t.Fatalf("rolled-back consumption left the approval %s, want approved", got)
	}
	if got := receipts(t); got != 0 {
		t.Fatalf("rolled-back consumption left %d receipts", got)
	}

	const consumers = 6
	start := make(chan struct{})
	results := make(chan error, consumers)
	var wg sync.WaitGroup
	for range consumers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- consumeAndSeal(NewApprovalStore(f.runtime), working, nil)
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	won := 0
	for err := range results {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, shared.ErrConflict):
			t.Fatalf("losing consumer error = %v, want conflict", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d consumers committed, want exactly one", won)
	}
	// A fresh store reads the committed outcome, as a restarted process would.
	if got := state(t); got != agent.ApprovalConsumed {
		t.Fatalf("committed consumption reads back %s", got)
	}
	if got := receipts(t); got != 1 {
		t.Fatalf("committed consumption has %d receipts, want one", got)
	}
	foreign := shared.WithTenant(context.Background(), rls817TenantB)
	if err := runner.RunIndependent(foreign, rls817TenantB, func(txCtx context.Context) error {
		return NewApprovalStore(f.runtime).Consume(txCtx, action)
	}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("foreign tenant consume = %v, want not found", err)
	}
}

// Both independent transactions must read the same head before either can append.
type racingReceiptStore struct {
	ports.EvidenceStore
	arrivals atomic.Int32
	ready    chan struct{}
}

func (s *racingReceiptStore) Append(ctx context.Context, items []evdom.Evidence) error {
	if s.arrivals.Add(1) == 2 {
		close(s.ready)
	}
	select {
	case <-s.ready:
		return s.EvidenceStore.Append(ctx, items)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestDistinctApprovalReceiptsRechainPostgres(t *testing.T) {
	f := newRLS817Fixture(t)
	suffix := randHex(t)
	tenant := shared.ID("receipt-tenant-" + suffix)
	engagementID := shared.ID("receipt-engagement-" + suffix)
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), tenant), 10*time.Second)
	defer cancel()
	if _, err := f.owner.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Exec(ctx, `INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,'Receipts')`, engagementID, tenant); err != nil {
		t.Fatal(err)
	}

	approvals := NewApprovalStore(f.runtime)
	actions := []shared.ID{shared.ID("first-" + suffix), shared.ID("second-" + suffix)}
	for _, action := range actions {
		if err := approvals.Enqueue(ctx, agent.ProposedAction{
			ID: action, EngagementID: engagementID, SessionID: "session",
			Tool: "test", Action: "test", Risk: "read", ProposedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		if err := approvals.Decide(ctx, agent.ApprovalDecision{
			ActionID: action, State: agent.ApprovalApproved, DecidedBy: "reviewer", DecidedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	runner := NewTenantTransactionRunner(f.runtime)
	ids := &receiptIDs{prefix: "receipt-" + suffix}
	race := func(seal func(context.Context, *evidence.Service, shared.ID) error, want int) []evdom.Evidence {
		t.Helper()
		store := &racingReceiptStore{EvidenceStore: NewEvidenceStore(f.runtime), ready: make(chan struct{})}
		ev, err := evidence.NewService(store, nil, receiptAudit{}, receiptClock{}, ids)
		if err != nil {
			t.Fatal(err)
		}
		results := make(chan error, len(actions))
		for _, action := range actions {
			go func() {
				results <- runner.RunIndependent(ctx, tenant, func(txCtx context.Context) error {
					return seal(txCtx, ev, action)
				})
			}()
		}
		for range actions {
			if err := <-results; err != nil {
				t.Errorf("seal receipt: %v", err)
			}
		}
		report, err := ev.Verify(ctx, engagementID)
		if err != nil || !report.Intact || report.Verified != want {
			t.Fatalf("verify receipts: intact=%v count=%d want=%d err=%v", report.Intact, report.Verified, want, err)
		}
		return report.Items
	}
	items := race(func(txCtx context.Context, ev *evidence.Service, action shared.ID) error {
		if err := approvals.Consume(txCtx, action); err != nil {
			return err
		}
		_, err := ev.Seal(txCtx, engagementID, "agent_approval_consumed", []byte(action), "operator")
		return err
	}, len(actions))

	for _, action := range actions {
		_, decision, err := approvals.Get(ctx, action)
		if err != nil || decision.State != agent.ApprovalConsumed {
			t.Errorf("approval %s: state=%s err=%v", action, decision.State, err)
		}
		if !slices.ContainsFunc(items, func(e evdom.Evidence) bool {
			return e.Kind == "agent_approval_consumed" && string(e.Content) == action.String()
		}) {
			t.Errorf("missing receipt for %s", action)
		}
	}

	// A reserved identity racing itself resolves to the original link.
	race(func(txCtx context.Context, ev *evidence.Service, _ shared.ID) error {
		_, err := ev.SealWithID(txCtx, shared.ID("reserved-"+suffix+"-1"), engagementID, "receipt", []byte("same"), "operator")
		return err
	}, len(actions)+1)

	// A generated ID collision must fail without appending a different receipt.
	duplicate := &receiptIDs{prefix: "reserved-" + suffix}
	ev, err := evidence.NewService(NewEvidenceStore(f.runtime), nil, receiptAudit{}, receiptClock{}, duplicate)
	if err != nil {
		t.Fatal(err)
	}
	err = runner.RunIndependent(ctx, tenant, func(txCtx context.Context) error {
		_, err := ev.Seal(txCtx, engagementID, "receipt", []byte("other"), "operator")
		return err
	})
	if !errors.Is(err, shared.ErrConflict) || duplicate.n.Load() != 1 {
		t.Fatalf("duplicate receipt ID: err=%v attempts=%d", err, duplicate.n.Load())
	}
}
