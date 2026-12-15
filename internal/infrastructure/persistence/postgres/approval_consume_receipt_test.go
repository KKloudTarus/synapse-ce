package postgres

import (
	"context"
	"errors"
	"fmt"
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
