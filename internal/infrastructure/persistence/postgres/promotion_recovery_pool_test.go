package postgres

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/promotion"
)

// recoveryScopeProbe runs the real scope discovery on every pass and hands the runner
// only the scope under test, so a pass does not depend on what other tests left in a
// shared database.
type recoveryScopeProbe struct {
	t      *testing.T
	repo   *EngagementRepository
	want   ports.PromotionReconciliationScope
	passes int
}

func (p *recoveryScopeProbe) ListPromotionReconciliationScopes(ctx context.Context) ([]ports.PromotionReconciliationScope, error) {
	all, err := p.repo.ListPromotionReconciliationScopes(ctx)
	if err != nil {
		return nil, err
	}
	p.passes++
	if !slices.Contains(all, p.want) {
		p.t.Errorf("discovery pass %d did not return %+v", p.passes, p.want)
		return nil, nil
	}
	return []ports.PromotionReconciliationScope{p.want}, nil
}

// recoveryPromotionCounter stands in for the promotion evaluator and reconciler and
// counts the scopes the governance step released.
type recoveryPromotionCounter struct{ evaluated, reconciled int }

func (c *recoveryPromotionCounter) Evaluate(context.Context, shared.ID) (int, error) {
	c.evaluated++
	return 0, nil
}

func (c *recoveryPromotionCounter) Reconcile(context.Context, shared.ID) error {
	c.reconciled++
	return nil
}

// Recovery with a one-connection pool reaches a pending acceptance through scope
// discovery, delivers it within a bound, and a second pass adds no audit row.
func TestPromotionRecoveryDeliversAcceptanceWithOneConnection(t *testing.T) {
	ctx, dsn, admin := acceptanceFixture(t)
	eid, jid := proposeNarrativeJudgment(t, ctx, admin)
	entry := pgAcceptanceEntry("human:bob", eid, jid)
	if _, err := NewJudgmentRepository(admin).SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 1, entry); err != nil {
		t.Fatalf("SetAcceptedStateWithAudit: %v", err)
	}

	single, err := ConnectPool(ctx, dsn, PoolConfig{MaxConns: 1})
	if err != nil {
		t.Fatalf("connect one-connection pool: %v", err)
	}
	t.Cleanup(single.Close)
	store := NewJudgmentRepository(single)
	governance, err := analysis.NewGovernanceReconciler(store, NewAuditLog(acceptanceRuntimePool(t, ctx, admin, dsn)))
	if err != nil {
		t.Fatal(err)
	}
	scopes := &recoveryScopeProbe{
		t:    t,
		repo: NewEngagementRepository(single),
		want: ports.PromotionReconciliationScope{TenantID: shared.DefaultTenant, EngagementID: eid},
	}
	counter := &recoveryPromotionCounter{}
	runner, err := promotion.NewReconciliationRunner(scopes, counter, counter, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	runner.SetGovernanceReconciler(governance)

	auditRows := func() int {
		t.Helper()
		var rows int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND idempotency_key=$2`,
			ports.JudgmentAcceptedAction, entry.Metadata["idempotency_key"]).Scan(&rows); err != nil {
			t.Fatalf("count audit rows: %v", err)
		}
		return rows
	}
	if n := len(pendingAcceptances(t, ctx, store, eid)); n != 1 {
		t.Fatalf("pending acceptances before recovery = %d, want 1", n)
	}
	for pass := 1; pass <= 2; pass++ {
		passCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := runner.RunOnce(passCtx)
		cancel()
		if err != nil {
			t.Fatalf("recovery pass %d: %v", pass, err)
		}
		if n := len(pendingAcceptances(t, ctx, store, eid)); n != 0 {
			t.Fatalf("pending acceptances after pass %d = %d, want 0", pass, n)
		}
		if rows := auditRows(); rows != 1 {
			t.Fatalf("audit rows after pass %d = %d, want 1", pass, rows)
		}
	}
	if scopes.passes != 2 || counter.evaluated != 2 || counter.reconciled != 2 {
		t.Fatalf("discovery passes=%d evaluated=%d reconciled=%d, want 2 each", scopes.passes, counter.evaluated, counter.reconciled)
	}
}
