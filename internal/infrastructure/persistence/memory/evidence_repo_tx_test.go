package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func sealedEvidence(id, engagementID shared.ID, previous string) evidence.Evidence {
	return evidence.Evidence{ID: id, EngagementID: engagementID, Kind: "agent_approval_consumed", Content: []byte(`{}`), CreatedAt: time.Unix(1_700_000_000, 0), CreatedBy: "operator", PreviousHash: previous}.Seal()
}

// A consumption and its receipt roll back together: the receipt appended inside a failed tenant
// transaction is removed, the approval returns to approved, and records written before the
// transaction survive.
func TestEvidenceAppendRollsBackWithTenantTransaction(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	approvals := NewApprovalStore()
	action := agent.ProposedAction{ID: "action-1", SessionID: "session", EngagementID: "eng-1", Tool: "tool", Risk: agent.RiskIntrusive, ProposedAt: time.Unix(1_700_000_000, 0)}
	if err := approvals.Enqueue(ctx, action); err != nil {
		t.Fatal(err)
	}
	if err := approvals.Decide(ctx, agent.ApprovalDecision{ActionID: action.ID, State: agent.ApprovalApproved, DecidedBy: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	store := NewEvidenceStore()
	// Writes go through the port, as the evidence service issues them.
	var ledger ports.EvidenceStore = store
	first := sealedEvidence("admission", "eng-1", "")
	if err := ledger.Append(ctx, []evidence.Evidence{first}); err != nil {
		t.Fatal(err)
	}
	interrupted := errors.New("receipt acknowledgement lost")
	err := NewTenantTransactionRunner().Run(ctx, tenant, func(txCtx context.Context) error {
		if err := approvals.Consume(txCtx, action.ID); err != nil {
			return err
		}
		batch := make([]evidence.Evidence, 0, 2)
		batch = append(batch, sealedEvidence("receipt", "eng-1", first.Hash), sealedEvidence("new-engagement", "eng-2", ""))
		if err := ledger.Append(txCtx, batch); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("transaction error = %v", err)
	}
	if _, decision, err := approvals.Get(ctx, action.ID); err != nil || decision.State != agent.ApprovalApproved {
		t.Fatalf("approval after rollback = %s, %v; want approved", decision.State, err)
	}
	items, err := store.ListByEngagement(ctx, "eng-1")
	if err != nil || len(items) != 1 || items[0].ID != first.ID {
		t.Fatalf("eng-1 after rollback = %+v, %v; want only the pre-transaction record", items, err)
	}
	if head, err := store.Head(ctx, "eng-1"); err != nil || head != first.Hash {
		t.Fatalf("eng-1 head after rollback = %q, %v", head, err)
	}
	// The rolled-back append established eng-2's ownership; releasing it lets another tenant use the id.
	foreign := shared.WithTenant(context.Background(), "tenant-b")
	if err := ledger.Append(foreign, []evidence.Evidence{sealedEvidence("foreign", "eng-2", "")}); err != nil {
		t.Fatalf("rolled-back ownership still held: %v", err)
	}

	// The committed case keeps exactly one receipt.
	if err := NewTenantTransactionRunner().Run(ctx, tenant, func(txCtx context.Context) error {
		if err := approvals.Consume(txCtx, action.ID); err != nil {
			return err
		}
		return ledger.Append(txCtx, []evidence.Evidence{sealedEvidence("receipt", "eng-1", first.Hash)})
	}); err != nil {
		t.Fatal(err)
	}
	items, err = store.ListByEngagement(ctx, "eng-1")
	if err != nil || len(items) != 2 || items[1].ID != "receipt" {
		t.Fatalf("eng-1 after commit = %+v, %v", items, err)
	}
	if _, decision, _ := approvals.Get(ctx, action.ID); decision.State != agent.ApprovalConsumed {
		t.Fatalf("approval after commit = %s, want consumed", decision.State)
	}
}
