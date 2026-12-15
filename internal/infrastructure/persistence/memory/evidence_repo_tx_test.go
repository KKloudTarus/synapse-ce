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

// appendOnHead reads the head outside any transaction, reports what it saw, and appends one link
// chained onto it, as an independent writer does.
func appendOnHead(ctx context.Context, store *EvidenceStore, id, engagementID shared.ID, sawHead chan<- string, result chan<- evidence.Evidence, failed chan<- error) {
	head, err := store.Head(ctx, engagementID)
	if err != nil {
		failed <- err
		return
	}
	sawHead <- head
	link := sealedEvidence(id, engagementID, head)
	if err := store.Append(ctx, []evidence.Evidence{link}); err != nil {
		failed <- err
		return
	}
	result <- link
}

func assertChain(t *testing.T, ctx context.Context, store *EvidenceStore, engagementID shared.ID, wantIDs ...shared.ID) {
	t.Helper()
	items, err := store.ListByEngagement(ctx, engagementID)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != len(wantIDs) {
		t.Fatalf("chain = %+v; want ids %v", items, wantIDs)
	}
	for i, id := range wantIDs {
		if items[i].ID != id {
			t.Fatalf("chain[%d] = %s; want %s (chain %+v)", i, items[i].ID, id, items)
		}
	}
	if err := evidence.VerifyChain(items); err != nil {
		t.Fatalf("surviving chain does not verify: %v", err)
	}
	if head, err := store.Head(ctx, engagementID); err != nil || head != items[len(items)-1].Hash {
		t.Fatalf("head = %q, %v; want %q", head, err, items[len(items)-1].Hash)
	}
}

// A writer outside a transaction never chains onto a link that later rolls back. It does not see
// the uncommitted link, waits for the transaction, and its acknowledged write survives the rollback
// with a chain that still verifies.
func TestEvidenceRollbackPreservesAnIntervenedWrite(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	store := NewEvidenceStore()
	first := sealedEvidence("A", "eng-1", "")
	if err := store.Append(ctx, []evidence.Evidence{first}); err != nil {
		t.Fatal(err)
	}
	sawHead, result, failed := make(chan string, 1), make(chan evidence.Evidence, 1), make(chan error, 1)
	rolledBack := errors.New("receipt write failed")
	err := NewTenantTransactionRunner().Run(ctx, tenant, func(txCtx context.Context) error {
		if err := store.Append(txCtx, []evidence.Evidence{sealedEvidence("B", "eng-1", first.Hash)}); err != nil {
			return err
		}
		if head, err := store.Head(txCtx, "eng-1"); err != nil || head == first.Hash {
			t.Errorf("transaction does not see its own link: head %q, %v", head, err)
		}
		go appendOnHead(ctx, store, "C", "eng-1", sawHead, result, failed)
		select {
		case head := <-sawHead:
			if head != first.Hash {
				t.Errorf("independent writer saw head %q; want the committed head %q", head, first.Hash)
			}
		case err := <-failed:
			t.Errorf("independent writer failed before the rollback: %v", err)
			return rolledBack
		case <-time.After(5 * time.Second):
			t.Error("independent writer never read the head")
			return rolledBack
		}
		select {
		case link := <-result:
			t.Errorf("independent write %s committed while an uncommitted link was pending", link.ID)
		case <-time.After(50 * time.Millisecond):
		}
		return rolledBack
	})
	if !errors.Is(err, rolledBack) {
		t.Fatalf("transaction error = %v", err)
	}
	select {
	case link := <-result:
		if link.PreviousHash != first.Hash {
			t.Fatalf("acknowledged write chains onto %q; want %q", link.PreviousHash, first.Hash)
		}
	case err := <-failed:
		t.Fatalf("acknowledged write was refused after the rollback: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("independent writer still blocked after the rollback")
	}
	assertChain(t, ctx, store, "eng-1", "A", "C")
}

// When the transaction commits instead, the waiting writer's stale parent conflicts, and a retry on
// the new head extends a chain that verifies.
func TestEvidenceCommitMakesAWaitingWriterRechain(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	store := NewEvidenceStore()
	first := sealedEvidence("A", "eng-1", "")
	if err := store.Append(ctx, []evidence.Evidence{first}); err != nil {
		t.Fatal(err)
	}
	sawHead, result, failed := make(chan string, 1), make(chan evidence.Evidence, 1), make(chan error, 1)
	if err := NewTenantTransactionRunner().Run(ctx, tenant, func(txCtx context.Context) error {
		if err := store.Append(txCtx, []evidence.Evidence{sealedEvidence("B", "eng-1", first.Hash)}); err != nil {
			return err
		}
		go appendOnHead(ctx, store, "C", "eng-1", sawHead, result, failed)
		select {
		case <-sawHead:
		case <-time.After(5 * time.Second):
			t.Error("independent writer never read the head")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-failed:
		if !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("stale writer error = %v; want a conflict", err)
		}
	case link := <-result:
		t.Fatalf("stale write %s forked the chain", link.ID)
	case <-time.After(5 * time.Second):
		t.Fatal("independent writer still blocked after the commit")
	}
	assertChain(t, ctx, store, "eng-1", "A", "B")
	head, err := store.Head(ctx, "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, []evidence.Evidence{sealedEvidence("C", "eng-1", head)}); err != nil {
		t.Fatalf("retry on the new head: %v", err)
	}
	assertChain(t, ctx, store, "eng-1", "A", "B", "C")
}

// An independent transaction nested inside the one holding uncommitted links cannot wait for it,
// so it does not see those links and its append conflicts instead of deadlocking.
func TestEvidenceNestedIndependentAppendConflictsWithEnclosingPending(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	store := NewEvidenceStore()
	first := sealedEvidence("A", "eng-1", "")
	if err := store.Append(ctx, []evidence.Evidence{first}); err != nil {
		t.Fatal(err)
	}
	runner := NewTenantTransactionRunner()
	if err := runner.Run(ctx, tenant, func(txCtx context.Context) error {
		if err := store.Append(txCtx, []evidence.Evidence{sealedEvidence("B", "eng-1", first.Hash)}); err != nil {
			return err
		}
		nested := runner.RunIndependent(txCtx, tenant, func(innerCtx context.Context) error {
			head, err := store.Head(innerCtx, "eng-1")
			if err != nil {
				return err
			}
			if head != first.Hash {
				t.Errorf("nested independent transaction saw head %q; want the committed head %q", head, first.Hash)
			}
			return store.Append(innerCtx, []evidence.Evidence{sealedEvidence("C", "eng-1", head)})
		})
		if !errors.Is(nested, shared.ErrConflict) {
			t.Errorf("nested independent append error = %v; want a conflict", nested)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertChain(t, ctx, store, "eng-1", "A", "B")
}

// An outer rollback restores only the approval records the outer transaction changed. A decision
// an independent transaction committed in between, with its receipt, stays committed.
func TestApprovalRollbackKeepsAnIndependentlyCommittedDecision(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	approvals := NewApprovalStore()
	for _, id := range []shared.ID{"action-a", "action-b"} {
		action := agent.ProposedAction{ID: id, SessionID: "session", EngagementID: "eng-1", Tool: "tool", Risk: agent.RiskIntrusive, ProposedAt: time.Unix(1_700_000_000, 0)}
		if err := approvals.Enqueue(ctx, action); err != nil {
			t.Fatal(err)
		}
		if err := approvals.Decide(ctx, agent.ApprovalDecision{ActionID: id, State: agent.ApprovalApproved, DecidedBy: "reviewer"}); err != nil {
			t.Fatal(err)
		}
	}
	store := NewEvidenceStore()
	runner := NewTenantTransactionRunner()
	interrupted := errors.New("outer transaction failed")
	err := runner.Run(ctx, tenant, func(txCtx context.Context) error {
		if err := approvals.Consume(txCtx, "action-a"); err != nil {
			return err
		}
		if err := runner.RunIndependent(txCtx, tenant, func(innerCtx context.Context) error {
			if err := approvals.Consume(innerCtx, "action-b"); err != nil {
				return err
			}
			head, err := store.Head(innerCtx, "eng-1")
			if err != nil {
				return err
			}
			return store.Append(innerCtx, []evidence.Evidence{sealedEvidence("receipt-b", "eng-1", head)})
		}); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("transaction error = %v", err)
	}
	if _, decision, err := approvals.Get(ctx, "action-a"); err != nil || decision.State != agent.ApprovalApproved {
		t.Fatalf("A after rollback = %s, %v; want approved", decision.State, err)
	}
	if _, decision, err := approvals.Get(ctx, "action-b"); err != nil || decision.State != agent.ApprovalConsumed {
		t.Fatalf("B after outer rollback = %s, %v; want consumed", decision.State, err)
	}
	assertChain(t, ctx, store, "eng-1", "receipt-b")
	if err := approvals.Consume(ctx, "action-b"); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("repeated B consumption error = %v; want a conflict", err)
	}
	assertChain(t, ctx, store, "eng-1", "receipt-b")
}

// enqueueApproval adds one pending action under ctx's tenant.
func enqueueApproval(t *testing.T, ctx context.Context, approvals *ApprovalStore, id shared.ID) {
	t.Helper()
	action := agent.ProposedAction{ID: id, SessionID: "session", EngagementID: "eng-1", Tool: "tool", Risk: agent.RiskIntrusive, ProposedAt: time.Unix(1_700_000_000, 0)}
	if err := approvals.Enqueue(ctx, action); err != nil {
		t.Fatal(err)
	}
}

// One record decided inside an outer transaction stays private to it. A reader outside sees the
// committed pending state, an independent transaction cannot consume the tentative approval or
// commit a receipt for it, and the outer rollback leaves the record pending with no receipt.
func TestApprovalSameRecordRollbackLeavesNoReceipt(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	approvals := NewApprovalStore()
	enqueueApproval(t, ctx, approvals, "action-c")
	store := NewEvidenceStore()
	runner := NewTenantTransactionRunner()
	interrupted := errors.New("outer transaction failed")
	err := runner.Run(ctx, tenant, func(txCtx context.Context) error {
		if err := approvals.Decide(txCtx, agent.ApprovalDecision{ActionID: "action-c", State: agent.ApprovalApproved, DecidedBy: "reviewer"}); err != nil {
			return err
		}
		if _, decision, err := approvals.Get(txCtx, "action-c"); err != nil || decision.State != agent.ApprovalApproved {
			t.Errorf("outer transaction reads %s, %v; want its own approval", decision.State, err)
		}
		if _, decision, err := approvals.Get(ctx, "action-c"); err != nil || decision.State != agent.ApprovalPending {
			t.Errorf("reader outside the transaction sees %s, %v; want the committed pending state", decision.State, err)
		}
		if pending, err := approvals.Pending(ctx, "eng-1"); err != nil || len(pending) != 1 {
			t.Errorf("pending list outside the transaction = %+v, %v; want the committed pending action", pending, err)
		}
		inner := runner.RunIndependent(txCtx, tenant, func(innerCtx context.Context) error {
			if _, decision, err := approvals.Get(innerCtx, "action-c"); err != nil || decision.State != agent.ApprovalPending {
				t.Errorf("independent transaction reads %s, %v; want the committed pending state", decision.State, err)
			}
			if err := approvals.Consume(innerCtx, "action-c"); err != nil {
				return err
			}
			return store.Append(innerCtx, []evidence.Evidence{sealedEvidence("receipt-c", "eng-1", "")})
		})
		if !errors.Is(inner, shared.ErrConflict) {
			t.Errorf("independent consumption error = %v; want a conflict", inner)
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("transaction error = %v", err)
	}
	if _, decision, err := approvals.Get(ctx, "action-c"); err != nil || decision.State != agent.ApprovalPending {
		t.Fatalf("record after rollback = %s, %v; want pending", decision.State, err)
	}
	if items, err := store.ListByEngagement(ctx, "eng-1"); err != nil || len(items) != 0 {
		t.Fatalf("receipts after rollback = %+v, %v; want none", items, err)
	}
}

// A writer outside the transaction waits for the uncommitted decision and applies its own change
// to the committed record once the transaction rolls back.
func TestApprovalOutsideWriterWaitsForUncommittedDecision(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	approvals := NewApprovalStore()
	enqueueApproval(t, ctx, approvals, "action-d")
	done := make(chan error, 1)
	interrupted := errors.New("outer transaction failed")
	err := NewTenantTransactionRunner().Run(ctx, tenant, func(txCtx context.Context) error {
		if err := approvals.Decide(txCtx, agent.ApprovalDecision{ActionID: "action-d", State: agent.ApprovalApproved, DecidedBy: "reviewer"}); err != nil {
			return err
		}
		go func() {
			done <- approvals.Decide(ctx, agent.ApprovalDecision{ActionID: "action-d", State: agent.ApprovalDenied, DecidedBy: "second-reviewer"})
		}()
		select {
		case err := <-done:
			t.Errorf("outside writer finished while a decision was uncommitted: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("transaction error = %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("outside writer after the rollback: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("outside writer still blocked after the rollback")
	}
	if _, decision, err := approvals.Get(ctx, "action-d"); err != nil || decision.State != agent.ApprovalDenied {
		t.Fatalf("record after the outside write = %s, %v; want denied", decision.State, err)
	}
}

// A writer cancelled while it waits for uncommitted links returns the cancellation and publishes
// nothing, even after the transaction it waited for rolls back.
func TestEvidenceCancelledWaitingWriterPublishesNothing(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	store := NewEvidenceStore()
	first := sealedEvidence("A", "eng-1", "")
	if err := store.Append(ctx, []evidence.Evidence{first}); err != nil {
		t.Fatal(err)
	}
	writerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	rolledBack := errors.New("owner aborted")
	err := NewTenantTransactionRunner().Run(ctx, tenant, func(txCtx context.Context) error {
		if err := store.Append(txCtx, []evidence.Evidence{sealedEvidence("B", "eng-1", first.Hash)}); err != nil {
			return err
		}
		go func() {
			done <- store.Append(writerCtx, []evidence.Evidence{sealedEvidence("C", "eng-1", first.Hash)})
		}()
		select {
		case err := <-done:
			t.Errorf("writer finished while links were uncommitted: %v", err)
			return rolledBack
		case <-time.After(50 * time.Millisecond):
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled writer error = %v; want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("cancelled writer stayed blocked")
		}
		return rolledBack
	})
	if !errors.Is(err, rolledBack) {
		t.Fatalf("transaction error = %v", err)
	}
	assertChain(t, ctx, store, "eng-1", "A")
	if err := store.Append(writerCtx, []evidence.Evidence{sealedEvidence("C", "eng-1", first.Hash)}); !errors.Is(err, context.Canceled) {
		t.Fatalf("append with a cancelled context = %v; want context.Canceled", err)
	}
	assertChain(t, ctx, store, "eng-1", "A")
}

// A reader outside the transaction never sees one store's commit without the other's. The test
// pauses the commit between the approval and evidence callbacks. A Get and Head started during the
// pause wait for the whole commit and then report the consumed approval with its receipt.
func TestCommitPublishesApprovalAndReceiptAsOneStep(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	approvals := NewApprovalStore()
	enqueueApproval(t, ctx, approvals, "action-e")
	if err := approvals.Decide(ctx, agent.ApprovalDecision{ActionID: "action-e", State: agent.ApprovalApproved, DecidedBy: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	store := NewEvidenceStore()
	receipt := sealedEvidence("receipt-e", "eng-1", "")
	reached := make(chan struct{})
	release := make(chan struct{})
	committed := make(chan error, 1)
	go func() {
		committed <- NewTenantTransactionRunner().Run(ctx, tenant, func(txCtx context.Context) error {
			if err := approvals.Consume(txCtx, "action-e"); err != nil {
				return err
			}
			registerTenantCommit(txCtx, func() {
				close(reached)
				<-release
			})
			return store.Append(txCtx, []evidence.Evidence{receipt})
		})
	}()
	select {
	case <-reached:
	case err := <-committed:
		t.Fatalf("transaction finished before the barrier: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("commit never reached the barrier")
	}
	type observation struct {
		state agent.ApprovalState
		head  string
		err   error
	}
	observed := make(chan observation, 1)
	go func() {
		_, decision, err := approvals.Get(ctx, "action-e")
		if err != nil {
			observed <- observation{err: err}
			return
		}
		head, err := store.Head(ctx, "eng-1")
		observed <- observation{state: decision.State, head: head, err: err}
	}()
	select {
	case got := <-observed:
		close(release)
		t.Fatalf("reader finished between the commit callbacks: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-committed; err != nil {
		t.Fatalf("transaction error = %v", err)
	}
	select {
	case got := <-observed:
		if got.err != nil || got.state != agent.ApprovalConsumed || got.head != receipt.Hash {
			t.Fatalf("reader after the commit = %+v; want consumed with head %s", got, receipt.Hash)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reader still blocked after the commit")
	}
}

// A decision whose context is cancelled before the call returns the cancellation and leaves the
// record pending, outside a transaction and inside one.
func TestApprovalDecideHonoursCancellationOnAFreeRecord(t *testing.T) {
	tenant := shared.ID("tenant-a")
	ctx := shared.WithTenant(context.Background(), tenant)
	approvals := NewApprovalStore()
	enqueueApproval(t, ctx, approvals, "action-f")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	approve := agent.ApprovalDecision{ActionID: "action-f", State: agent.ApprovalApproved, DecidedBy: "reviewer"}
	if err := approvals.Decide(cancelled, approve); !errors.Is(err, context.Canceled) {
		t.Fatalf("standalone decide error = %v; want context.Canceled", err)
	}
	if _, decision, err := approvals.Get(ctx, "action-f"); err != nil || decision.State != agent.ApprovalPending {
		t.Fatalf("record after the cancelled decide = %s, %v; want pending", decision.State, err)
	}
	err := NewTenantTransactionRunner().Run(ctx, tenant, func(txCtx context.Context) error {
		inner, cancelInner := context.WithCancel(txCtx)
		cancelInner()
		if err := approvals.Decide(inner, approve); !errors.Is(err, context.Canceled) {
			t.Errorf("decide inside a transaction error = %v; want context.Canceled", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("transaction error = %v", err)
	}
	if _, decision, err := approvals.Get(ctx, "action-f"); err != nil || decision.State != agent.ApprovalPending {
		t.Fatalf("record after the transaction = %s, %v; want pending", decision.State, err)
	}
}
