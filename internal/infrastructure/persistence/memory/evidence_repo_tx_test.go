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
	// A rolled-back append never claims eng-2 for the transaction's tenant.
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

// Pause publication between the approval and its receipt. Both outside readers and
// the parent of an independent transaction must wait for the entire commit.
func TestCommitPublishesApprovalAndReceiptAsOneStep(t *testing.T) {
	tenant := shared.ID("tenant-a")
	t.Run("outside", func(t *testing.T) {
		assertCommitPublication(t, shared.WithTenant(t.Context(), tenant))
	})
	t.Run("parent", func(t *testing.T) {
		err := NewTenantTransactionRunner().Run(t.Context(), tenant, func(parent context.Context) error {
			assertCommitPublication(t, parent)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func assertCommitPublication(t *testing.T, reader context.Context) {
	t.Helper()
	tenant, _ := shared.TenantFrom(reader)
	ctx := shared.WithTenant(t.Context(), tenant)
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
		committed <- NewTenantTransactionRunner().RunIndependent(reader, tenant, func(txCtx context.Context) error {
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
	// Always release and join the publisher, including on startup failures.
	finishCommit := func() {
		close(release)
		select {
		case err := <-committed:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("commit still blocked after release")
		}
	}
	select {
	case <-reached:
	case err := <-committed:
		t.Fatalf("transaction finished before the barrier: %v", err)
	case <-time.After(5 * time.Second):
		finishCommit()
		t.Fatal("commit never reached the barrier")
	}

	// Each read must block on its own, even if the other store already waits for publication.
	started := make(chan struct{}, 2)
	approvalDone, receiptDone := make(chan struct{}), make(chan struct{})
	var decision agent.ApprovalDecision
	var head string
	var approvalErr, receiptErr error
	go func() {
		defer close(approvalDone)
		started <- struct{}{}
		_, decision, approvalErr = approvals.Get(reader, "action-e")
	}()
	go func() {
		defer close(receiptDone)
		started <- struct{}{}
		head, receiptErr = store.Head(reader, "eng-1")
	}()
	for range 2 {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Error("reader did not start")
		}
	}
	select {
	case <-approvalDone:
		t.Error("approval read finished between the commit callbacks")
	case <-receiptDone:
		t.Error("receipt read finished between the commit callbacks")
	case <-time.After(50 * time.Millisecond):
	}
	finishCommit()
	select {
	case <-approvalDone:
		if approvalErr != nil || decision.State != agent.ApprovalConsumed {
			t.Errorf("approval after commit = %s, %v", decision.State, approvalErr)
		}
	case <-time.After(5 * time.Second):
		t.Error("approval reader still blocked after commit")
	}
	select {
	case <-receiptDone:
		if receiptErr != nil || head != receipt.Hash {
			t.Errorf("receipt after commit = %q, %v", head, receiptErr)
		}
	case <-time.After(5 * time.Second):
		t.Error("receipt reader still blocked after commit")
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

func TestApprovalValuesSurviveCallerMutationAndRollback(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	store := NewApprovalStore()
	action := agent.ProposedAction{ID: "action", EngagementID: "eng", Argv: []string{"arg"}, EgressPreview: []string{"preview"}}
	if err := store.Enqueue(ctx, action); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		got, decision, err := store.Get(ctx, action.ID)
		if err != nil || decision.State != agent.ApprovalPending || got.Argv[0] != "arg" || got.EgressPreview[0] != "preview" {
			t.Errorf("stored action changed: %+v, %s, %v", got, decision.State, err)
		}
	}
	action.Argv[0], action.EgressPreview[0] = "changed", "changed"
	check()
	abort := errors.New("abort")
	err := NewTenantTransactionRunner().Run(ctx, "tenant", func(tx context.Context) error {
		pending, err := store.Pending(tx, "eng")
		if err != nil || len(pending) != 1 {
			t.Fatalf("pending = %v, %v", pending, err)
		}
		pending[0].Argv[0], pending[0].EgressPreview[0] = "pending", "pending"
		check()
		if err := store.Decide(tx, agent.ApprovalDecision{ActionID: action.ID, State: agent.ApprovalApproved}); err != nil {
			return err
		}
		got, _, err := store.Get(tx, action.ID)
		if err != nil {
			return err
		}
		got.Argv[0], got.EgressPreview[0] = "get", "get"
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	check()
}

func TestEvidenceContentSurvivesCallerMutationAndRollback(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	store := NewEvidenceStore()
	first := sealedEvidence("first", "eng", "")
	if err := store.Append(ctx, []evidence.Evidence{first}); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		items, err := store.ListByEngagement(ctx, "eng")
		if err != nil || len(items) != 1 || string(items[0].Content) != "{}" {
			t.Errorf("stored content changed: %v, %v", items, err)
		}
	}
	first.Content[0] = 'a'
	check()
	abort := errors.New("abort")
	err := NewTenantTransactionRunner().Run(ctx, "tenant", func(tx context.Context) error {
		items, err := store.ListByEngagement(tx, "eng")
		if err != nil || len(items) != 1 {
			t.Fatalf("list = %v, %v", items, err)
		}
		items[0].Content[0] = 'b'
		check()
		got, ok, err := store.LookupSealedForFinding(tx, "eng", first.FindingID, first.Kind)
		if err != nil || !ok {
			t.Fatalf("lookup = %v, %v", ok, err)
		}
		got.Content[0] = 'c'
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	check()
}

func TestEvidenceRollbackPreservesMatchingCommittedLink(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	store := NewEvidenceStore()
	first := sealedEvidence("first", "eng", "")
	if err := store.Append(ctx, []evidence.Evidence{first}); err != nil {
		t.Fatal(err)
	}
	abort := errors.New("abort")
	err := NewTenantTransactionRunner().Run(ctx, "tenant", func(tx context.Context) error {
		second := sealedEvidence("second", "eng", first.Hash)
		if err := store.Append(tx, []evidence.Evidence{second}); err != nil {
			return err
		}
		// The store checks parent uniqueness, so a malformed link can repeat both ID and hash.
		duplicate := first
		duplicate.PreviousHash = second.Hash
		if err := store.Append(tx, []evidence.Evidence{duplicate}); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	assertChain(t, ctx, store, "eng", "first")
}

func TestEvidenceOwnershipPublishesWithFirstScopedAppend(t *testing.T) {
	store := NewEvidenceStore()
	first := sealedEvidence("legacy", "eng", "")
	if err := store.Append(t.Context(), []evidence.Evidence{first}); err != nil {
		t.Fatal(err)
	}
	a := shared.WithTenant(t.Context(), "a")
	b := shared.WithTenant(t.Context(), "b")
	next := sealedEvidence("next", "eng", first.Hash)
	runner := NewTenantTransactionRunner()
	abort := errors.New("abort")
	err := runner.Run(a, "a", func(tx context.Context) error {
		if err := store.Append(tx, []evidence.Evidence{next}); err != nil {
			return err
		}
		assertChain(t, tx, store, "eng", "legacy", "next")
		rebound := shared.WithTenant(tx, "b")
		if _, err := store.Head(rebound, "eng"); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("rebound transaction head error = %v", err)
		}
		if err := store.Append(rebound, []evidence.Evidence{sealedEvidence("other", "other", "")}); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("rebound transaction append error = %v", err)
		}
		if head, err := store.Head(b, "eng"); err != nil || head != first.Hash {
			t.Errorf("outside head during transaction = %q, %v", head, err)
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if head, err := store.Head(b, "eng"); err != nil || head != first.Hash {
		t.Errorf("outside head after rollback = %q, %v", head, err)
	}
	if err := runner.Run(b, "b", func(tx context.Context) error {
		return store.Append(tx, []evidence.Evidence{next})
	}); err != nil {
		t.Fatal(err)
	}
	assertChain(t, b, store, "eng", "legacy", "next")
	if _, err := store.Head(a, "eng"); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("committed ownership not enforced: %v", err)
	}
}

func TestEvidenceReadsRespectTenantOwnership(t *testing.T) {
	store := NewEvidenceStore()
	a := shared.WithTenant(t.Context(), "a")
	b := shared.WithTenant(t.Context(), "b")
	next := sealedEvidence("next", "eng", "")
	if err := store.Append(b, []evidence.Evidence{next}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListByEngagement(a, "eng"); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("foreign list error = %v", err)
	}
	if _, err := store.Head(a, "eng"); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("foreign head error = %v", err)
	}
	if e, ok, err := store.LookupSealedForFinding(a, "eng", next.FindingID, next.Kind); !errors.Is(err, shared.ErrNotFound) || ok || e.Content != nil {
		t.Errorf("foreign lookup = %v, %v, %v", e, ok, err)
	}
}

func TestApprovalRejectsReboundTransaction(t *testing.T) {
	store := NewApprovalStore()
	b := shared.WithTenant(t.Context(), "b")
	enqueueApproval(t, b, store, "pending")
	enqueueApproval(t, b, store, "approved")
	if err := store.Decide(b, agent.ApprovalDecision{ActionID: "approved", State: agent.ApprovalApproved}); err != nil {
		t.Fatal(err)
	}
	err := NewTenantTransactionRunner().Run(t.Context(), "a", func(tx context.Context) error {
		rebound := shared.WithTenant(tx, "b")
		if action, _, err := store.Get(rebound, "pending"); !errors.Is(err, shared.ErrNotFound) || !action.ID.IsZero() {
			t.Errorf("rebound get = %v, %v", action, err)
		}
		if pending, err := store.Pending(rebound, "eng-1"); !errors.Is(err, shared.ErrNotFound) || len(pending) != 0 {
			t.Errorf("rebound pending = %v, %v", pending, err)
		}
		if err := store.Enqueue(rebound, agent.ProposedAction{ID: "new", EngagementID: "eng-1"}); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("rebound enqueue error = %v", err)
		}
		if err := store.Decide(rebound, agent.ApprovalDecision{ActionID: "pending", State: agent.ApprovalDenied}); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("rebound decide error = %v", err)
		}
		if err := store.Consume(rebound, "approved"); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("rebound consume error = %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if pending, err := store.Pending(b, "eng-1"); err != nil || len(pending) != 1 || pending[0].ID != "pending" {
		t.Errorf("pending after commit = %v, %v", pending, err)
	}
	if _, decision, err := store.Get(b, "approved"); err != nil || decision.State != agent.ApprovalApproved {
		t.Errorf("approval after commit = %v, %v", decision, err)
	}
}

func TestTenantTransactionConcurrentStoreHooks(t *testing.T) {
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), "tenant"), 5*time.Second)
	defer cancel()
	approvals := []*ApprovalStore{NewApprovalStore(), NewApprovalStore()}
	store := NewEvidenceStore()
	link := sealedEvidence("first", "eng", "")
	abort := errors.New("abort")
	for _, outcome := range []error{abort, nil} {
		err := NewTenantTransactionRunner().Run(ctx, "tenant", func(tx context.Context) error {
			start := make(chan struct{})
			done := make(chan error, len(approvals)+1)
			for _, s := range approvals {
				go func() {
					<-start
					done <- s.Enqueue(tx, agent.ProposedAction{ID: "action"})
				}()
			}
			go func() {
				<-start
				done <- store.Append(tx, []evidence.Evidence{link})
			}()
			close(start)
			for range cap(done) {
				if err := <-done; err != nil {
					t.Errorf("concurrent store write: %v", err)
				}
			}
			return outcome
		})
		if !errors.Is(err, outcome) {
			t.Fatalf("transaction error = %v, want %v", err, outcome)
		}
		if outcome == abort {
			for _, s := range approvals {
				if _, _, err := s.Get(ctx, "action"); !errors.Is(err, shared.ErrNotFound) {
					t.Errorf("approval after rollback error = %v", err)
				}
			}
			if items, err := store.ListByEngagement(ctx, "eng"); err != nil || len(items) != 0 {
				t.Errorf("evidence after rollback = %v, %v", items, err)
			}
		}
	}
	for _, s := range approvals {
		if _, state, err := s.Get(ctx, "action"); err != nil || state.State != agent.ApprovalPending {
			t.Errorf("approval after retry = %v, %v", state, err)
		}
	}
	assertChain(t, ctx, store, "eng", "first")
}
