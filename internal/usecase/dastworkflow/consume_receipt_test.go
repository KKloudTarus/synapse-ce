package dastworkflow

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// receiptFixture is an approved synchronous DAST probe whose consumption receipts land in a store the
// test can read, wired with the in-memory tenant transaction runner the API uses without Postgres.
type receiptFixture struct {
	wf       *Service
	approval *memory.ApprovalStore
	receipts *memory.EvidenceStore
	runner   *fakeRunner
	ctx      context.Context
	actionID shared.ID
}

func newReceiptFixture(t *testing.T) receiptFixture {
	t.Helper()
	runner := &fakeRunner{out: []byte("synapse-canary\nSYNAPSE_HTTP_STATUS:200\n")}
	wf, store := workflowForTest(t, runner, &fakeApplier{})
	ctx := shared.WithTenant(context.Background(), "tenant")
	prop, err := wf.Propose(ctx, "alice", "eng-1", testProbe())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Decide(ctx, "bob", "eng-1", prop.Action.ID, true, "ok"); err != nil {
		t.Fatal(err)
	}
	if err := wf.SetTransactionRunner(memory.NewTenantTransactionRunner()); err != nil {
		t.Fatal(err)
	}
	receipts := memory.NewEvidenceStore()
	wf.evidence = receiptService(t, receipts)
	return receiptFixture{wf: wf, approval: store, receipts: receipts, runner: runner, ctx: ctx, actionID: prop.Action.ID}
}

func receiptService(t *testing.T, store ports.EvidenceStore) *evidence.Service {
	t.Helper()
	ev, err := evidence.NewService(store, nil, fakeAudit{}, fakeClock{time.Unix(1_700_100_000, 0)}, &seqIDs{})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func (f receiptFixture) state(t *testing.T) agent.ApprovalState {
	t.Helper()
	_, decision, err := f.approval.Get(f.ctx, f.actionID)
	if err != nil {
		t.Fatal(err)
	}
	return decision.State
}

func (f receiptFixture) receiptCount(t *testing.T) int {
	t.Helper()
	items, err := f.receipts.ListByEngagement(f.ctx, "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, item := range items {
		if item.Kind == "agent_approval_consumed" {
			n++
		}
	}
	return n
}

// appendThenFail stores the receipt and then reports a failure, the shape of a write whose
// acknowledgement is lost or whose transaction is aborted after the row went in.
type appendThenFail struct{ ports.EvidenceStore }

func (s appendThenFail) Append(ctx context.Context, items []evdom.Evidence) error {
	if err := s.EvidenceStore.Append(ctx, items); err != nil {
		return err
	}
	return errors.New("receipt write interrupted")
}

func TestSynchronousRunKeepsApprovalWhenReceiptWriteFails(t *testing.T) {
	for _, tc := range []struct {
		name  string
		store func(*memory.EvidenceStore) ports.EvidenceStore
	}{
		{"receipt rejected", func(s *memory.EvidenceStore) ports.EvidenceStore { return failingCustodyStore{s} }},
		{"receipt stored then interrupted", func(s *memory.EvidenceStore) ports.EvidenceStore { return appendThenFail{s} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReceiptFixture(t)
			f.wf.evidence = receiptService(t, tc.store(f.receipts))
			if _, err := f.wf.Run(f.ctx, "alice", "eng-1", f.actionID, testProbe()); err == nil {
				t.Fatal("run succeeded without a consumption receipt")
			}
			if f.runner.calls != 0 {
				t.Fatalf("probe ran without a committed consumption: %d calls", f.runner.calls)
			}
			if got := f.state(t); got != agent.ApprovalApproved {
				t.Fatalf("failed receipt write left the approval %s, want approved", got)
			}
			if got := f.receiptCount(t); got != 0 {
				t.Fatalf("rolled-back consumption left %d receipts", got)
			}

			// The rollback preserved the decision, so the operator's retry consumes it once.
			f.wf.evidence = receiptService(t, f.receipts)
			if _, err := f.wf.Run(f.ctx, "alice", "eng-1", f.actionID, testProbe()); err != nil {
				t.Fatalf("retry after a rolled-back receipt: %v", err)
			}
			if got := f.state(t); got != agent.ApprovalConsumed {
				t.Fatalf("committed consumption left the approval %s", got)
			}
			if _, err := f.wf.Run(f.ctx, "alice", "eng-1", f.actionID, testProbe()); !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("a consumed approval ran again: %v", err)
			}
			if got := f.receiptCount(t); got != 1 || f.runner.calls != 1 {
				t.Fatalf("receipts=%d probe calls=%d, want one of each", got, f.runner.calls)
			}
		})
	}
}

func TestConcurrentConsumersCommitOneConsumptionAndOneReceipt(t *testing.T) {
	f := newReceiptFixture(t)
	const consumers = 8
	start := make(chan struct{})
	errs := make(chan error, consumers)
	var wg sync.WaitGroup
	for range consumers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- f.wf.consume(f.ctx, "eng-1", f.actionID, "alice")
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	won := 0
	for err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, shared.ErrForbidden):
			t.Fatalf("losing consumer error = %v, want forbidden", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d consumers won, want exactly one", won)
	}
	if got := f.state(t); got != agent.ApprovalConsumed {
		t.Fatalf("approval state %s, want consumed", got)
	}
	if got := f.receiptCount(t); got != 1 {
		t.Fatalf("%d receipts for one consumption", got)
	}
}
