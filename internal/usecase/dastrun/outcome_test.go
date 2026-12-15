package dastrun

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	ddast "github.com/KKloudTarus/synapse-ce/internal/domain/dastrun"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type custodyWorld struct {
	svc      *Service
	runs     *memory.DASTRunStore
	queue    ports.JobQueue
	ledger   *memory.EvidenceStore
	evidence *evidenceuc.Service
}

func newCustodyWorld(t *testing.T) custodyWorld {
	t.Helper()
	svc, runs, queue := newHarness(t, &fakeProber{})
	ledger := memory.NewEvidenceStore()
	ev, err := evidenceuc.NewService(ledger, nil, &fakeAudit{}, fixedClock{}, &fixedIDs{})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCustodyReader(ev)
	return custodyWorld{svc: svc, runs: runs, queue: queue, ledger: ledger, evidence: ev}
}

// startRun submits a run and leaves it running, as a worker that died after claiming it would.
func (w custodyWorld) startRun(t *testing.T) ddast.Run {
	t.Helper()
	run, err := w.svc.Submit(tenantCtx(), "eng-1", "act-1", "alice", dastrunner.Probe{URL: "https://app.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.queue.Claim(context.Background(), time.Minute, JobKind); err != nil {
		t.Fatal(err)
	}
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	if won, err := w.runs.StartRun(tenantCtx(), "t1", run); err != nil || !won {
		t.Fatalf("start run: %v %v", won, err)
	}
	return run
}

// sealReceipt writes the consumption receipt exactly as the durable DAST workflow does.
func (w custodyWorld) sealReceipt(t *testing.T, run ddast.Run, tenant shared.ID) {
	t.Helper()
	payload, err := json.Marshal(ports.DASTApprovalConsumption{TenantID: tenant, EngagementID: run.EngagementID, RunID: run.ID, ActionID: run.ActionID, Actor: run.Actor, AdmissionID: "adm-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.evidence.SealWithID(tenantCtx(), ports.DASTConsumptionEvidenceID(run.ID), run.EngagementID, ports.DASTConsumptionEvidenceKind, payload, run.Actor); err != nil {
		t.Fatal(err)
	}
}

func (w custodyWorld) sealVerdict(t *testing.T, run ddast.Run, kind string) {
	t.Helper()
	if _, err := w.evidence.SealWithID(tenantCtx(), ports.DASTResultEvidenceID(run.ID), run.EngagementID, kind, []byte(`{"proof":"runtime_confirmed"}`), "bob"); err != nil {
		t.Fatal(err)
	}
}

func (w custodyWorld) redeliver(t *testing.T, run ddast.Run) {
	t.Helper()
	payload, _ := json.Marshal(jobPayload{TenantID: "t1", RunID: run.ID})
	if err := w.svc.RunJob(tenantCtx(), payload); err != nil {
		t.Fatalf("redelivery: %v", err)
	}
}

// A redelivery that finds a run still running records "interrupted" without re-executing. The status read
// then resolves that record from custody: a sealed verdict is committed, a receipt alone is unresolved,
// and no receipt is a failure the approval survived. None of these is rewritten into the run record.
func TestGetRunStatusResolvesInterruptedRunFromCustody(t *testing.T) {
	for _, tc := range []struct {
		name         string
		receipt      bool
		verdict      string
		redeliver    bool
		state        ddast.OutcomeState
		reason       ddast.OutcomeReason
		linkedResult bool
	}{
		{"running before consumption", false, "", false, ddast.OutcomeUnresolved, ddast.ReasonAwaitingConsume, false},
		{"running after consumption", true, "", false, ddast.OutcomeUnresolved, ddast.ReasonConsumedNoResult, false},
		{"running with verdict sealed", true, ports.DASTResultEvidenceKind, false, ddast.OutcomeCommitted, ddast.ReasonResultSealed, false},
		{"interrupted before consumption", false, "", true, ddast.OutcomeFailed, ddast.ReasonNotConsumed, false},
		{"interrupted after consumption", true, "", true, ddast.OutcomeUnresolved, ddast.ReasonConsumedNoResult, false},
		{"interrupted with verdict sealed", true, ports.DASTResultEvidenceKind, true, ddast.OutcomeCommitted, ddast.ReasonResultSealed, true},
		{"verdict id holding another kind", true, "agent_approval_consumed", true, ddast.OutcomeUnresolved, ddast.ReasonInconsistent, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCustodyWorld(t)
			prober := &fakeProber{}
			w.svc.prober = prober
			run := w.startRun(t)
			if tc.receipt {
				w.sealReceipt(t, run, "t1")
			}
			if tc.verdict != "" {
				w.sealVerdict(t, run, tc.verdict)
			}
			if tc.redeliver {
				w.redeliver(t, run)
			}
			if prober.calls != 0 {
				t.Fatalf("redelivery re-executed the probe %d times", prober.calls)
			}
			got, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID)
			if err != nil {
				t.Fatal(err)
			}
			if outcome.State != tc.state || outcome.Reason != tc.reason {
				t.Fatalf("outcome = %s/%s, want %s/%s", outcome.State, outcome.Reason, tc.state, tc.reason)
			}
			if tc.receipt && tc.verdict != "agent_approval_consumed" && outcome.ReceiptID != ports.DASTConsumptionEvidenceID(run.ID) {
				t.Fatalf("receipt id = %q", outcome.ReceiptID)
			}
			if !tc.receipt && !outcome.ReceiptID.IsZero() {
				t.Fatalf("receipt id without a receipt: %q", outcome.ReceiptID)
			}
			if tc.redeliver && (got.Status != ddast.RunFailed || got.ErrorCode != "interrupted") {
				t.Fatalf("run record rewritten: %s/%s", got.Status, got.ErrorCode)
			}
			if tc.linkedResult != (got.EvidenceID == ports.DASTResultEvidenceID(run.ID)) {
				t.Fatalf("interrupted record evidence link = %q", got.EvidenceID)
			}
		})
	}
}

// A receipt sealed under the run's reserved id that binds a different tenant, action, or actor is not
// trusted: the outcome is unresolved and the foreign receipt id is never returned.
func TestGetRunStatusRejectsForeignReceipt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ports.DASTApprovalConsumption)
	}{
		{"other tenant", func(c *ports.DASTApprovalConsumption) { c.TenantID = "t2" }},
		{"other action", func(c *ports.DASTApprovalConsumption) { c.ActionID = "act-2" }},
		{"other actor", func(c *ports.DASTApprovalConsumption) { c.Actor = "mallory" }},
		{"other run", func(c *ports.DASTApprovalConsumption) { c.RunID = "run-other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCustodyWorld(t)
			run := w.startRun(t)
			consumed := ports.DASTApprovalConsumption{TenantID: "t1", EngagementID: run.EngagementID, RunID: run.ID, ActionID: run.ActionID, Actor: run.Actor}
			tc.mutate(&consumed)
			payload, _ := json.Marshal(consumed)
			if _, err := w.evidence.SealWithID(tenantCtx(), ports.DASTConsumptionEvidenceID(run.ID), run.EngagementID, ports.DASTConsumptionEvidenceKind, payload, run.Actor); err != nil {
				t.Fatal(err)
			}
			w.redeliver(t, run)
			_, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID)
			if err != nil {
				t.Fatal(err)
			}
			if outcome.State != ddast.OutcomeUnresolved || outcome.Reason != ddast.ReasonInconsistent || !outcome.ReceiptID.IsZero() {
				t.Fatalf("foreign receipt trusted: %+v", outcome)
			}
		})
	}
}

// Reading status repeatedly changes nothing: the run, the ledger, and the queue are untouched, and every
// read returns the same receipt id.
func TestGetRunStatusIsSideEffectFree(t *testing.T) {
	w := newCustodyWorld(t)
	run := w.startRun(t)
	w.sealReceipt(t, run, "t1")
	w.redeliver(t, run)
	before, _ := w.runs.GetDASTRun(tenantCtx(), "t1", run.ID)
	ledgerBefore, _ := w.ledger.ListByEngagement(tenantCtx(), run.EngagementID)
	var first ddast.Outcome
	for i := 0; i < 3; i++ {
		_, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = outcome
		} else if outcome != first {
			t.Fatalf("read %d outcome %+v differs from first %+v", i, outcome, first)
		}
	}
	after, _ := w.runs.GetDASTRun(tenantCtx(), "t1", run.ID)
	ledgerAfter, _ := w.ledger.ListByEngagement(tenantCtx(), run.EngagementID)
	if before.Status != after.Status || before.ErrorCode != after.ErrorCode || !before.FinishedAt.Equal(*after.FinishedAt) || before.EvidenceID != after.EvidenceID {
		t.Fatalf("status read rewrote the run: %+v -> %+v", before, after)
	}
	if len(ledgerBefore) != len(ledgerAfter) {
		t.Fatalf("status read sealed evidence: %d -> %d links", len(ledgerBefore), len(ledgerAfter))
	}
	if job, err := w.queue.Claim(context.Background(), time.Minute, JobKind); err != nil || job != nil {
		t.Fatalf("status read enqueued work: %v %v", job, err)
	}
}

// Another tenant reading the run id gets not-found and learns nothing about its custody.
func TestGetRunStatusIsTenantScoped(t *testing.T) {
	w := newCustodyWorld(t)
	run := w.startRun(t)
	w.sealReceipt(t, run, "t1")
	if _, outcome, err := w.svc.GetRunStatus(context.Background(), "t2", run.ID); !errors.Is(err, shared.ErrNotFound) || outcome != (ddast.Outcome{}) {
		t.Fatalf("cross-tenant read: outcome=%+v err=%v", outcome, err)
	}
}

// Without a custody reader the status read cannot tell whether the approval was consumed, so an
// interrupted run reads as unresolved, never as failed.
func TestGetRunStatusWithoutCustodyReaderStaysUnresolved(t *testing.T) {
	svc, runs, queue := newHarness(t, &fakeProber{})
	w := custodyWorld{svc: svc, runs: runs, queue: queue}
	run := w.startRun(t)
	w.redeliver(t, run)
	_, outcome, err := svc.GetRunStatus(context.Background(), "t1", run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.State != ddast.OutcomeUnresolved || outcome.Reason != ddast.ReasonCustodyUnread {
		t.Fatalf("outcome = %+v", outcome)
	}
}

type failingLookup struct{}

func (failingLookup) LookupSealedByID(context.Context, shared.ID, shared.ID) (evdom.Evidence, bool, error) {
	return evdom.Evidence{}, false, errors.New("ledger down")
}

// A ledger error fails the status read instead of guessing an outcome, and a redelivery still
// terminalizes the run without linking a verdict it could not read.
func TestCustodyLookupErrorNeverGuesses(t *testing.T) {
	svc, runs, queue := newHarness(t, &fakeProber{})
	svc.SetCustodyReader(failingLookup{})
	w := custodyWorld{svc: svc, runs: runs, queue: queue}
	run := w.startRun(t)
	w.redeliver(t, run)
	got, _ := runs.GetDASTRun(tenantCtx(), "t1", run.ID)
	if got.Status != ddast.RunFailed || got.ErrorCode != "interrupted" || !got.EvidenceID.IsZero() {
		t.Fatalf("redelivery with unreadable ledger: %+v", got)
	}
	if _, _, err := svc.GetRunStatus(context.Background(), "t1", run.ID); err == nil {
		t.Fatal("status read guessed an outcome with an unreadable ledger")
	}
}
