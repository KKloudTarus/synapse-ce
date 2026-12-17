package dastrun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	svc       *Service
	runs      *memory.DASTRunStore
	queue     ports.JobQueue
	ledger    *memory.EvidenceStore
	evidence  *evidenceuc.Service
	approvals *fakeApprovalOwnership
}

// fakeApprovalOwnership is the stored consumption state of the run's approval.
type fakeApprovalOwnership struct {
	owner ports.DASTApprovalOwnership
	err   error
	reads int
}

func (f *fakeApprovalOwnership) DASTApprovalOwnership(context.Context, shared.ID) (ports.DASTApprovalOwnership, error) {
	f.reads++
	return f.owner, f.err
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
	approvals := &fakeApprovalOwnership{}
	svc.SetApprovalOwnershipReader(approvals)
	return custodyWorld{svc: svc, runs: runs, queue: queue, ledger: ledger, evidence: ev, approvals: approvals}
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

// sealReceipt writes the consumption receipt exactly as the durable DAST workflow does, binding the
// approval's consumption to the run in the same step.
func (w custodyWorld) sealReceipt(t *testing.T, run ddast.Run, tenant shared.ID) {
	t.Helper()
	if w.approvals != nil {
		w.approvals.owner = ports.DASTApprovalOwnership{Consumed: true, ConsumedBy: run.ID}
	}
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

// A run persisted by a release that sealed the consumption receipt under a generated id with an
// action/actor payload has no run-bound receipt. Its approval was consumed without a bound run, so the
// missing run-bound receipt proves nothing and the outcome stays unresolved instead of failed.
func TestGetRunStatusKeepsLegacyCustodyUnresolved(t *testing.T) {
	w := newCustodyWorld(t)
	run := w.startRun(t)
	legacyPayload := []byte(`{"action_id":"` + run.ActionID.String() + `","actor":"` + run.Actor + `"}`)
	if _, err := w.evidence.Seal(tenantCtx(), run.EngagementID, ports.DASTConsumptionEvidenceKind, legacyPayload, run.Actor); err != nil {
		t.Fatal(err)
	}
	w.approvals.owner = ports.DASTApprovalOwnership{Consumed: true}
	if _, got, err := w.svc.GetRunStatus(tenantCtx(), "t1", run.ID); err != nil || got != (ddast.Outcome{State: ddast.OutcomeUnresolved, Reason: ddast.ReasonLegacyCustody}) {
		t.Errorf("running with generated receipt: %+v, %v", got, err)
	}
	w.redeliver(t, run)
	_, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.State != ddast.OutcomeUnresolved || outcome.Reason != ddast.ReasonLegacyCustody {
		t.Fatalf("legacy custody outcome = %s/%s, want unresolved/%s", outcome.State, outcome.Reason, ddast.ReasonLegacyCustody)
	}
}

// Without a receipt, the stored approval decides. An approval consumed by another run leaves this
// run's approval unconsumed, a consumption bound to this run without its receipt is inconsistent, and
// an approval state that was not read leaves the outcome unresolved.
func TestGetRunStatusUsesApprovalOwnershipWithoutReceipt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		owner  func(ddast.Run) ports.DASTApprovalOwnership
		unread bool
		state  ddast.OutcomeState
		reason ddast.OutcomeReason
	}{
		{"consumed by another run", func(ddast.Run) ports.DASTApprovalOwnership {
			return ports.DASTApprovalOwnership{Consumed: true, ConsumedBy: "run-other"}
		}, false, ddast.OutcomeFailed, ddast.ReasonNotConsumed},
		{"bound to this run without its receipt", func(r ddast.Run) ports.DASTApprovalOwnership {
			return ports.DASTApprovalOwnership{Consumed: true, ConsumedBy: r.ID}
		}, false, ddast.OutcomeUnresolved, ddast.ReasonInconsistent},
		{"approval state unread", nil, true, ddast.OutcomeUnresolved, ddast.ReasonApprovalUnread},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCustodyWorld(t)
			if tc.unread {
				w.svc.SetApprovalOwnershipReader(nil)
			}
			run := w.startRun(t)
			if tc.owner != nil {
				w.approvals.owner = tc.owner(run)
			}
			w.redeliver(t, run)
			_, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID)
			if err != nil {
				t.Fatal(err)
			}
			if outcome.State != tc.state || outcome.Reason != tc.reason {
				t.Fatalf("outcome = %s/%s, want %s/%s", outcome.State, outcome.Reason, tc.state, tc.reason)
			}
		})
	}
}

// An approval read error fails the status read instead of guessing.
func TestGetRunStatusApprovalReadErrorNeverGuesses(t *testing.T) {
	w := newCustodyWorld(t)
	run := w.startRun(t)
	w.redeliver(t, run)
	w.approvals.err = errors.New("approvals down")
	if _, _, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID); err == nil {
		t.Fatal("status read guessed an outcome with an unreadable approval")
	}
}

// The first receipt lookup sees the ledger before the commit. Subsequent reads see the stored links.
type racingReceipt struct {
	ports.EvidenceLookup
	receiptID shared.ID
	missed    bool
	err       error
}

func (r *racingReceipt) LookupSealedByID(ctx context.Context, engagementID, id shared.ID) (evdom.Evidence, bool, error) {
	if id == r.receiptID && !r.missed {
		r.missed = true
		return evdom.Evidence{}, false, nil
	}
	if id == r.receiptID && r.err != nil {
		return evdom.Evidence{}, false, r.err
	}
	return r.EvidenceLookup.LookupSealedByID(ctx, engagementID, id)
}

func TestGetRunStatusConfirmsMissingReceipt(t *testing.T) {
	run := ddast.Run{ID: "run-a", TenantID: "t1", EngagementID: "eng-1", ActionID: "act-1", Actor: "alice", Status: ddast.RunRunning, StartedAt: t0}
	receipt, result := ports.DASTConsumptionEvidenceID(run.ID), ports.DASTResultEvidenceID(run.ID)
	for _, tc := range []struct {
		name    string
		tenant  shared.ID
		verdict bool
		err     error
		want    ddast.Outcome
	}{
		{"receipt and result commit", "t1", true, nil, ddast.Outcome{State: ddast.OutcomeCommitted, Reason: ddast.ReasonResultSealed, ReceiptID: receipt, ResultID: result}},
		{"receipt and ownership commit", "t1", false, nil, ddast.Outcome{State: ddast.OutcomeUnresolved, Reason: ddast.ReasonConsumedNoResult, ReceiptID: receipt}},
		{"foreign receipt", "t2", true, nil, ddast.Outcome{State: ddast.OutcomeUnresolved, Reason: ddast.ReasonInconsistent, ResultID: result}},
		{"result without receipt", "", true, nil, ddast.Outcome{State: ddast.OutcomeUnresolved, Reason: ddast.ReasonInconsistent, ResultID: result}},
		{"ownership without receipt", "", false, nil, ddast.Outcome{State: ddast.OutcomeUnresolved, Reason: ddast.ReasonInconsistent}},
		{"confirmation fails", "t1", true, errors.New("receipt unavailable"), ddast.Outcome{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCustodyWorld(t)
			if err := w.runs.SaveDASTRun(tenantCtx(), run); err != nil {
				t.Fatal(err)
			}
			if tc.tenant != "" {
				w.sealReceipt(t, run, tc.tenant)
			} else {
				w.approvals.owner = ports.DASTApprovalOwnership{Consumed: true, ConsumedBy: run.ID}
			}
			if tc.verdict {
				w.sealVerdict(t, run, ports.DASTResultEvidenceKind)
			}
			w.svc.SetCustodyReader(&racingReceipt{EvidenceLookup: w.evidence, receiptID: receipt, err: tc.err})
			stored, got, err := w.svc.GetRunStatus(tenantCtx(), "t1", run.ID)
			if !errors.Is(err, tc.err) || (err == nil && stored != run) || got != tc.want {
				t.Fatalf("run = %+v, status = %+v, %v, want %+v", stored, got, err, tc.want)
			}
		})
	}
}

// racingRuns serves a scripted sequence of run records, then the stored record. A hook runs after
// the first read, standing in for writes that commit between the status read's separate reads.
type racingRuns struct {
	ports.DASTRunStore
	script    []ddast.Run
	afterRead func()
	reads     int
}

func (r *racingRuns) GetDASTRun(ctx context.Context, tenantID, runID shared.ID) (ddast.Run, error) {
	r.reads++
	defer func() {
		if r.reads == 1 && r.afterRead != nil {
			r.afterRead()
		}
	}()
	if len(r.script) > 0 {
		next := r.script[0]
		r.script = r.script[1:]
		return next, nil
	}
	return r.DASTRunStore.GetDASTRun(ctx, tenantID, runID)
}

// A queued record read just before the run starts and its receipt commits is never returned beside
// that receipt: the record is read again after custody, the change is detected, and the retry pairs
// the running record with its receipt.
func TestGetRunStatusPairsRecordWithConcurrentReceipt(t *testing.T) {
	w := newCustodyWorld(t)
	run, err := w.svc.Submit(tenantCtx(), "eng-1", "act-1", "alice", dastrunner.Probe{URL: "https://app.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	queued := run
	racing := &racingRuns{DASTRunStore: w.runs, script: []ddast.Run{queued}}
	racing.afterRead = func() {
		started := run
		if err := started.Start(); err != nil {
			t.Fatal(err)
		}
		if won, err := w.runs.StartRun(tenantCtx(), "t1", started); err != nil || !won {
			t.Fatalf("start run: %v %v", won, err)
		}
		w.sealReceipt(t, started, "t1")
	}
	w.svc.runs = racing
	got, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status == ddast.RunQueued || outcome.State == ddast.OutcomePending {
		t.Fatalf("queued record returned beside a committed receipt: %s, %+v", got.Status, outcome)
	}
	if got.Status != ddast.RunRunning || outcome.State != ddast.OutcomeUnresolved || outcome.Reason != ddast.ReasonConsumedNoResult || outcome.ReceiptID != ports.DASTConsumptionEvidenceID(run.ID) {
		t.Fatalf("status = %s, %+v; want running with the receipt, consumed_without_result", got.Status, outcome)
	}
}

// A record that changes on every read never yields a pairing, so the outcome is unresolved.
func TestGetRunStatusUnresolvedWhileRecordKeepsChanging(t *testing.T) {
	w := newCustodyWorld(t)
	run := w.startRun(t)
	queued, running := run, run
	queued.Status = ddast.RunQueued
	script := make([]ddast.Run, 0, 2*statusReadAttempts)
	for i := 0; i < statusReadAttempts; i++ {
		script = append(script, queued, running)
	}
	w.svc.runs = &racingRuns{DASTRunStore: w.runs, script: script}
	_, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.State != ddast.OutcomeUnresolved || outcome.Reason != ddast.ReasonRecordChanging {
		t.Fatalf("outcome = %+v, want unresolved/%s", outcome, ddast.ReasonRecordChanging)
	}
}

// A recorded failure that names its cause stays readable when the run's approval row is absent, also
// from a service reopened over the same stores. The record decides that outcome, so the approval is
// never read. An interrupted run with no receipt and no approval row stays unresolved, and a run that
// does not exist is still not found.
func TestGetRunStatusReadsRecordedFailureWithoutApproval(t *testing.T) {
	w := newCustodyWorld(t)
	w.approvals.err = fmt.Errorf("%w: approval", shared.ErrNotFound)
	run := w.startRun(t)
	run.Fail("egress_unavailable", t0)
	if won, err := w.runs.FinishRun(tenantCtx(), "t1", run); err != nil || !won {
		t.Fatalf("finish run: %v %v", won, err)
	}

	reopened, err := NewService(w.runs, nil, &fakeAudit{}, fixedClock{}, &fixedIDs{})
	if err != nil {
		t.Fatal(err)
	}
	reopened.SetCustodyReader(w.evidence)
	reopened.SetApprovalOwnershipReader(w.approvals)
	for name, svc := range map[string]*Service{"original": w.svc, "reopened": reopened} {
		got, outcome, err := svc.GetRunStatus(context.Background(), "t1", run.ID)
		if err != nil {
			t.Fatalf("%s: status of a recorded failure without its approval: %v", name, err)
		}
		if got.Status != ddast.RunFailed || got.ErrorCode != "egress_unavailable" {
			t.Fatalf("%s: record = %s/%s, want failed/egress_unavailable", name, got.Status, got.ErrorCode)
		}
		if outcome.State != ddast.OutcomeFailed || outcome.Reason != ddast.ReasonRecordedFailure {
			t.Fatalf("%s: outcome = %s/%s, want failed/%s", name, outcome.State, outcome.Reason, ddast.ReasonRecordedFailure)
		}
	}
	if w.approvals.reads != 0 {
		t.Fatalf("approval read %d times for a recorded failure; want none", w.approvals.reads)
	}

	interrupted := w.startRun(t)
	if _, got, err := w.svc.GetRunStatus(tenantCtx(), "t1", interrupted.ID); err != nil || got != (ddast.Outcome{State: ddast.OutcomeUnresolved, Reason: ddast.ReasonApprovalUnread}) {
		t.Fatalf("running without an approval row: %+v, %v", got, err)
	}
	w.redeliver(t, interrupted)
	_, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", interrupted.ID)
	if err != nil {
		t.Fatalf("status of an interrupted run without its approval: %v", err)
	}
	if outcome.State != ddast.OutcomeUnresolved || outcome.Reason != ddast.ReasonApprovalUnread {
		t.Fatalf("interrupted outcome = %s/%s, want unresolved/%s", outcome.State, outcome.Reason, ddast.ReasonApprovalUnread)
	}
	if w.approvals.reads == 0 {
		t.Fatal("approval not read for an interrupted run without a receipt")
	}

	if _, _, err := w.svc.GetRunStatus(context.Background(), "t1", "run-absent"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("absent run error = %v, want not found", err)
	}
}

// A failed record with an absent or blank error code names no cause, so it is not a recorded failure.
// With only a consumption receipt and no verdict, the probe's end is unknown and the outcome stays
// unresolved on every read. With no receipt, the stored approval decides as for an interrupted run.
func TestGetRunStatusKeepsBlankFailureCodeUncertain(t *testing.T) {
	for _, tc := range []struct {
		name    string
		code    string
		receipt bool
		owner   ports.DASTApprovalOwnership
		state   ddast.OutcomeState
		reason  ddast.OutcomeReason
	}{
		{"empty code with only a receipt", "", true, ports.DASTApprovalOwnership{}, ddast.OutcomeUnresolved, ddast.ReasonConsumedNoResult},
		{"blank code with only a receipt", "  ", true, ports.DASTApprovalOwnership{}, ddast.OutcomeUnresolved, ddast.ReasonConsumedNoResult},
		{"empty code with the approval unconsumed", "", false, ports.DASTApprovalOwnership{}, ddast.OutcomeFailed, ddast.ReasonNotConsumed},
		{"empty code with legacy unbound consumption", "", false, ports.DASTApprovalOwnership{Consumed: true}, ddast.OutcomeUnresolved, ddast.ReasonLegacyCustody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCustodyWorld(t)
			run := w.startRun(t)
			if tc.receipt {
				w.sealReceipt(t, run, "t1")
			} else {
				w.approvals.owner = tc.owner
			}
			run.Fail(tc.code, t0)
			if won, err := w.runs.FinishRun(tenantCtx(), "t1", run); err != nil || !won {
				t.Fatalf("finish run: %v %v", won, err)
			}
			for read := 1; read <= 2; read++ {
				got, outcome, err := w.svc.GetRunStatus(context.Background(), "t1", run.ID)
				if err != nil {
					t.Fatalf("read %d: %v", read, err)
				}
				if got.Status != ddast.RunFailed || got.ErrorCode != tc.code {
					t.Fatalf("read %d: record = %s/%q, want failed/%q", read, got.Status, got.ErrorCode, tc.code)
				}
				if outcome.State != tc.state || outcome.Reason != tc.reason {
					t.Fatalf("read %d: outcome = %s/%s, want %s/%s", read, outcome.State, outcome.Reason, tc.state, tc.reason)
				}
				if outcome.Reason == ddast.ReasonRecordedFailure {
					t.Fatalf("read %d: a failure without a cause reads as a recorded failure", read)
				}
				if tc.receipt && outcome.ReceiptID != ports.DASTConsumptionEvidenceID(run.ID) {
					t.Fatalf("read %d: receipt id = %q", read, outcome.ReceiptID)
				}
				if !outcome.ResultID.IsZero() {
					t.Fatalf("read %d: result id without a verdict: %q", read, outcome.ResultID)
				}
			}
			if tc.receipt && w.approvals.reads != 0 {
				t.Fatalf("approval read %d times for a run with a receipt; want none", w.approvals.reads)
			}
		})
	}
}
