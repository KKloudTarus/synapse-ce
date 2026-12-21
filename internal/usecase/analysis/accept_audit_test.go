package analysis

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// acceptedEntries returns the delivered judgment.accepted audit events.
func acceptedEntries(audit *fakeAudit) []ports.AuditEntry {
	var out []ports.AuditEntry
	for _, e := range audit.entries {
		if e.Action == ports.JudgmentAcceptedAction {
			out = append(out, e)
		}
	}
	return out
}

func pendingAcceptances(store *fakeStore) []ports.PendingJudgmentAudit {
	var out []ports.PendingJudgmentAudit
	for _, p := range store.pending {
		if p.Kind == ports.JudgmentAcceptanceAudit {
			out = append(out, p)
		}
	}
	return out
}

// acceptanceSealIDs returns the evidence ids of the acceptance seals, oldest first.
func acceptanceSealIDs(sealer *fakeSealer) []shared.ID {
	var out []shared.ID
	for i, k := range sealer.kinds {
		if k == AcceptedEvidenceKind {
			out = append(out, sealer.ids[i])
		}
	}
	return out
}

func countKind(kinds []string, kind string) int {
	n := 0
	for _, k := range kinds {
		if k == kind {
			n++
		}
	}
	return n
}

// proposeNarrative proposes one ungated judgment with its proposal audit delivered.
func proposeNarrative(t *testing.T, svc *Service) judgment.Judgment {
	t.Helper()
	j, err := svc.Propose(context.Background(), "agent:s1", "e1", judgment.CapRiskNarrative, judgment.SubjectFinding, "f1", narr())
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	return j
}

// The four outcomes of an acceptance, each checked at the storage boundary: the
// judgment row, the pending outbox, the evidence seals and the delivered audit.
func TestAcceptOutcomesAtTheStorageBoundary(t *testing.T) {
	for _, tc := range []struct {
		name string
		// arrange runs after the proposal and before Accept.
		arrange func(store *fakeStore, audit *fakeAudit)
		wantErr bool
		// After the first Accept call.
		wantState       judgment.State
		wantVersion     int
		wantPending     int
		wantDelivered   int
		wantAcceptSeals int
	}{
		{
			name:      "healthy acceptance commits and delivers once",
			arrange:   func(*fakeStore, *fakeAudit) {},
			wantState: judgment.StateConfirmed, wantVersion: 2, wantPending: 0, wantDelivered: 1, wantAcceptSeals: 1,
		},
		{
			name:      "storage failure before commit leaves no accepted state and no obligation",
			arrange:   func(store *fakeStore, _ *fakeAudit) { store.acceptErr = errors.New("database unavailable") },
			wantErr:   true,
			wantState: judgment.StateProposed, wantVersion: 1, wantPending: 0, wantDelivered: 0, wantAcceptSeals: 1,
		},
		{
			name:      "delivery failure after commit keeps a durable pending obligation",
			arrange:   func(_ *fakeStore, audit *fakeAudit) { audit.fail = true },
			wantErr:   true,
			wantState: judgment.StateConfirmed, wantVersion: 2, wantPending: 1, wantDelivered: 0, wantAcceptSeals: 1,
		},
		{
			name:      "lost acknowledgement after delivery keeps the obligation for an idempotent redelivery",
			arrange:   func(store *fakeStore, _ *fakeAudit) { store.ackErr = errors.New("ack lost") },
			wantErr:   true,
			wantState: judgment.StateConfirmed, wantVersion: 2, wantPending: 1, wantDelivered: 1, wantAcceptSeals: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, sealer, audit := newSvc()
			j := proposeNarrative(t, svc)
			tc.arrange(store, audit)

			got, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Accept err = %v, wantErr %v", err, tc.wantErr)
			}
			stored := store.saved[0]
			if stored.State != tc.wantState || stored.Version != tc.wantVersion {
				t.Fatalf("stored judgment = %s v%d, want %s v%d", stored.State, stored.Version, tc.wantState, tc.wantVersion)
			}
			if n := len(pendingAcceptances(store)); n != tc.wantPending {
				t.Fatalf("pending acceptance audits = %d, want %d", n, tc.wantPending)
			}
			if n := len(acceptedEntries(audit)); n != tc.wantDelivered {
				t.Fatalf("delivered judgment.accepted events = %d, want %d", n, tc.wantDelivered)
			}
			if n := countKind(sealer.kinds, AcceptedEvidenceKind); n != tc.wantAcceptSeals {
				t.Fatalf("acceptance seals = %d, want %d", n, tc.wantAcceptSeals)
			}
			// Invariant: a confirmed judgment always has its audit either delivered or pending.
			if stored.State == judgment.StateConfirmed && len(acceptedEntries(audit))+len(pendingAcceptances(store)) == 0 {
				t.Fatal("confirmed judgment has neither a delivered audit event nor a pending obligation")
			}
			if !tc.wantErr {
				// The value returned to the caller (what a report projects) is the committed row.
				if got.Version != stored.Version || got.State != stored.State || !got.Publishable() {
					t.Fatalf("returned %s v%d publishable=%v, stored %s v%d", got.State, got.Version, got.Publishable(), stored.State, stored.Version)
				}
			}
			if tc.wantPending == 1 {
				p := pendingAcceptances(store)[0]
				if p.Version != 2 || p.Entry.Actor != "human:bob" || p.Entry.Target != j.ID.String() ||
					p.Entry.Metadata["idempotency_key"] != "judgment.accepted:"+j.ID.String()+":2" ||
					p.Entry.Metadata["engagement"] != "e1" || p.Entry.Metadata["state"] != string(judgment.StateConfirmed) {
					t.Fatalf("pending acceptance does not identify the recorded decision: %#v", p)
				}
				if seals := acceptanceSealIDs(sealer); len(seals) != 1 || p.Entry.Metadata[acceptanceEvidenceKey] != seals[0].String() {
					t.Fatalf("pending acceptance names evidence %q, want the committed seal %v", p.Entry.Metadata[acceptanceEvidenceKey], seals)
				}
			}
		})
	}
}

// After a delivery failure, the reconciler delivers exactly one audit event for the
// recorded version, and running it again adds nothing.
func TestReconcilerDeliversPendingAcceptanceOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arrange func(store *fakeStore, audit *fakeAudit)
	}{
		{"delivery failed", func(_ *fakeStore, audit *fakeAudit) { audit.fail = true }},
		{"delivered but acknowledgement lost", func(store *fakeStore, _ *fakeAudit) { store.ackErr = errors.New("ack lost") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, _, audit := newSvc()
			j := proposeNarrative(t, svc)
			tc.arrange(store, audit)
			if _, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); err == nil {
				t.Fatal("Accept must surface the incomplete delivery")
			}
			audit.fail = false
			reconciler, err := NewGovernanceReconciler(store, audit)
			if err != nil {
				t.Fatal(err)
			}
			for round := 1; round <= 2; round++ {
				if _, err := reconciler.Reconcile(context.Background(), "e1"); err != nil {
					t.Fatalf("reconcile round %d: %v", round, err)
				}
				events := acceptedEntries(audit)
				if len(events) != 1 {
					t.Fatalf("round %d: judgment.accepted events = %d, want 1", round, len(events))
				}
				if events[0].Actor != "human:bob" || events[0].Metadata["idempotency_key"] != "judgment.accepted:"+j.ID.String()+":2" {
					t.Fatalf("round %d: event does not match the recorded decision: %#v", round, events[0])
				}
				if n := len(pendingAcceptances(store)); n != 0 {
					t.Fatalf("round %d: pending acceptances = %d, want 0", round, n)
				}
			}
			if store.saved[0].Version != 2 || store.saved[0].State != judgment.StateConfirmed {
				t.Fatalf("reconciliation moved the judgment: %#v", store.saved[0])
			}
		})
	}
}

// A retry of a committed acceptance never seals or transitions again. The original
// reviewer completes the pending delivery; another reviewer is refused.
func TestAcceptRetryAfterCommit(t *testing.T) {
	for _, tc := range []struct {
		name          string
		retryBy       string
		wantErr       error
		wantPending   int
		wantDelivered int
	}{
		{name: "same reviewer completes the pending delivery", retryBy: "human:bob", wantPending: 0, wantDelivered: 1},
		{name: "another reviewer cannot claim the recorded decision", retryBy: "human:carol", wantErr: shared.ErrConflict, wantPending: 1, wantDelivered: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, sealer, audit := newSvc()
			j := proposeNarrative(t, svc)
			audit.fail = true
			if _, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); err == nil {
				t.Fatal("first Accept must report the failed delivery")
			}
			audit.fail = false

			got, err := svc.Accept(context.Background(), tc.retryBy, "e1", j.ID, j.Version)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("retry err = %v, want %v", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("retry: %v", err)
			} else if got.Version != 2 || got.State != judgment.StateConfirmed {
				t.Fatalf("retry returned %s v%d, want the committed confirmed v2", got.State, got.Version)
			}
			if store.saved[0].Version != 2 {
				t.Fatalf("retry produced a second transition: version %d", store.saved[0].Version)
			}
			if n := countKind(sealer.kinds, AcceptedEvidenceKind); n != 1 {
				t.Fatalf("retry sealed again: acceptance seals = %d", n)
			}
			if n := len(pendingAcceptances(store)); n != tc.wantPending {
				t.Fatalf("pending acceptances = %d, want %d", n, tc.wantPending)
			}
			events := acceptedEntries(audit)
			if len(events) != tc.wantDelivered {
				t.Fatalf("judgment.accepted events = %d, want %d", len(events), tc.wantDelivered)
			}
			for _, e := range events {
				if e.Actor != "human:bob" {
					t.Fatalf("delivered event names %q, want the original reviewer", e.Actor)
				}
			}
		})
	}
}

type interruptedAcceptanceAudit struct {
	*fakeAudit
	failure error
}

func (a *interruptedAcceptanceAudit) RecordOnce(ctx context.Context, entry ports.AuditEntry) error {
	if entry.Action == ports.JudgmentAcceptedAction && a.failure != nil {
		return a.failure
	}
	return a.fakeAudit.RecordOnce(ctx, entry)
}

func TestReconcilerDeliversVerdictsDuringAcceptanceFailure(t *testing.T) {
	ctx := t.Context()
	svc, store, _, audit := newSvc()
	narrative := proposeNarrative(t, svc)
	gated, err := svc.Propose(ctx, "agent:s1", "e1", judgment.CapReachability, judgment.SubjectFinding, "f2", reach())
	if err != nil {
		t.Fatal(err)
	}
	audit.fail = true
	if _, err := svc.Accept(ctx, "human:bob", "e1", narrative.ID, 1); err == nil {
		t.Fatal("expected pending acceptance")
	}
	if _, err := svc.Verify(ctx, "human:alice", "e1", gated.ID, 80, "verified", 1); err == nil {
		t.Fatal("expected pending verdict")
	}
	if len(store.pending) != 2 || store.pending[0].Kind != ports.JudgmentAcceptanceAudit || store.pending[1].Kind != ports.JudgmentVerdictAudit {
		t.Fatalf("unexpected outbox: %v", store.pending)
	}
	audit.fail = false
	sink := &interruptedAcceptanceAudit{audit, errors.New("acceptance delivery interrupted")}
	reconciler, err := NewGovernanceReconciler(store, sink)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ready, err := reconciler.Reconcile(ctx, "e1"); !ready || !errors.Is(err, sink.failure) {
			t.Fatalf("missing delivery error: %v", err)
		}
		if len(store.pending) != 1 || store.pending[0].Kind != ports.JudgmentAcceptanceAudit || countKind(audit.actions, "judgment.verdict") != 1 {
			t.Fatalf("unrelated verdict blocked or duplicated: pending=%d events=%v", len(store.pending), audit.actions)
		}
	}
	sink.failure = nil
	if ready, err := reconciler.Reconcile(ctx, "e1"); !ready || err != nil || len(store.pending) != 0 || len(acceptedEntries(audit)) != 1 {
		t.Fatalf("acceptance recovery: %v pending=%d events=%v", err, len(store.pending), audit.actions)
	}
}

func TestAcceptBindsTheValidatedVersion(t *testing.T) {
	for _, tc := range []struct {
		name           string
		version, seals int
	}{
		{"future version never reaches sealing", 2, 1},
		{"competing valid version loses the write race", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, store, sealer, audit := newSvc()
			j := proposeNarrative(t, svc)
			accept := func() {
				if _, err := svc.Accept(ctx, "human:alice", "e1", j.ID, j.Version); err != nil {
					t.Fatal(err)
				}
			}
			sealer.beforeSeal = accept
			_, err := svc.Accept(ctx, "human:bob", "e1", j.ID, tc.version)
			if !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("competing acceptance returned %v, stored v%d events=%d", err, store.saved[0].Version, len(acceptedEntries(audit)))
			}
			if tc.version != j.Version {
				if len(acceptanceSealIDs(sealer)) != 0 {
					t.Fatal("sealed a version that was never loaded")
				}
				sealer.beforeSeal = nil
				accept()
			}
			events, seals := acceptedEntries(audit), acceptanceSealIDs(sealer)
			if len(seals) != tc.seals || len(events) != 1 || events[0].Actor != "human:alice" ||
				events[0].Metadata[acceptanceEvidenceKey] != seals[0].String() || store.saved[0].Version != 2 || len(pendingAcceptances(store)) != 0 {
				t.Fatalf("version=%d seals=%v events=%v", store.saved[0].Version, seals, events)
			}
		})
	}
}

func TestAcceptRequiresProofForCompletedRetry(t *testing.T) {
	svc, store, sealer, audit := newSvc()
	j := proposeNarrative(t, svc)
	store.saved[0].State, store.saved[0].Version = judgment.StateConfirmed, 2
	if _, err := svc.Accept(t.Context(), "human:bob", "e1", j.ID, j.Version); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("claimed a legacy decision without its reviewer: %v", err)
	}
	if len(acceptanceSealIDs(sealer)) != 0 || len(acceptedEntries(audit)) != 0 {
		t.Fatal("retry without provenance wrote a decision")
	}
}

func TestAcceptRepeatAfterDeliveryChangesNothing(t *testing.T) {
	svc, store, sealer, audit := newSvc()
	j := proposeNarrative(t, svc)
	if _, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); err != nil {
		t.Fatal(err)
	}
	calls := audit.once
	if got, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); err != nil || got.Version != 2 || !got.Publishable() || audit.once != calls {
		t.Fatalf("repeat after delivery: got v%d calls=%d err=%v", got.Version, audit.once, err)
	}
	if _, err := svc.Accept(context.Background(), "human:carol", "e1", j.ID, j.Version); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("another reviewer claimed the decision: %v", err)
	}
	if store.saved[0].Version != 2 || countKind(sealer.kinds, AcceptedEvidenceKind) != 1 || len(acceptedEntries(audit)) != 1 {
		t.Fatalf("repeat changed state: version=%d seals=%d events=%d", store.saved[0].Version, countKind(sealer.kinds, AcceptedEvidenceKind), len(acceptedEntries(audit)))
	}
}

// Reviewer separation and the gated path are unchanged: a proposer cannot accept its own
// judgment, a gated judgment cannot be accepted, and neither attempt writes an obligation.
func TestAcceptKeepsReviewerSeparationAndGating(t *testing.T) {
	svc, store, sealer, _ := newSvc()
	narrative := proposeNarrative(t, svc)
	if _, err := svc.Accept(context.Background(), "agent:s1", "e1", narrative.ID, narrative.Version); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("self-accept: want ErrValidation, got %v", err)
	}
	gated, err := svc.Propose(context.Background(), "agent:s1", "e1", judgment.CapReachability, judgment.SubjectFinding, "f2", reach())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Accept(context.Background(), "human:bob", "e1", gated.ID, gated.Version); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("accept gated: want ErrValidation, got %v", err)
	}
	if n := len(pendingAcceptances(store)); n != 0 {
		t.Fatalf("rejected acceptances left %d obligations", n)
	}
	if n := countKind(sealer.kinds, AcceptedEvidenceKind); n != 0 {
		t.Fatalf("rejected acceptances sealed %d records", n)
	}
	// A stale expected version is a conflict, not a resumable retry.
	if _, err := svc.Accept(context.Background(), "human:bob", "e1", narrative.ID, narrative.Version+1); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale version: want ErrConflict, got %v", err)
	}
	if store.saved[0].State != judgment.StateProposed || store.saved[0].Version != 1 {
		t.Fatalf("stale acceptance moved the judgment: %#v", store.saved[0])
	}
}

// An attempt that seals and then rolls back is followed by a retry that seals again and
// commits. The durable obligation, and the event delivered after a restart, name the
// retry's seal and never the rolled-back one.
func TestAcceptNamesTheWinningSealAcrossRetryAndRestart(t *testing.T) {
	for _, tc := range []struct {
		name string
		// deliver completes the pending obligation on a service rebuilt over the same
		// durable store, the way a restarted process would.
		deliver func(t *testing.T, store *fakeStore, sealer *fakeSealer, audit *fakeAudit, j judgment.Judgment)
	}{
		{
			name: "governance reconciler after restart",
			deliver: func(t *testing.T, store *fakeStore, _ *fakeSealer, audit *fakeAudit, _ judgment.Judgment) {
				reconciler, err := NewGovernanceReconciler(store, audit)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := reconciler.Reconcile(context.Background(), "e1"); err != nil {
					t.Fatalf("reconcile: %v", err)
				}
			},
		},
		{
			name: "same reviewer retries on a restarted service",
			deliver: func(t *testing.T, store *fakeStore, sealer *fakeSealer, audit *fakeAudit, j judgment.Judgment) {
				restarted, err := NewService(store, sealer, audit, fakeClock{}, &fakeIDs{})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := restarted.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); err != nil {
					t.Fatalf("retry after restart: %v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, sealer, audit := newSvc()
			j := proposeNarrative(t, svc)

			// First attempt: the seal lands, the transaction rolls back.
			store.acceptErr = errors.New("database unavailable")
			if _, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); err == nil {
				t.Fatal("first Accept must report the rolled-back transaction")
			}
			store.acceptErr = nil
			if n := len(pendingAcceptances(store)); n != 0 {
				t.Fatalf("rolled-back attempt left %d obligations", n)
			}

			// Retry: a second seal, the transition commits, delivery is interrupted.
			audit.fail = true
			if _, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); err == nil {
				t.Fatal("retry must report the interrupted delivery")
			}
			seals := acceptanceSealIDs(sealer)
			if len(seals) != 2 || seals[0] == seals[1] {
				t.Fatalf("acceptance seals = %v, want two distinct seals", seals)
			}
			pending := pendingAcceptances(store)
			if len(pending) != 1 || pending[0].Entry.Metadata[acceptanceEvidenceKey] != seals[1].String() {
				t.Fatalf("pending obligation = %#v, want it to name the committed seal %s", pending, seals[1])
			}

			audit.fail = false
			tc.deliver(t, store, sealer, audit, j)
			calls := audit.once
			if got, err := svc.Accept(t.Context(), "human:bob", "e1", j.ID, j.Version); err != nil || got.Version != 2 || audit.once != calls {
				t.Fatalf("retry after reconciliation: got v%d calls=%d err=%v", got.Version, audit.once, err)
			}

			events := acceptedEntries(audit)
			if len(events) != 1 {
				t.Fatalf("judgment.accepted events = %d, want 1", len(events))
			}
			got := events[0].Metadata[acceptanceEvidenceKey]
			if got != seals[1].String() {
				t.Fatalf("delivered event names evidence %q, want the committed seal %s (rolled-back seal %s)", got, seals[1], seals[0])
			}
			if events[0].Actor != "human:bob" || events[0].Metadata["idempotency_key"] != "judgment.accepted:"+j.ID.String()+":2" {
				t.Fatalf("delivered event does not match the committed version: %#v", events[0])
			}
			if n := len(acceptanceSealIDs(sealer)); n != 2 {
				t.Fatalf("delivery after restart sealed again: acceptance seals = %d", n)
			}
			if n := len(pendingAcceptances(store)); n != 0 {
				t.Fatalf("pending acceptances after delivery = %d, want 0", n)
			}
		})
	}
}

// A sealer that returns a link without an id cannot bind the acceptance to its
// evidence, so nothing commits.
func TestAcceptRefusesASealWithoutAnEvidenceID(t *testing.T) {
	store, audit := &fakeStore{}, &fakeAudit{}
	svc, err := NewService(store, idlessSealer{}, audit, fakeClock{}, &fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	j := proposeNarrative(t, svc)
	if _, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("Accept with an id-less seal: want ErrValidation, got %v", err)
	}
	if stored := store.saved[0]; stored.State != judgment.StateProposed || stored.Version != 1 {
		t.Fatalf("judgment moved without a bound seal: %s v%d", stored.State, stored.Version)
	}
	if n := len(pendingAcceptances(store)); n != 0 {
		t.Fatalf("pending acceptances = %d, want 0", n)
	}
	if n := len(acceptedEntries(audit)); n != 0 {
		t.Fatalf("judgment.accepted events = %d, want 0", n)
	}
}

// idlessSealer seals successfully but returns a link with no id.
type idlessSealer struct{}

func (idlessSealer) Seal(context.Context, shared.ID, string, []byte, string) (evidence.Evidence, error) {
	return evidence.Evidence{}, nil
}
