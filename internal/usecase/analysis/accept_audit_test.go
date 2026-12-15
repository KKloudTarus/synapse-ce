package analysis

import (
	"context"
	"errors"
	"testing"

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
				if err := reconciler.Reconcile(context.Background(), "e1"); err != nil {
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

// Once the acceptance is committed and delivered, repeating the call is rejected by the
// domain (the judgment is no longer proposed) and changes nothing.
func TestAcceptRepeatAfterDeliveryChangesNothing(t *testing.T) {
	svc, store, sealer, audit := newSvc()
	j := proposeNarrative(t, svc)
	if _, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Accept(context.Background(), "human:bob", "e1", j.ID, j.Version); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("repeat after delivery: want ErrValidation, got %v", err)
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
