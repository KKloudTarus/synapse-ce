package memory

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func acceptanceEntry(actor string, id shared.ID) ports.AuditEntry {
	return ports.AuditEntry{
		Actor: actor, Action: ports.JudgmentAcceptedAction, Target: id.String(),
		Metadata: map[string]string{"idempotency_key": "judgment.accepted:" + id.String() + ":2"},
		At:       time.Unix(0, 0).UTC(),
	}
}

func seedNarrative(t *testing.T, st *JudgmentStore, id shared.ID) {
	t.Helper()
	j, err := judgment.New(id, "e1", judgment.CapRiskNarrative, judgment.SubjectFinding, "f1",
		judgment.RiskNarrativeClaim{Drivers: []string{"kev"}, Priority: 1}, "agent:s1", time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Save(context.Background(), j); err != nil {
		t.Fatal(err)
	}
}

func pendingOf(t *testing.T, st *JudgmentStore, kind ports.JudgmentAuditKind) []ports.PendingJudgmentAudit {
	t.Helper()
	all, err := st.ListPendingJudgmentAudits(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	var out []ports.PendingJudgmentAudit
	for _, p := range all {
		if p.Kind == kind {
			out = append(out, p)
		}
	}
	return out
}

func TestSetAcceptedStateWithAudit(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name            string
		expectedVersion int
		action          string
		wantErr         error
		wantVersion     int
		wantPending     int
	}{
		{name: "commits state and obligation together", expectedVersion: 1, action: ports.JudgmentAcceptedAction, wantVersion: 2, wantPending: 1},
		{name: "stale version writes neither", expectedVersion: 2, action: ports.JudgmentAcceptedAction, wantErr: shared.ErrConflict, wantVersion: 1},
		{name: "a non-acceptance action writes neither", expectedVersion: 1, action: "judgment.verdict", wantErr: shared.ErrValidation, wantVersion: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := NewJudgmentStore()
			seedNarrative(t, st, "j1")
			entry := acceptanceEntry("human:bob", "j1")
			entry.Action = tc.action
			got, err := st.SetAcceptedStateWithAudit(ctx, "e1", "j1", 0, judgment.StateConfirmed, tc.expectedVersion, entry)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			} else if got.Version != tc.wantVersion || got.State != judgment.StateConfirmed || got.VerifiedBy != "" || got.VerdictRationale != "" {
				t.Fatalf("result = %#v", got)
			}
			list, _ := st.ListByEngagement(ctx, "e1")
			if list[0].Version != tc.wantVersion {
				t.Fatalf("stored version = %d, want %d", list[0].Version, tc.wantVersion)
			}
			pending := pendingOf(t, st, ports.JudgmentAcceptanceAudit)
			if len(pending) != tc.wantPending {
				t.Fatalf("pending acceptances = %d, want %d", len(pending), tc.wantPending)
			}
			if tc.wantPending == 1 && (pending[0].Version != 2 || pending[0].Entry.Actor != "human:bob") {
				t.Fatalf("pending entry = %#v", pending[0])
			}
		})
	}
}

// An acceptance obligation is acknowledged only under its own kind.
func TestAcknowledgeAcceptanceByKind(t *testing.T) {
	ctx := context.Background()
	st := NewJudgmentStore()
	seedNarrative(t, st, "j1")
	if _, err := st.SetAcceptedStateWithAudit(ctx, "e1", "j1", 0, judgment.StateConfirmed, 1, acceptanceEntry("human:bob", "j1")); err != nil {
		t.Fatal(err)
	}
	if err := st.AcknowledgeJudgmentAudit(ctx, ports.JudgmentVerdictAudit, "j1", 2); err != nil {
		t.Fatal(err)
	}
	if n := len(pendingOf(t, st, ports.JudgmentAcceptanceAudit)); n != 1 {
		t.Fatalf("verdict ack cleared the acceptance obligation: pending = %d", n)
	}
	entry, pending, err := st.AcceptanceAudit(ctx, "e1", "j1", 2)
	if err != nil || !pending || entry.Actor != "human:bob" {
		t.Fatalf("pending readback: %+v, pending=%t err=%v", entry, pending, err)
	}
	entry.Metadata["idempotency_key"] = "mutated"
	if _, err := st.SetAcceptedStateWithAudit(ctx, "e1", "j1", 0, judgment.StateConfirmed, 2, acceptanceEntry("human:carol", "j1")); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("accepted a confirmed judgment: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := st.AcknowledgeJudgmentAudit(ctx, ports.JudgmentAcceptanceAudit, "j1", 2); err != nil {
			t.Fatalf("ack %d: %v", i+1, err)
		}
	}
	entry, pending, err = st.AcceptanceAudit(ctx, "e1", "j1", 2)
	if err != nil || pending || entry.Metadata["idempotency_key"] != "judgment.accepted:j1:2" {
		t.Fatalf("completed readback: %+v, pending=%t err=%v", entry, pending, err)
	}
	if _, _, err := st.AcceptanceAudit(ctx, "other", "j1", 2); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("wrong engagement readback: %v", err)
	}
	if n := len(pendingOf(t, st, ports.JudgmentAcceptanceAudit)); n != 0 {
		t.Fatalf("pending after ack = %d", n)
	}
}

// Two reviewers racing on the same version: exactly one acceptance commits, with exactly
// one obligation, and it names the winner. Run with -race.
func TestSetAcceptedStateWithAuditRace(t *testing.T) {
	ctx := context.Background()
	for round := 0; round < 50; round++ {
		st := NewJudgmentStore()
		seedNarrative(t, st, "j1")
		actors := []string{"human:bob", "human:carol"}
		errs := make([]error, len(actors))
		var wg sync.WaitGroup
		for i, actor := range actors {
			wg.Add(1)
			go func(i int, actor string) {
				defer wg.Done()
				_, errs[i] = st.SetAcceptedStateWithAudit(ctx, "e1", "j1", 0, judgment.StateConfirmed, 1, acceptanceEntry(actor, "j1"))
			}(i, actor)
		}
		wg.Wait()
		winners := 0
		winner := ""
		for i, err := range errs {
			switch {
			case err == nil:
				winners++
				winner = actors[i]
			case errors.Is(err, shared.ErrConflict):
			default:
				t.Fatalf("round %d: unexpected error %v", round, err)
			}
		}
		if winners != 1 {
			t.Fatalf("round %d: %d acceptances committed, want 1", round, winners)
		}
		pending := pendingOf(t, st, ports.JudgmentAcceptanceAudit)
		if len(pending) != 1 || pending[0].Entry.Actor != winner {
			t.Fatalf("round %d: pending = %#v, want one entry by %s", round, pending, winner)
		}
		list, _ := st.ListByEngagement(ctx, "e1")
		if list[0].Version != 2 {
			t.Fatalf("round %d: version = %d, want 2", round, list[0].Version)
		}
	}
}

// The pending payload is immutable: mutating the caller's entry after the write, or a
// list result after a read, must not change what a later retry reads.
func TestPendingAcceptanceAuditIsCopied(t *testing.T) {
	ctx := context.Background()
	const wantKey = "judgment.accepted:j1:2"
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, st *JudgmentStore, entry ports.AuditEntry)
	}{
		{name: "caller mutates its entry after the write", mutate: func(_ *testing.T, _ *JudgmentStore, entry ports.AuditEntry) {
			entry.Metadata["idempotency_key"] = "tampered"
		}},
		{name: "reader mutates a list result", mutate: func(t *testing.T, st *JudgmentStore, _ ports.AuditEntry) {
			pending := pendingOf(t, st, ports.JudgmentAcceptanceAudit)
			pending[0].Entry.Metadata["idempotency_key"] = "tampered"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := NewJudgmentStore()
			seedNarrative(t, st, "j1")
			entry := acceptanceEntry("human:bob", "j1")
			if _, err := st.SetAcceptedStateWithAudit(ctx, "e1", "j1", 0, judgment.StateConfirmed, 1, entry); err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, st, entry)
			pending := pendingOf(t, st, ports.JudgmentAcceptanceAudit)
			if len(pending) != 1 || pending[0].Entry.Metadata["idempotency_key"] != wantKey {
				t.Fatalf("pending = %#v, want idempotency_key %q", pending, wantKey)
			}
		})
	}
}
