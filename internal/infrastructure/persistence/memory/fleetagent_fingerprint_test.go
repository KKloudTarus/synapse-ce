package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestFleetAgentStoreReplaceFingerprintRejectsInvalidChanges(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1000, 0).UTC()
	auditErr := errors.New("audit unavailable")
	for _, tc := range []struct {
		name                  string
		tenant, id            shared.ID
		state                 fleetagent.State
		previous, replacement string
		want                  error
	}{
		{"wrong tenant", "other", "agent", fleetagent.StateActive, "old", "new", shared.ErrNotFound},
		{"wrong agent", "tenant", "other", fleetagent.StateActive, "old", "new", shared.ErrNotFound},
		{"stale fingerprint", "tenant", "agent", fleetagent.StateActive, "older", "new", shared.ErrConflict},
		{"revoked", "tenant", "agent", fleetagent.StateRevoked, "old", "new", shared.ErrConflict},
		{"decommissioned", "tenant", "agent", fleetagent.StateDecommissioned, "old", "new", shared.ErrConflict},
		{"empty predecessor", "tenant", "agent", fleetagent.StateActive, "", "new", shared.ErrValidation},
		{"empty replacement", "tenant", "agent", fleetagent.StateActive, "old", "", shared.ErrValidation},
		{"unchanged", "tenant", "agent", fleetagent.StateActive, "old", "old", shared.ErrValidation},
		{"audit failure", "tenant", "agent", fleetagent.StateActive, "old", "new", auditErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := &mutatorAudit{}
			if tc.want == auditErr {
				audit.err = auditErr
			}
			store := NewFleetAgentStoreWithAudit(audit)
			agent := &fleetagent.Agent{TenantID: "tenant", ID: "agent", State: tc.state, Fingerprint: "old"}
			if err := store.CreateAgent(ctx, agent); err != nil {
				t.Fatal(err)
			}
			entry := ports.AuditEntry{Actor: "operator", Action: "agent.certificate_renewed", Target: tc.id.String(), At: now}
			if err := store.ReplaceFingerprint(ctx, tc.tenant, tc.id, tc.previous, tc.replacement, now, entry); !errors.Is(err, tc.want) {
				t.Fatalf("replace error = %v, want %v", err, tc.want)
			}
			got, err := store.GetAgent(ctx, agent.TenantID, agent.ID)
			if err != nil || got.Fingerprint != agent.Fingerprint || got.State != agent.State || !got.Audit.UpdatedAt.IsZero() || len(audit.entries) != 0 {
				t.Fatalf("rejected change affected agent or audit, read error = %v, entries = %d", err, len(audit.entries))
			}
		})
	}
}

func TestFleetAgentStoreReplaceFingerprintRequiresAudit(t *testing.T) {
	ctx := t.Context()
	store := NewFleetAgentStore()
	agent := &fleetagent.Agent{TenantID: "tenant", ID: "agent", State: fleetagent.StateActive, Fingerprint: "old"}
	if err := store.CreateAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	entry := ports.AuditEntry{Actor: "operator", Action: "agent.certificate_renewed", Target: agent.ID.String(), At: time.Unix(1000, 0)}
	if err := store.ReplaceFingerprint(ctx, agent.TenantID, agent.ID, "old", "new", entry.At, entry); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("missing audit logger error = %v, want validation error", err)
	}
	got, err := store.GetAgent(ctx, agent.TenantID, agent.ID)
	if err != nil || got.Fingerprint != agent.Fingerprint {
		t.Fatalf("unaudited replacement changed agent, read error = %v", err)
	}
}

func TestFleetAgentStoreReplaceFingerprintAuditsOneWinner(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1000, 0).UTC()
	audit := &mutatorAudit{}
	store := NewFleetAgentStoreWithAudit(audit)
	agent := &fleetagent.Agent{TenantID: "tenant", ID: "agent", State: fleetagent.StateStale, Fingerprint: "old"}
	if err := store.CreateAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, replacement := range []string{"first", "second"} {
		go func() {
			entry := ports.AuditEntry{Actor: "operator", Action: "agent.certificate_renewed", Target: agent.ID.String(), At: now,
				Metadata: map[string]string{"fingerprint": replacement}}
			<-start
			results <- store.ReplaceFingerprint(ctx, agent.TenantID, agent.ID, agent.Fingerprint, replacement, now, entry)
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first != nil && second == nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, shared.ErrConflict) {
		t.Fatalf("concurrent renewals = %v and %v, want one success and one conflict", first, second)
	}
	got, err := store.GetAgent(ctx, agent.TenantID, agent.ID)
	if err != nil || len(audit.entries) != 1 || got.Fingerprint != audit.entries[0].Metadata["fingerprint"] ||
		got.State != agent.State || !got.Audit.UpdatedAt.Equal(now) || !got.LastSeenAt.IsZero() {
		t.Fatalf("stored change and audit disagree, read error = %v, entries = %d", err, len(audit.entries))
	}
}
