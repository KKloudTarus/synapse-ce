package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestFleetAgentRepositoryReplaceFingerprint(t *testing.T) {
	f := newRLS817Fixture(t)
	repo := NewFleetAgentRepository(f.runtime)
	ctx := context.Background()
	now := time.Unix(1000, 0).UTC()
	agent, err := fleetagent.NewAgent("renew-agent", rls817TenantA, "host", "linux", "", "", nil, "token-hash", now)
	if err != nil {
		t.Fatal(err)
	}
	agent.AttestCertificate("old")
	if err := repo.CreateAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.owner.Exec(ctx, `DELETE FROM fleet_agents WHERE tenant_id=$1 AND id=$2`, agent.TenantID.String(), agent.ID.String()); err != nil {
			t.Errorf("clean up agent: %v", err)
		}
	})
	at := now.Add(time.Hour)
	entry := ports.AuditEntry{Actor: "operator", Action: "agent.certificate_renewed", Target: agent.ID.String(), At: at}
	if err := repo.ReplaceFingerprint(ctx, rls817TenantB, agent.ID, "old", "new", at, entry); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("foreign tenant error = %v, want not found", err)
	}
	// The audit writer rejects keys that collide after UTF-8 normalization.
	invalid := entry
	invalid.Metadata = map[string]string{"a\xff": "1", "a\xfe": "2"}
	if err := repo.ReplaceFingerprint(ctx, agent.TenantID, agent.ID, "old", "new", at, invalid); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("audit failure = %v, want validation error", err)
	}
	got, err := repo.GetAgent(ctx, agent.TenantID, agent.ID)
	if err != nil || got.Fingerprint != "old" || !got.Audit.UpdatedAt.Equal(now) {
		t.Fatalf("audit failure did not roll back agent update, read error = %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	for _, replacement := range []string{"first", "second"} {
		go func() {
			e := entry
			e.Metadata = map[string]string{"fingerprint": replacement}
			<-start
			results <- repo.ReplaceFingerprint(ctx, agent.TenantID, agent.ID, "old", replacement, at, e)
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
	got, err = repo.GetAgent(ctx, agent.TenantID, agent.ID)
	if err != nil || !got.Audit.UpdatedAt.Equal(at) || !got.LastSeenAt.Equal(now) || got.TokenHash != agent.TokenHash {
		t.Fatalf("unexpected renewed agent state, read error = %v", err)
	}
	if err := repo.Decommission(ctx, agent.TenantID, agent.ID, at); err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplaceFingerprint(ctx, agent.TenantID, agent.ID, got.Fingerprint, "next", at, entry); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("decommissioned agent error = %v, want conflict", err)
	}
	if err := repo.Revoke(ctx, agent.TenantID, agent.ID, "operator", "retired", at); err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplaceFingerprint(ctx, agent.TenantID, agent.ID, got.Fingerprint, "next", at, entry); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("revoked agent error = %v, want conflict", err)
	}
	var count int
	var fingerprint string
	if err := f.owner.QueryRow(ctx, `SELECT count(*), COALESCE(max(metadata->>'fingerprint'), '')
		FROM audit_log WHERE tenant_id=$1 AND action=$2 AND target=$3 AND hash_version=2 AND hash IS NOT NULL`,
		agent.TenantID.String(), entry.Action, entry.Target).Scan(&count, &fingerprint); err != nil {
		t.Fatal(err)
	}
	if count != 1 || fingerprint != got.Fingerprint {
		t.Fatalf("expected a single tenant audit for the winning replacement, got %d records", count)
	}
}
