package postgres

import (
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/jackc/pgx/v5"
)

func TestCorrelationPendingMaintainsTenantAndRejectsRuntimeWrites(t *testing.T) {
	f := newIdentityFixture(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	seedBacklogEngagement(t, f, "tenant-a", "eng-a", now.Add(-48*time.Hour), now)
	seedBacklogEngagement(t, f, "tenant-b", "eng-b", now.Add(-48*time.Hour))
	seedCheckpoint(t, f, "tenant-a", "eng-a", false, correlation.SourcePosition{RecordedAt: now, ID: "d001"}, now.Add(-time.Hour))
	assignStored(t, f, "eng-a", "d001")
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	if err := WithContextTenant(ctx, f.runtime, func(tx pgx.Tx) error {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM correlation_pending_detections`).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			t.Errorf("tenant A pending = %d, want 1", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`DELETE FROM correlation_pending_detections WHERE tenant_id='tenant-a'`,
		`UPDATE correlation_pending_detections SET recorded_at=now() WHERE tenant_id='tenant-a'`,
		`INSERT INTO correlation_pending_detections VALUES ('tenant-a','eng-a','fake',now())`,
	} {
		if err := WithContextTenant(ctx, f.runtime, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, query)
			return err
		}); err == nil {
			t.Fatalf("runtime role executed %q", query)
		}
	}

	// Retention deletion removes the marker in the same transaction.
	ctxB := shared.WithTenant(t.Context(), "tenant-b")
	if _, err := NewDetectionRecordRepository(f.runtime).DeleteDetection(ctxB, "eng-b", "d000"); err != nil {
		t.Fatalf("delete detection: %v", err)
	}
	if err := WithContextTenant(ctxB, f.runtime, func(tx pgx.Tx) error {
		var count int
		if err := tx.QueryRow(ctxB, `SELECT count(*) FROM correlation_pending_detections`).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			t.Errorf("deleted detection left %d pending markers", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	repo := NewCorrelationStateRepository(f.runtime)
	upper := correlation.SourcePosition{RecordedAt: now, ID: "d001"}
	if found, err := repo.HasLateCorrelationDetection(ctx, "eng-a", upper, now); err != nil || !found {
		t.Fatalf("late detection = %v, %v, want true", found, err)
	}
	assignStored(t, f, "eng-a", "d000")
	// Assignment or deletion can race a backfill. Stale markers must not create work.
	if _, err := f.admin.Exec(ctx, `INSERT INTO correlation_pending_detections
        SELECT tenant_id,engagement_id,id,recorded_at FROM detections WHERE tenant_id='tenant-a' AND engagement_id='eng-a' AND id='d000'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO correlation_pending_detections VALUES ('tenant-a','eng-a','deleted', now() - interval '1 day')`); err != nil {
		t.Fatal(err)
	}
	if found, err := repo.HasLateCorrelationDetection(ctx, "eng-a", upper, now); err != nil || found {
		t.Fatalf("stale pending marker = %v, %v, want false", found, err)
	}
	if got, err := repo.ListCorrelationBacklog(ctx); err != nil || len(got) != 0 {
		t.Fatalf("stale marker backlog = %v, %v, want empty", got, err)
	}
}
