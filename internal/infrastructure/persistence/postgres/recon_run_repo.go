package postgres

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const reconRunCols = `id, engagement_id, tool, target, status, stage, error, result_count, evidence_id, started_at, finished_at, containment, observed_count`

// ReconRunStore persists recon-run records.
type ReconRunStore struct{ pool *pgxpool.Pool }

// NewReconRunStore returns a store backed by the given pool.
func NewReconRunStore(pool *pgxpool.Pool) *ReconRunStore { return &ReconRunStore{pool: pool} }

var _ ports.ReconRunStore = (*ReconRunStore)(nil)

// Save upserts a run (used on create and on every stage/status update) inside the
// caller's tenant. The engagement binding is checked in the same tenant transaction
// before the write, and the row records its tenant. The conflict update itself requires
// the stored tenant and engagement to match, so a concurrent first write for the same id
// from another engagement cannot overwrite the run even when no row existed at the
// pre-check. A skipped write is classified from the stored row: a replay of an already
// terminal run by its owner is a no-op, and any other skip is refused before a
// notification is appended.
func (r *ReconRunStore) Save(ctx context.Context, run recon.Run) error {
	if !run.Status.Valid() {
		return fmt.Errorf("%w: invalid recon run status", shared.ErrValidation)
	}
	if run.Status.Terminal() && run.FinishedAt == nil {
		return fmt.Errorf("%w: terminal recon run requires finished_at", shared.ErrValidation)
	}
	if !run.ValidOutcomeCounts() {
		return fmt.Errorf("%w: inconsistent recon run result counts", shared.ErrValidation)
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return fmt.Errorf("%w: tenant context is required for recon run", shared.ErrValidation)
	}
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		var engagementName string
		if err := tx.QueryRow(ctx, `SELECT name FROM engagements WHERE id=$1 AND tenant_id=$2`, run.EngagementID, tenantID).Scan(&engagementName); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("recon engagement %s: %w", run.EngagementID, shared.ErrNotFound)
			}
			return err
		}
		// A returned row means this statement inserted the run, or updated a non-terminal run with
		// the same tenant and engagement. Either way the stored run was not terminal before.
		var written string
		err := tx.QueryRow(ctx,
			`INSERT INTO recon_runs (`+reconRunCols+`, tenant_id)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		 ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status, stage=EXCLUDED.stage,
		     error=EXCLUDED.error, result_count=EXCLUDED.result_count,
		     evidence_id=EXCLUDED.evidence_id, finished_at=EXCLUDED.finished_at,
		     containment=EXCLUDED.containment, observed_count=EXCLUDED.observed_count
		 WHERE recon_runs.status NOT IN ('succeeded','failed')
		   AND recon_runs.tenant_id = EXCLUDED.tenant_id
		   AND recon_runs.engagement_id = EXCLUDED.engagement_id
		 RETURNING id`,
			run.ID.String(), run.EngagementID.String(), run.Tool, run.Target, string(run.Status),
			run.Stage, run.Error, run.ResultCount, run.EvidenceID.String(), run.StartedAt, run.FinishedAt, run.Containment, run.ObservedCount, tenantID.String()).Scan(&written)
		if errors.Is(err, pgx.ErrNoRows) {
			return classifySkippedReconRunWrite(ctx, tx, run, tenantID)
		}
		if isRowSecurityRefusal(err) {
			// Forced row-level security hides another tenant's row from this transaction, so the
			// upsert cannot reach the WHERE above: PostgreSQL refuses the conflicting update with
			// 42501 instead. That is the same mismatch as a skipped write, and it is reported the
			// same way so a foreign caller learns nothing about the other tenant.
			return fmt.Errorf("%w: recon run engagement does not match stored run", shared.ErrValidation)
		}
		if err != nil {
			return err
		}
		if run.Status.Terminal() {
			return appendRunFinishedNotification(ctx, tx, tenantID, run.EngagementID, notification.EventReconRunFinished,
				"recon_run", run.ID.String(), "recon", string(run.Status), []string{run.Tool}, run.Target, stableReconErrorCode(run.Status, run.Stage), -1, *run.FinishedAt)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save recon run: %w", err)
	}
	return nil
}

// classifySkippedReconRunWrite explains an upsert that changed no row. The conflicting row is
// committed by now, because the insert waited on its unique key. One answer covers another
// engagement and another tenant, so a foreign caller learns nothing beyond the refusal.
func classifySkippedReconRunWrite(ctx context.Context, tx pgx.Tx, run recon.Run, tenantID shared.ID) error {
	var status, engagementID string
	var storedTenant *string
	err := tx.QueryRow(ctx, `SELECT status,engagement_id,tenant_id FROM recon_runs WHERE id=$1`, run.ID.String()).Scan(&status, &engagementID, &storedTenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: recon run engagement does not match stored run", shared.ErrValidation)
	}
	if err != nil {
		return err
	}
	if engagementID != run.EngagementID.String() || storedTenant == nil || *storedTenant != tenantID.String() {
		return fmt.Errorf("%w: recon run engagement does not match stored run", shared.ErrValidation)
	}
	if recon.Status(status).Terminal() {
		// The owner replays a run that already finished: nothing changes and nothing is notified.
		return nil
	}
	return fmt.Errorf("%w: recon run write was not applied", shared.ErrConflict)
}

func stableReconErrorCode(status recon.Status, stage string) string {
	if status != recon.StatusFailed {
		return ""
	}
	return "recon_failed"
}

// Get returns a run of the caller's tenant by id, or shared.ErrNotFound. Another tenant's run is
// not found, and a context without a tenant is refused rather than answered from every tenant.
func (r *ReconRunStore) Get(ctx context.Context, id shared.ID) (recon.Run, error) {
	var run recon.Run
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenantID, _ := shared.TenantFrom(ctx)
		var err error
		run, err = scanReconRun(tx.QueryRow(ctx, `SELECT `+reconRunCols+` FROM recon_runs WHERE id=$1 AND tenant_id=$2`, id.String(), tenantID.String()))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return recon.Run{}, fmt.Errorf("recon run %s: %w", id, shared.ErrNotFound)
	}
	if err != nil {
		return recon.Run{}, fmt.Errorf("get recon run: %w", err)
	}
	return run, nil
}

// ListByEngagement returns the caller's tenant's runs for an engagement, newest first. Another
// tenant's engagement lists nothing, and a context without a tenant is refused.
func (r *ReconRunStore) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]recon.Run, error) {
	out := []recon.Run{}
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenantID, _ := shared.TenantFrom(ctx)
		rows, err := tx.Query(ctx, `SELECT `+reconRunCols+` FROM recon_runs WHERE tenant_id=$1 AND engagement_id=$2 ORDER BY started_at DESC`,
			tenantID.String(), engagementID.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			run, err := scanReconRun(rows)
			if err != nil {
				return fmt.Errorf("scan recon run: %w", err)
			}
			out = append(out, run)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list recon runs: %w", err)
	}
	return out, nil
}

// ListStaleRunning returns runs still 'running' that started before olderThan (≤ limit),
// oldest first. Each tenant is queried under RLS, then the bounded per-tenant candidates are
// merged so an orphaned legacy row cannot starve later, resolvable runs.
func (r *ReconRunStore) ListStaleRunning(ctx context.Context, olderThan time.Time, limit int) ([]ports.StaleReconRun, error) {
	if limit <= 0 {
		limit = 100
	}
	tenants, err := listTenantIDs(ctx, r.pool, "stale recon runs")
	if err != nil {
		return nil, err
	}
	candidates := make([]ports.StaleReconRun, 0)
	for _, tenantID := range tenants {
		err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx,
				`SELECT r.id, r.engagement_id, r.tool, r.target, r.status, r.stage, r.error, r.result_count, r.evidence_id, r.started_at, r.finished_at, r.containment, r.observed_count
				 FROM recon_runs r
				 JOIN engagements e ON e.id = r.engagement_id AND e.tenant_id = $3
				 WHERE r.tenant_id = $3 AND r.status = 'running' AND r.started_at < $1
				 ORDER BY r.started_at, r.id COLLATE "C" LIMIT $2`,
				olderThan, limit, tenantID.String())
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				run, err := scanReconRun(rows)
				if err != nil {
					return fmt.Errorf("scan recon run: %w", err)
				}
				candidates = append(candidates, ports.StaleReconRun{Run: run, TenantID: tenantID})
			}
			return rows.Err()
		})
		if err != nil {
			return nil, fmt.Errorf("list stale recon runs for tenant %s: %w", tenantID, err)
		}
		sort.Slice(candidates, func(i, j int) bool {
			left, right := candidates[i].Run, candidates[j].Run
			if left.StartedAt.Equal(right.StartedAt) {
				return left.ID < right.ID
			}
			return left.StartedAt.Before(right.StartedAt)
		})
		if len(candidates) > limit {
			candidates = candidates[:limit]
		}
	}
	return candidates, nil
}

func scanReconRun(row rowScanner) (recon.Run, error) {
	var (
		run        recon.Run
		id, eng    string
		evID       string
		status     string
		finishedAt *time.Time
		observed   *int32
	)
	if err := row.Scan(&id, &eng, &run.Tool, &run.Target, &status, &run.Stage, &run.Error, &run.ResultCount, &evID, &run.StartedAt, &finishedAt, &run.Containment, &observed); err != nil {
		return recon.Run{}, err
	}
	run.ID = shared.ID(id)
	run.EngagementID = shared.ID(eng)
	run.EvidenceID = shared.ID(evID)
	run.Status = recon.Status(status)
	run.FinishedAt = finishedAt
	if observed != nil {
		count := int(*observed)
		run.ObservedCount = &count
	}
	return run, nil
}

// isRowSecurityRefusal reports whether err is PostgreSQL's 42501. It matches the SQLSTATE only: the
// message is localised through lc_messages, and the refusal carries no table or constraint field.
// shortcut: a missing grant on recon_runs (also 42501) is reported as the same validation error;
// add a pre-check if grants ever stop being applied by the migration.
func isRowSecurityRefusal(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42501"
}
