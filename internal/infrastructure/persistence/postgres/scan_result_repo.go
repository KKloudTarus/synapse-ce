package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ScanResultStore caches the latest full scan result (JSON) per engagement.
type ScanResultStore struct{ pool *pgxpool.Pool }

// NewScanResultStore returns a store backed by the given pool.
func NewScanResultStore(pool *pgxpool.Pool) *ScanResultStore { return &ScanResultStore{pool: pool} }

var _ ports.ConditionalScanResultStore = (*ScanResultStore)(nil)

// SaveActive replaces the active row through an upsert. Lock by the stable
// tenant/engagement key, then compare the identity read after any concurrent
// replacement finishes. FOR SHARE keeps that row stable through the cache CAS.
func (r *ScanResultStore) SaveResultIfUnchanged(ctx context.Context, admitted importedsbom.Metadata, expected []byte, expectedPresent bool, result []byte) (bool, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok || tenantID != admitted.TenantID || admitted.EngagementID.IsZero() || admitted.ID.IsZero() || admitted.SHA256 == "" {
		return false, fmt.Errorf("%w: active imported result identity is required", shared.ErrValidation)
	}
	var wrote bool
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		var id, digest string
		err := tx.QueryRow(ctx, `SELECT id,sha256 FROM imported_sboms
			WHERE tenant_id=$1 AND engagement_id=$2 FOR SHARE`,
			tenantID.String(), admitted.EngagementID.String()).Scan(&id, &digest)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock active imported SBOM: %w", err)
		}
		if id != admitted.ID.String() || digest != admitted.SHA256 {
			return nil
		}
		var tag pgconn.CommandTag
		if expectedPresent {
			tag, err = tx.Exec(ctx,
				`UPDATE scan_results SET result = $3, created_at = now()
				 WHERE engagement_id = $1 AND result = $2::jsonb`,
				admitted.EngagementID.String(), expected, result)
		} else {
			tag, err = tx.Exec(ctx,
				`INSERT INTO scan_results (engagement_id, result, created_at) VALUES ($1, $2, now())
				 ON CONFLICT (engagement_id) DO NOTHING`,
				admitted.EngagementID.String(), result)
		}
		if err != nil {
			return fmt.Errorf("save scan result if unchanged: %w", err)
		}
		wrote = tag.RowsAffected() == 1
		return nil
	})
	return wrote && err == nil, err
}

// SaveResult upserts the engagement's latest scan result JSON.
func (r *ScanResultStore) SaveResult(ctx context.Context, engagementID shared.ID, result []byte) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO scan_results (engagement_id, result, created_at) VALUES ($1, $2, now())
		 ON CONFLICT (engagement_id) DO UPDATE SET result = EXCLUDED.result, created_at = EXCLUDED.created_at`,
		engagementID.String(), result)
	if err != nil {
		return fmt.Errorf("save scan result: %w", err)
	}
	return nil
}

// LatestResult returns the engagement's cached scan result, or shared.ErrNotFound.
func (r *ScanResultStore) LatestResult(ctx context.Context, engagementID shared.ID) ([]byte, error) {
	var data []byte
	err := r.pool.QueryRow(ctx, `SELECT result FROM scan_results WHERE engagement_id=$1`, engagementID.String()).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("scan result for %s: %w", engagementID, shared.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("load scan result: %w", err)
	}
	return data, nil
}
