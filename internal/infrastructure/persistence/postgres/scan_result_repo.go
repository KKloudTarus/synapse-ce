package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ScanResultStore caches the latest full scan result (JSON) per engagement.
type ScanResultStore struct{ pool *pgxpool.Pool }

// NewScanResultStore returns a store backed by the given pool.
func NewScanResultStore(pool *pgxpool.Pool) *ScanResultStore { return &ScanResultStore{pool: pool} }

var _ ports.ConditionalScanResultStore = (*ScanResultStore)(nil)

// SaveResultIfUnchanged writes result in one statement that also checks the cached
// row still equals expected (or is still absent when expectedPresent is false), so
// a result written by another scan in between is never replaced. Like SaveResult and
// LatestResult it runs on the raw pool: scan_results has no tenant column and no row
// security, so a tenant-bound transaction would add nothing to the statement.
func (r *ScanResultStore) SaveResultIfUnchanged(ctx context.Context, engagementID shared.ID, expected []byte, expectedPresent bool, result []byte) (bool, error) {
	var (
		tag pgconn.CommandTag
		err error
	)
	if expectedPresent {
		tag, err = r.pool.Exec(ctx,
			`UPDATE scan_results SET result = $3, created_at = now()
			 WHERE engagement_id = $1 AND result = $2::jsonb`,
			engagementID.String(), expected, result)
	} else {
		tag, err = r.pool.Exec(ctx,
			`INSERT INTO scan_results (engagement_id, result, created_at) VALUES ($1, $2, now())
			 ON CONFLICT (engagement_id) DO NOTHING`,
			engagementID.String(), result)
	}
	if err != nil {
		return false, fmt.Errorf("save scan result if unchanged: %w", err)
	}
	return tag.RowsAffected() == 1, nil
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
