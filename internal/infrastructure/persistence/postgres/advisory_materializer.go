package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilityintel"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilitysource"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type AdvisoryMaterializer struct{ pool *pgxpool.Pool }

func NewAdvisoryMaterializer(pool *pgxpool.Pool) *AdvisoryMaterializer {
	return &AdvisoryMaterializer{pool: pool}
}

var _ ports.AdvisoryMaterializer = (*AdvisoryMaterializer)(nil)
var _ ports.SourceSnapshotPublisher = (*AdvisoryMaterializer)(nil)
var _ ports.PublishedSourceSnapshotReader = (*AdvisoryMaterializer)(nil)
var _ ports.BoundedCurrentSourceRecordIDs = (*AdvisoryMaterializer)(nil)
var _ ports.AuthoritativeSourceSnapshotStore = (*AdvisoryMaterializer)(nil)
var _ ports.AdvisoryStore = (*AdvisoryMaterializer)(nil)
var _ ports.AdvisoryEvaluationCheckpointStore = (*AdvisoryMaterializer)(nil)
var _ ports.VulnerabilityAdvisoryReadStore = (*AdvisoryMaterializer)(nil)
var _ ports.VulnerabilityAdvisoryImpactReadStore = (*AdvisoryMaterializer)(nil)
var _ ports.VulnerabilityCoverageReadStore = (*AdvisoryMaterializer)(nil)

func (r *AdvisoryMaterializer) CurrentSourceRecordIDs(ctx context.Context, sourceID string, yield func(string) error) error {
	return r.currentSourceRecordIDs(ctx, sourceID, 0, true, yield)
}

func (r *AdvisoryMaterializer) CurrentSourceRecordIDsBounded(ctx context.Context, sourceID string, limit int, yield func(string) error) error {
	if limit <= 0 {
		return fmt.Errorf("%w: source record limit is required", shared.ErrValidation)
	}
	return r.currentSourceRecordIDs(ctx, sourceID, limit, false, yield)
}

func (r *AdvisoryMaterializer) currentSourceRecordIDs(ctx context.Context, sourceID string, limit int, includeAbsenceRetirements bool, yield func(string) error) error {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" || yield == nil {
		return fmt.Errorf("%w: source id and callback are required", shared.ErrValidation)
	}
	query := `SELECT record_id FROM advisory_observations WHERE source_id=$1 AND is_current`
	args := []any{sourceID}
	if !includeAbsenceRetirements {
		query += ` AND NOT absence_retirement`
	}
	query += ` ORDER BY record_id COLLATE "C"`
	if limit > 0 {
		// Read one extra row before invoking the callback. A caller must never publish
		// a prefix of an authoritative source membership as though it were complete.
		query += ` LIMIT $2`
		args = append(args, limit+1)
	}
	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("list current source observations: %w", err)
	}
	defer rows.Close()
	recordIDs := make([]string, 0, limit)
	for rows.Next() {
		var recordID string
		if err := rows.Scan(&recordID); err != nil {
			return fmt.Errorf("scan current source observation: %w", err)
		}
		recordIDs = append(recordIDs, recordID)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if limit > 0 && len(recordIDs) > limit {
		return fmt.Errorf("%w: current source records exceed %d", shared.ErrValidation, limit)
	}
	for _, recordID := range recordIDs {
		if err := yield(recordID); err != nil {
			return err
		}
	}
	return nil
}

type canonicalRevisionEnvelope struct {
	Version int                `json:"version"`
	Value   advisory.Canonical `json:"canonical"`
}

type advisoryRevisionSyncRunLink struct {
	AdvisoryID string
	Revision   int64
	SyncRunID  shared.ID
}

func (r *AdvisoryMaterializer) Materialize(ctx context.Context, records []advisory.ObservationRecord) (advisory.MaterializationResult, error) {
	return retryAdvisoryDeadlocks(ctx, func() (advisory.MaterializationResult, error) {
		return r.materializeOnce(ctx, records)
	})
}

type advisoryCommitError struct{ err error }

func (e advisoryCommitError) Error() string {
	return "commit advisory materialization: " + e.err.Error()
}
func (e advisoryCommitError) Unwrap() error { return e.err }

func retryAdvisoryDeadlocks(ctx context.Context, attempt func() (advisory.MaterializationResult, error)) (advisory.MaterializationResult, error) {
	for n := 0; ; n++ {
		if err := ctx.Err(); err != nil {
			return advisory.MaterializationResult{}, err
		}
		result, err := attempt()
		var commitErr advisoryCommitError
		var pgErr *pgconn.PgError
		if err == nil || errors.As(err, &commitErr) || !errors.As(err, &pgErr) || pgErr.Code != "40P01" || n == 2 {
			return result, err
		}
	}
}

// advisoryWriteIdleTimeout is how long the server keeps the transaction of a streamed record without a statement. The
// writer does nothing slow between its statements.
const advisoryWriteIdleTimeout = "60s"

func (r *AdvisoryMaterializer) materializeOnce(ctx context.Context, records []advisory.ObservationRecord) (advisory.MaterializationResult, error) {
	if err := advisory.ValidateBatch(records); err != nil {
		return advisory.MaterializationResult{}, fmt.Errorf("validate advisory batch: %w", err)
	}
	normalized, identityIDs, err := normalizeObservationBatch(records)
	if err != nil {
		return advisory.MaterializationResult{}, err
	}
	syncRunIDs := observationSyncRunIDs(normalized)
	tenantID, hasTenant := shared.TenantFrom(ctx)
	if len(syncRunIDs) > 0 && !hasTenant {
		return advisory.MaterializationResult{}, fmt.Errorf("%w: sync run provenance requires tenant context", shared.ErrValidation)
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return advisory.MaterializationResult{}, fmt.Errorf("begin advisory materialization: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockActiveAdvisoryRuns(ctx, tx, tenantID, syncRunIDs); err != nil {
		return advisory.MaterializationResult{}, err
	}

	if err := lockRecordIdentities(ctx, tx, normalized, identityIDs); err != nil {
		return advisory.MaterializationResult{}, err
	}
	result, links, err := r.materializeConnected(ctx, tx, normalized, identityIDs, false)
	if err != nil {
		return advisory.MaterializationResult{}, err
	}
	if err := insertAdvisoryRevisionSyncRunLinks(ctx, tx, tenantID, links); err != nil {
		return advisory.MaterializationResult{}, err
	}
	if err := clearWithheldDocuments(ctx, tx, normalized); err != nil {
		return advisory.MaterializationResult{}, err
	}

	if err := lockActiveSourcesForCommit(ctx, tx, syncRunIDs, false); err != nil {
		return advisory.MaterializationResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return advisory.MaterializationResult{}, advisoryCommitError{err}
	}
	return result, nil
}

// Both accepted and withheld writes must lock the originating runs in their own transaction.
func lockActiveAdvisoryRuns(ctx context.Context, tx pgx.Tx, tenantID shared.ID, syncRunIDs []shared.ID) error {
	if len(syncRunIDs) == 0 {
		return nil
	}
	// The transaction locks its run. The timeout ends it if the host of the worker is lost, so another worker can go on.
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant',$1,true), set_config('idle_in_transaction_session_timeout',$2,true)`,
		tenantID.String(), advisoryWriteIdleTimeout); err != nil {
		return fmt.Errorf("set advisory provenance tenant: %w", err)
	}
	for _, runID := range syncRunIDs {
		// The worker of a stale run can still be active after a long download. Once the run has ended, it must not
		// write older records over those of the next run. The lock keeps the run from ending before this write does.
		var active, enabled bool
		err := tx.QueryRow(ctx, `SELECT runs.state IN ('queued','running'), sources.enabled AND NOT sources.archived FROM vulnerability_sync_runs runs
		JOIN vulnerability_sources sources ON sources.id=runs.source_id
		JOIN jobs ON jobs.id=runs.durable_job_id AND jobs.tenant_id=$2
		WHERE runs.id=$1 FOR SHARE OF runs`, runID.String(), tenantID.String()).Scan(&active, &enabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("sync run %s: %w", runID, shared.ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("verify sync run %s: %w", runID, err)
		}
		if !active {
			return fmt.Errorf("%w: sync run %s has ended", shared.ErrConflict, runID)
		}
		if !enabled {
			return fmt.Errorf("%w: the source of sync run %s is disabled or archived", shared.ErrConflict, runID)
		}
	}

	return nil
}

// Source changes skip locked runs. A write that was already in flight
// must therefore recheck the source under a share lock just before commit.
// This lets disable proceed during a long publication. A receipt can only
// authorize checkpoint recovery, never the transaction creating the receipt.
func lockActiveSourcesForCommit(ctx context.Context, tx pgx.Tx, runIDs []shared.ID, allowPublished bool) error {
	if len(runIDs) == 0 {
		return nil
	}
	ids := make([]string, len(runIDs))
	for i, id := range runIDs {
		ids[i] = id.String()
	}
	var active int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM (
        SELECT s.id FROM vulnerability_sync_runs r JOIN vulnerability_sources s ON s.id=r.source_id
        WHERE r.id=ANY($1::text[]) AND ((s.enabled AND NOT s.archived) OR
            ($2 AND EXISTS (SELECT 1 FROM vulnerability_source_snapshot_publications p WHERE p.sync_run_id=r.id)))
        ORDER BY s.id FOR SHARE OF s
    ) locked`, ids, allowPublished).Scan(&active)
	if err != nil {
		return fmt.Errorf("lock sources before sync commit: %w", err)
	}
	if active != len(ids) {
		return fmt.Errorf("%w: sync source disabled or archived before commit", shared.ErrConflict)
	}
	return nil
}

// MaterializeSourceSnapshot atomically publishes one complete source view. Independent
// records are materialized separately inside one transaction because they need not
// share identities, while any error rolls the full source change back.
func (r *AdvisoryMaterializer) MaterializeSourceSnapshot(ctx context.Context, records []advisory.ObservationRecord) ([]advisory.MaterializationResult, error) {
	return r.materializeSourceSnapshot(ctx, ports.SourceSnapshotPublication{}, records)
}

// PublishSourceSnapshot atomically commits a complete source view with a receipt that
// preserves its provider checkpoint and exact revision results for durable recovery.
func (r *AdvisoryMaterializer) PublishSourceSnapshot(ctx context.Context, publication ports.SourceSnapshotPublication, records []advisory.ObservationRecord) ([]advisory.MaterializationResult, error) {
	if publication.SyncRunID.IsZero() {
		return nil, fmt.Errorf("%w: source snapshot publication requires a sync run", shared.ErrValidation)
	}
	return r.materializeSourceSnapshot(ctx, publication, records)
}

func (r *AdvisoryMaterializer) materializeSourceSnapshot(ctx context.Context, publication ports.SourceSnapshotPublication, records []advisory.ObservationRecord) ([]advisory.MaterializationResult, error) {
	normalized, _, err := normalizeSourceSnapshot(records)
	if err != nil {
		return nil, err
	}
	syncRunIDs := observationSyncRunIDs(normalized)
	tenantID, hasTenant := shared.TenantFrom(ctx)
	if !publication.SyncRunID.IsZero() {
		if !hasTenant {
			return nil, fmt.Errorf("%w: source snapshot publication requires tenant context", shared.ErrValidation)
		}
		if len(syncRunIDs) != 1 || syncRunIDs[0] != publication.SyncRunID {
			return nil, fmt.Errorf("%w: source snapshot records do not match their publication run", shared.ErrValidation)
		}
	}
	if len(syncRunIDs) > 0 && !hasTenant {
		return nil, fmt.Errorf("%w: sync run provenance requires tenant context", shared.ErrValidation)
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, fmt.Errorf("begin advisory source snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if len(syncRunIDs) > 0 {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant',$1,true)`, tenantID.String()); err != nil {
			return nil, fmt.Errorf("set advisory provenance tenant: %w", err)
		}
		for _, runID := range syncRunIDs {
			var sourceID, adapterType string
			var active bool
			// The lock keeps the run from ending before the snapshot is published.
			if err := tx.QueryRow(ctx, `SELECT runs.source_id,runs.adapter_type,
					runs.state IN ('queued','running') AND sources.enabled AND NOT sources.archived
				FROM vulnerability_sync_runs runs
				JOIN vulnerability_sources sources ON sources.id=runs.source_id
				JOIN jobs ON jobs.id=runs.durable_job_id AND jobs.tenant_id=$2
				WHERE runs.id=$1 FOR SHARE OF runs`, runID.String(), tenantID.String()).Scan(&sourceID, &adapterType, &active); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return nil, fmt.Errorf("sync run %s: %w", runID, shared.ErrNotFound)
				}
				return nil, fmt.Errorf("verify sync run %s: %w", runID, err)
			}
			if sourceID != normalized[0].Observation.SourceID || adapterType != normalized[0].Observation.SourceType {
				return nil, fmt.Errorf("%w: source snapshot does not match its sync run", shared.ErrValidation)
			}
			if !active {
				return nil, fmt.Errorf("%w: sync run %s has ended or its source is disabled", shared.ErrConflict, runID)
			}
		}
	}
	if !publication.SyncRunID.IsZero() {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM vulnerability_source_snapshot_publications WHERE sync_run_id=$1
		)`, publication.SyncRunID.String()).Scan(&exists); err != nil {
			return nil, fmt.Errorf("check source snapshot publication: %w", err)
		}
		if exists {
			return nil, fmt.Errorf("%w: source snapshot publication already exists", shared.ErrConflict)
		}
	}
	sourceType := normalized[0].Observation.SourceType
	if sourceType != string(vulnerabilitysource.AdapterOVAL) && sourceType != string(vulnerabilitysource.AdapterCSAF) {
		return nil, fmt.Errorf("%w: unsupported authoritative source adapter %q", shared.ErrValidation, sourceType)
	}
	// A complete source can carry tens of thousands of independent identities. Taking one
	// transaction-scoped advisory lock per identity exhausts PostgreSQL's shared lock table at
	// real feed cardinality. Serialize the rare atomic snapshot publication against every
	// observation writer with one table lock instead. Older writers do not know about this
	// application-level lock, but they touch advisory_observations and acquire PostgreSQL's
	// RowExclusiveLock, which conflicts with this ShareRowExclusiveLock during a rolling upgrade.
	// Reads retain AccessShareLock compatibility and remain available throughout publication.
	// Bound the wait for the table lock and the duration of any single statement. Without a
	// lock_timeout the publication can sit behind a pre-existing writer for the whole publication
	// lease, holding its source lock while making no progress; failing fast instead lets the run retire
	// and be retried cleanly. statement_timeout bounds a pathological individual statement for the same
	// reason. Both are LOCAL, so they revert with the transaction and never leak to other sessions.
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '30s'`); err != nil {
		return nil, fmt.Errorf("bound authoritative publication lock wait: %w", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '10min'`); err != nil {
		return nil, fmt.Errorf("bound authoritative publication statement time: %w", err)
	}
	// Each chunk looks up observations by their ids, also those that the chunks before it wrote. PostgreSQL keeps new
	// entries of that index in a list that every lookup reads in full, so without a limit the time of a chunk grows with
	// the number of chunks. It also has no statistics on the ids and would scan the table instead of using the index.
	// Approximate GIN searches could omit another source's observations.
	if _, err := tx.Exec(ctx, `SET LOCAL gin_fuzzy_search_limit = 0`); err != nil {
		return nil, fmt.Errorf("require exact snapshot index lookups: %w", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL gin_pending_list_limit = '64kB'`); err != nil {
		return nil, fmt.Errorf("bound authoritative publication index list: %w", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL plan_cache_mode = 'force_generic_plan'`); err != nil {
		return nil, fmt.Errorf("fix authoritative publication plans: %w", err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE advisory_observations IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, fmt.Errorf("lock authoritative advisory publication: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT record_id, identity_ids, normalized_payload->>'SourceType' FROM advisory_observations WHERE source_id=$1 AND is_current AND NOT absence_retirement`, normalized[0].Observation.SourceID)
	if err != nil {
		return nil, fmt.Errorf("list authoritative source identities: %w", err)
	}
	for rows.Next() {
		var recordID, sourceType string
		var identities []string
		if err := rows.Scan(&recordID, &identities, &sourceType); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan authoritative source identity: %w", err)
		}
		if sourceType != normalized[0].Observation.SourceType {
			rows.Close()
			return nil, fmt.Errorf("%w: authoritative source contains an observation from another adapter", shared.ErrValidation)
		}
		if len(identities) != 1 || identities[0] != recordID {
			rows.Close()
			return nil, fmt.Errorf("%w: authoritative source record has legacy aliases", shared.ErrValidation)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate authoritative source identities: %w", err)
	}
	rows.Close()
	// A complete snapshot is materialized in bounded chunks rather than one record at a time. The
	// per-record path costs roughly five round-trips each, which at the 81,920-change cap exceeded the
	// publication deadline while holding the table lock, so a maximum-size snapshot could never commit and
	// every attempt starved ordinary writers.
	//
	// Batching makes that fast for the independent majority, but it does not by itself bound the worst
	// case: records already linked by existing alias rows take the per-identity closure path, and nothing
	// limits how many of those one snapshot may contain. The remaining-deadline check below therefore makes
	// the guarantee structural instead of probabilistic. Rather than starting a chunk it may not finish,
	// the publication abandons the attempt while the table lock is still young, so the run retires and can
	// be retried instead of burning the whole lease and blocking writers for its duration.
	results := make([]advisory.MaterializationResult, 0, len(normalized))
	links := make([]advisoryRevisionSyncRunLink, 0, len(normalized))
	chunks := 0
	started := time.Now()
	for start := 0; start < len(normalized); start += advisory.MaxMaterializationBatch {
		end := start + advisory.MaxMaterializationBatch
		if end > len(normalized) {
			end = len(normalized)
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("authoritative source snapshot deadline reached after %d of %d records: %w", start, len(normalized), err)
		}
		if deadline, ok := ctx.Deadline(); ok && chunks > 0 {
			if err := snapshotBudgetExhausted(time.Since(started), chunks, time.Until(deadline), start, len(normalized)); err != nil {
				return nil, err
			}
		}
		chunkResults, chunkLinks, err := r.materializeSnapshotChunk(ctx, tx, normalized[start:end])
		if err != nil {
			return nil, err
		}
		chunks++
		results = append(results, chunkResults...)
		links = append(links, chunkLinks...)
	}
	if err := insertAdvisoryRevisionSyncRunLinks(ctx, tx, tenantID, links); err != nil {
		return nil, err
	}
	if !publication.SyncRunID.IsZero() {
		if _, err := tx.Exec(ctx, `INSERT INTO vulnerability_source_snapshot_publications(
			sync_run_id,source_id,adapter_type,next_checkpoint,result_count
		) VALUES($1,$2,$3,$4::jsonb,$5)`, publication.SyncRunID.String(), normalized[0].Observation.SourceID,
			normalized[0].Observation.SourceType, publication.NextCheckpoint, len(results)); err != nil {
			return nil, fmt.Errorf("record source snapshot publication: %w", err)
		}
		if err := insertSourceSnapshotResults(ctx, tx, publication.SyncRunID, results); err != nil {
			return nil, err
		}
	}
	if err := lockActiveSourcesForCommit(ctx, tx, syncRunIDs, false); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit advisory source snapshot: %w", err)
	}
	return results, nil
}

// snapshotBudgetExhausted reports whether the next chunk should be refused because the publication cannot
// finish it inside its remaining deadline. The next chunk is projected from the average cost of the chunks
// already committed; refusing to start one it cannot finish keeps the failure attributable and the table-lock
// hold short.
//
// Running out of lease budget is a bounded timing failure, not invalid input, so the error reports
// context.DeadlineExceeded. That distinction is load-bearing rather than cosmetic: the caller retires a
// deadline abort for retry on a fresh lease, while a validation error marks the sync run permanently failed.
// Reporting this as a validation error would make a snapshot that is merely large terminally unpublishable.
func snapshotBudgetExhausted(elapsed time.Duration, chunks int, remaining time.Duration, done, total int) error {
	if chunks <= 0 {
		return nil // no committed chunk yet, so there is no measured cost to project from
	}
	projected := elapsed / time.Duration(chunks)
	if remaining >= projected {
		return nil
	}
	return fmt.Errorf("authoritative source snapshot needs about %s for its next batch but only %s of its deadline remains after %d of %d records: %w",
		projected.Round(time.Millisecond), remaining.Round(time.Millisecond), done, total, context.DeadlineExceeded)
}

func (r *AdvisoryMaterializer) PublishedSourceSnapshot(ctx context.Context, syncRunID shared.ID) (ports.PublishedSourceSnapshot, bool, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return ports.PublishedSourceSnapshot{}, false, fmt.Errorf("%w: tenant context is required", shared.ErrValidation)
	}
	if syncRunID.IsZero() {
		return ports.PublishedSourceSnapshot{}, false, fmt.Errorf("%w: sync run id is required", shared.ErrValidation)
	}
	tenantID = shared.TenantOrDefault(tenantID)
	publication := ports.PublishedSourceSnapshot{}
	resultCount := 0
	found := false
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT publications.source_id,publications.adapter_type,publications.next_checkpoint,publications.result_count
			FROM vulnerability_source_snapshot_publications publications
			JOIN vulnerability_sync_runs runs ON runs.id=publications.sync_run_id
			JOIN jobs ON jobs.id=runs.durable_job_id AND jobs.tenant_id=$2
			WHERE publications.sync_run_id=$1`, syncRunID.String(), tenantID.String()).Scan(&publication.SourceID, &publication.AdapterType, &publication.NextCheckpoint, &resultCount); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("load source snapshot publication: %w", err)
		}
		found = true
		rows, err := tx.Query(ctx, `SELECT revisions.data,results.content_hash,results.changed_fields,
			results.revision,results.created_revision
			FROM vulnerability_source_snapshot_results results
			JOIN advisory_revisions revisions ON revisions.advisory_id=results.advisory_id AND revisions.revision=results.revision
			WHERE results.sync_run_id=$1
			ORDER BY results.result_index`, syncRunID.String())
		if err != nil {
			return fmt.Errorf("list source snapshot results: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var data, fields []byte
			var result advisory.MaterializationResult
			if err := rows.Scan(&data, &result.ContentHash, &fields, &result.Revision, &result.CreatedRevision); err != nil {
				return fmt.Errorf("scan source snapshot result: %w", err)
			}
			canonical, err := decodeCanonical(data)
			if err != nil {
				return fmt.Errorf("decode source snapshot result: %w", err)
			}
			if err := json.Unmarshal(fields, &result.ChangedFields); err != nil {
				return fmt.Errorf("decode source snapshot result changes: %w", err)
			}
			result.Canonical = canonical
			publication.Results = append(publication.Results, result)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(publication.Results) == 0 {
			return nil
		}
		return recoverSnapshotRevisions(ctx, tx, tenantID, syncRunID, publication.Results)
	})
	if err != nil {
		return ports.PublishedSourceSnapshot{}, false, err
	}
	if !found {
		return ports.PublishedSourceSnapshot{}, false, nil
	}
	if len(publication.Results) != resultCount {
		return ports.PublishedSourceSnapshot{}, false, fmt.Errorf("%w: source snapshot publication result count does not match its receipt", shared.ErrConflict)
	}
	return publication, true, nil
}

// The immutable receipt has one row per provider record. Repairing stale
// aliases can also create revisions without a provider record. The run links
// identify those revisions but do not encode their parents. Keep the receipt
// counts intact and replay all withdrawals (including withdrawn splits) before
// active revisions, then reconcile the remaining splits after the last record.
func recoverSnapshotRevisions(ctx context.Context, tx pgx.Tx, tenantID, syncRunID shared.ID, results []advisory.MaterializationResult) error {
	rows, err := tx.Query(ctx, `WITH missing AS (
		SELECT links.advisory_id, links.revision
		FROM advisory_revision_sync_runs links
		JOIN vulnerability_sync_runs runs ON runs.id=links.sync_run_id
		JOIN jobs ON jobs.id=runs.durable_job_id AND jobs.tenant_id=$2
		WHERE links.sync_run_id=$1
		EXCEPT
		SELECT advisory_id, revision FROM vulnerability_source_snapshot_results
		WHERE sync_run_id=$1 AND created_revision
	)
	SELECT revisions.data, revisions.content_hash, revisions.changed_fields, revisions.revision
	FROM missing JOIN advisory_revisions revisions USING (advisory_id, revision)
	ORDER BY revisions.advisory_id COLLATE "C", revisions.revision`, syncRunID.String(), tenantID.String())
	if err != nil {
		return fmt.Errorf("list additional snapshot revisions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var data, fields []byte
		result := advisory.MaterializationResult{CreatedRevision: true}
		if err := rows.Scan(&data, &result.ContentHash, &fields, &result.Revision); err != nil {
			return fmt.Errorf("scan additional snapshot revision: %w", err)
		}
		canonical, err := decodeCanonical(data)
		if err != nil {
			return fmt.Errorf("decode additional snapshot revision: %w", err)
		}
		if err := json.Unmarshal(fields, &result.ChangedFields); err != nil {
			return fmt.Errorf("decode additional snapshot changes: %w", err)
		}
		result.Canonical = canonical
		if canonical.Status == advisory.StatusWithdrawn {
			results[0].Superseded = append(results[0].Superseded, result)
		} else {
			last := &results[len(results)-1]
			last.Split = append(last.Split, result)
		}
	}
	return rows.Err()
}

func normalizeSourceSnapshot(records []advisory.ObservationRecord) ([]advisory.ObservationRecord, []string, error) {
	if err := advisory.ValidateSourceSnapshot(records); err != nil {
		return nil, nil, fmt.Errorf("validate advisory source snapshot: %w", err)
	}
	normalized := make([]advisory.ObservationRecord, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	identitySet := make(map[string]struct{})
	var sourceID, sourceType string
	for _, record := range records {
		normalizedRecord, err := record.Normalize()
		if err != nil {
			return nil, nil, fmt.Errorf("normalize advisory observation: %w", err)
		}
		if sourceID == "" {
			sourceID = normalizedRecord.Observation.SourceID
			sourceType = normalizedRecord.Observation.SourceType
		}
		if normalizedRecord.Observation.SourceID != sourceID || normalizedRecord.Observation.SourceType != sourceType {
			return nil, nil, fmt.Errorf("%w: source snapshot contains multiple sources", shared.ErrValidation)
		}
		recordIdentities := normalizedRecord.IdentityIDs()
		if len(recordIdentities) != 1 || recordIdentities[0] != normalizedRecord.Observation.RecordID {
			return nil, nil, fmt.Errorf("%w: authoritative source snapshot records must use their record id as the sole identity", shared.ErrValidation)
		}
		if normalizedRecord.Observation.AbsenceRetirement {
			if normalizedRecord.Observation.Status != advisory.StatusActive || len(normalizedRecord.Observation.Advisory.Affected) != 0 {
				return nil, nil, fmt.Errorf("%w: authoritative source absence must be active with no affected packages", shared.ErrValidation)
			}
		} else if normalizedRecord.Observation.Status != advisory.StatusActive {
			return nil, nil, fmt.Errorf("%w: authoritative source records must be active", shared.ErrValidation)
		}
		key := sourceID + "\x00" + normalizedRecord.Observation.RecordID
		if _, ok := seen[key]; ok {
			return nil, nil, fmt.Errorf("%w: duplicate provider record %s", shared.ErrConflict, key)
		}
		seen[key] = struct{}{}
		for _, identityID := range normalizedRecord.IdentityIDs() {
			identitySet[identityID] = struct{}{}
		}
		normalized = append(normalized, normalizedRecord)
	}
	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].Observation.SourceID+"\x00"+normalized[i].Observation.RecordID < normalized[j].Observation.SourceID+"\x00"+normalized[j].Observation.RecordID
	})
	identityIDs := make([]string, 0, len(identitySet))
	for identityID := range identitySet {
		identityIDs = append(identityIDs, identityID)
	}
	sort.Strings(identityIDs)
	return normalized, identityIDs, nil
}

func (r *AdvisoryMaterializer) materializeConnected(ctx context.Context, tx pgx.Tx, normalized []advisory.ObservationRecord, identityIDs []string, snapshot bool) (advisory.MaterializationResult, []advisoryRevisionSyncRunLink, error) {
	result, err := r.materializeConnectedResult(ctx, tx, normalized, identityIDs, snapshot)
	if err != nil {
		return advisory.MaterializationResult{}, nil, err
	}
	return result, materializationSyncRunLinks(result, observationSyncRunIDs(normalized)), nil
}

// materializationSyncRunLinks links every revision a materialization created to the sync runs that
// produced it. A re-key creates a retirement revision for each subsumed ID in the same write, and
// that revision belongs to the run just as much as the successor's does, so it is linked even when
// the successor's own content did not move.
func materializationSyncRunLinks(result advisory.MaterializationResult, runIDs []shared.ID) []advisoryRevisionSyncRunLink {
	if len(runIDs) == 0 {
		return nil
	}
	links := make([]advisoryRevisionSyncRunLink, 0, (len(result.Superseded)+len(result.Split)+1)*len(runIDs))
	for _, retired := range result.Superseded {
		if !retired.CreatedRevision {
			continue
		}
		for _, runID := range runIDs {
			links = append(links, advisoryRevisionSyncRunLink{
				AdvisoryID: retired.Canonical.Advisory.ID,
				Revision:   retired.Revision,
				SyncRunID:  runID,
			})
		}
	}
	for _, split := range result.Split {
		links = append(links, materializationSyncRunLinks(split, runIDs)...)
	}
	if result.CreatedRevision {
		for _, runID := range runIDs {
			links = append(links, advisoryRevisionSyncRunLink{
				AdvisoryID: result.Canonical.Advisory.ID,
				Revision:   result.Revision,
				SyncRunID:  runID,
			})
		}
	}
	return links
}

func (r *AdvisoryMaterializer) materializeConnectedResult(ctx context.Context, tx pgx.Tx, normalized []advisory.ObservationRecord, identityIDs []string, snapshot bool) (advisory.MaterializationResult, error) {
	if snapshot {
		// The chunk already retired and upserted every member in two statements.
		return r.writeGroups(ctx, tx, normalized, identityIDs, nil, true)
	}
	var lost []string
	for _, record := range normalized {
		followed, dropped, err := followStoredRecord(ctx, tx, record)
		if err != nil {
			return advisory.MaterializationResult{}, err
		}
		lost = append(lost, dropped...)
		if err := r.upsertObservation(ctx, tx, followed); err != nil {
			return advisory.MaterializationResult{}, err
		}
	}
	return r.writeGroups(ctx, tx, normalized, identityIDs, lost, false)
}

// writeGroups writes the canonical of the records, and the canonical of every other group that the change separates from
// it, see advisory.ConnectedGroups. A canonical that no record names any more is withdrawn. It keeps its packages, so that
// a reconciliation closes the findings under its id.
func (r *AdvisoryMaterializer) writeGroups(ctx context.Context, tx pgx.Tx, normalized []advisory.ObservationRecord, identityIDs, lost []string, snapshot bool) (advisory.MaterializationResult, error) {
	locked := true // the caller holds the locks of its ids, which are read first, and a snapshot locks the table
	observations := func(ids []string) ([]advisory.Observation, error) {
		if !locked {
			if _, err := tx.Exec(ctx, lockIdentities, ids); err != nil {
				return nil, fmt.Errorf("lock connected advisory: %w", err)
			}
		}
		locked = snapshot
		return r.loadConnectedObservations(ctx, tx, ids, !snapshot)
	}
	owners := func(ids []string) (map[string]string, error) {
		owners, err := loadAliasOwners(ctx, tx, ids)
		if err != nil || len(owners) == len(ids) {
			return owners, err
		}
		// A legacy canonical can still own other names after losing its own
		// alias row. Discover those records before replacing its alias set.
		var missing []string
		for _, id := range ids {
			if _, ok := owners[id]; !ok {
				missing = append(missing, id)
			}
		}
		held, err := loadHeldAliases(ctx, tx, missing)
		if err != nil {
			return nil, err
		}
		for id := range held {
			owners[id] = id
		}
		return owners, nil
	}
	aliases := func(canonicals []string) (ids []string, err error) {
		held, err := loadHeldAliases(ctx, tx, canonicals)
		for _, canonicalID := range canonicals {
			ids = append(ids, held[canonicalID]...)
		}
		return ids, err
	}
	groups, abandoned, err := advisory.ConnectedGroups(identityIDs, lost, observations, owners, aliases)
	if err != nil {
		return advisory.MaterializationResult{}, err
	}
	var statements advisoryStatementBatch
	var retired []advisory.MaterializationResult
	for _, id := range abandoned {
		result, err := queueRetirement(ctx, tx, &statements, id, func(previous advisory.Canonical) advisory.Canonical {
			return advisory.Supersede(previous, "")
		})
		if err != nil {
			return advisory.MaterializationResult{}, err
		}
		if result.CreatedRevision {
			retired = append(retired, result)
		}
	}
	for _, group := range groups {
		if len(group.Released) > 0 {
			statements.queue("release advisory aliases", `DELETE FROM advisory_aliases WHERE alias_id = ANY($1::text[])`, group.Released)
		}
	}
	if len(retired) > 0 || len(groups) > 1 {
		if err := statements.execute(ctx, tx); err != nil {
			return advisory.MaterializationResult{}, err
		}
	}
	var result advisory.MaterializationResult
	for i, group := range groups {
		if i == 0 {
			if result, err = r.writeGroup(ctx, tx, normalized, group, snapshot); err != nil {
				return advisory.MaterializationResult{}, err
			}
			continue
		}
		split, err := r.writeGroup(ctx, tx, nil, group, snapshot)
		if err != nil {
			return advisory.MaterializationResult{}, fmt.Errorf("split advisory: %w", err)
		}
		result.Split = append(result.Split, split)
	}
	result.Superseded = append(retired, result.Superseded...)
	return result, nil
}

// writeGroup writes the canonical of one group. normalized are the records that caused the write.
func (r *AdvisoryMaterializer) writeGroup(ctx context.Context, tx pgx.Tx, normalized []advisory.ObservationRecord, group advisory.ConnectedGroup, snapshot bool) (advisory.MaterializationResult, error) {
	canonical, displaced, err := advisory.MergeImport(group.Observations, normalized, snapshot)
	if err != nil {
		return advisory.MaterializationResult{}, fmt.Errorf("merge advisory observations: %w", err)
	}
	var statements advisoryStatementBatch
	retired := make([]advisory.MaterializationResult, 0, 1)
	if displaced != nil {
		if err := tx.QueryRow(ctx, `UPDATE advisory_observations SET is_current=FALSE
			WHERE source_id=$1 AND record_id=$2 AND is_current RETURNING raw_reference`, displaced.SourceID, displaced.RecordID).Scan(&displaced.RawReference); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return advisory.MaterializationResult{}, fmt.Errorf("retire displaced advisory observation: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM advisory_aliases WHERE canonical_id=$1`, displaced.CanonicalID); err != nil {
			return advisory.MaterializationResult{}, fmt.Errorf("release displaced advisory aliases: %w", err)
		}
		maps.DeleteFunc(group.Owners, func(_, owner string) bool { return owner == displaced.CanonicalID })
		retiredResult, err := queueRetirement(ctx, tx, &statements, displaced.CanonicalID, advisory.Displace)
		if err != nil {
			return advisory.MaterializationResult{}, err
		}
		if retiredResult.CreatedRevision {
			retired = append(retired, retiredResult)
		}
		withheld, err := normalizeWithheldAdvisory(ports.WithheldAdvisory{
			SourceID: displaced.SourceID, RecordID: displaced.RecordID,
			Reason: string(advisory.ConflictMultipleCVEs), Identities: displaced.Identities, Advisory: displaced.Advisory,
		})
		if err != nil {
			return advisory.MaterializationResult{}, err
		}
		if err := recordWithheldAdvisoryTx(ctx, tx, withheld, true); err != nil {
			return advisory.MaterializationResult{}, err
		}
	}
	canonicalIDs := append([]string{canonical.Advisory.ID}, canonical.Advisory.Aliases...)
	subsumed, err := subsumedOwners(canonical, canonicalIDs, group.Owners)
	if err != nil {
		return advisory.MaterializationResult{}, err
	}
	for _, id := range subsumed {
		// Retirements are queued before the successor's write: they release the alias rows the
		// successor is about to claim.
		retiredResult, err := queueRetirement(ctx, tx, &statements, id, func(previous advisory.Canonical) advisory.Canonical {
			return advisory.Supersede(previous, canonical.Advisory.ID)
		})
		if err != nil {
			return advisory.MaterializationResult{}, err
		}
		if retiredResult.CreatedRevision {
			retired = append(retired, retiredResult)
		}
	}
	contentHash, err := canonical.ContentHash()
	if err != nil {
		return advisory.MaterializationResult{}, fmt.Errorf("hash canonical advisory: %w", err)
	}
	previous, previousHash, previousRevision, err := loadPreviousCanonical(ctx, tx, canonical.Advisory.ID)
	if err != nil {
		return advisory.MaterializationResult{}, err
	}
	result := advisory.MaterializationResult{Canonical: canonical, ContentHash: contentHash, Revision: previousRevision, Displaced: displaced}
	if previousHash != "" {
		result.ChangedFields = advisory.Diff(previous, canonical)
	}
	if previousHash != contentHash {
		result.Revision = previousRevision + 1
		result.CreatedRevision = true
	}
	if len(retired) > 0 {
		result.Superseded = retired
	}
	if err := queueCanonicalWrite(&statements, canonical, result, contentHash, true); err != nil {
		return advisory.MaterializationResult{}, err
	}
	if err := statements.execute(ctx, tx); err != nil {
		return advisory.MaterializationResult{}, err
	}
	return result, nil
}

// queueRetirement queues the revision that withdraws the canonical and releases its aliases.
func queueRetirement(ctx context.Context, tx pgx.Tx, statements *advisoryStatementBatch, id string, retire func(advisory.Canonical) advisory.Canonical) (advisory.MaterializationResult, error) {
	previous, previousHash, previousRevision, err := loadPreviousCanonical(ctx, tx, id)
	if err != nil {
		return advisory.MaterializationResult{}, err
	}
	if previousHash == "" {
		return advisory.MaterializationResult{}, fmt.Errorf("retired advisory %s: %w", id, shared.ErrNotFound)
	}
	canonical := retire(previous)
	hash, err := canonical.ContentHash()
	if err != nil {
		return advisory.MaterializationResult{}, fmt.Errorf("hash retired advisory: %w", err)
	}
	result := advisory.MaterializationResult{Canonical: canonical, ContentHash: hash, Revision: previousRevision, ChangedFields: advisory.Diff(previous, canonical)}
	if previousHash != hash {
		result.Revision = previousRevision + 1
		result.CreatedRevision = true
	}
	return result, queueCanonicalWrite(statements, canonical, result, hash, false)
}

// queueCanonicalWrite queues the full canonical write set for one advisory: projection upsert, affect
// and CPE index rebuild, alias replacement, and the new revision row when the content hash moved.
//
// Both the per-identity path and the batched snapshot path call this, so the two cannot drift in what
// they persist. Only the number of round-trips differs between them, never the written state.
func queueCanonicalWrite(statements *advisoryStatementBatch, canonical advisory.Canonical, result advisory.MaterializationResult, contentHash string, claimAliases bool) error {
	projection, err := json.Marshal(canonical.Project())
	if err != nil {
		return fmt.Errorf("marshal canonical projection: %w", err)
	}
	var revisionData, changedFields []byte
	if result.CreatedRevision {
		revisionData, err = json.Marshal(canonicalRevisionEnvelope{Version: 1, Value: canonical})
		if err != nil {
			return fmt.Errorf("marshal canonical revision: %w", err)
		}
		changedFields, err = json.Marshal(append([]advisory.ChangedField{}, result.ChangedFields...))
		if err != nil {
			return fmt.Errorf("marshal canonical changes: %w", err)
		}
	}
	canonicalIDs := append([]string{canonical.Advisory.ID}, canonical.Advisory.Aliases...)
	statements.queue(
		"upsert canonical advisory",
		`INSERT INTO advisories (id, data, created_at, updated_at)
		VALUES ($1, $2, now(), now())
		ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data, updated_at=now()`,
		canonical.Advisory.ID,
		projection,
	)
	statements.queue(
		"clear canonical affects",
		`DELETE FROM advisory_affects WHERE advisory_id=$1`,
		canonical.Advisory.ID,
	)
	statements.queue(
		"clear canonical CPE affects",
		`DELETE FROM advisory_cpe_affects WHERE advisory_id=$1`,
		canonical.Advisory.ID,
	)
	seenCPEs := map[string]struct{}{}
	for _, current := range canonical.Advisory.CPEs {
		parsed, err := sbom.ParseCPE23(current.Criteria)
		if err != nil || parsed.Part == "*" || parsed.Part == "-" || parsed.Vendor == "*" || parsed.Vendor == "-" || parsed.Product == "*" || parsed.Product == "-" {
			continue
		}
		key := parsed.Part + "\x00" + parsed.Vendor + "\x00" + parsed.Product
		if _, ok := seenCPEs[key]; ok {
			continue
		}
		seenCPEs[key] = struct{}{}
		statements.queue(
			"insert canonical CPE affect",
			`INSERT INTO advisory_cpe_affects(advisory_id,cpe_part,cpe_vendor,cpe_product) VALUES($1,$2,$3,$4)`,
			canonical.Advisory.ID,
			parsed.Part,
			parsed.Vendor,
			parsed.Product,
		)
	}
	seenAffects := map[string]struct{}{}
	for _, affected := range canonical.Advisory.Affected {
		if affected.Ecosystem == "" || affected.Package == "" {
			continue
		}
		key := affected.Ecosystem + "\x00" + affected.Package
		if _, ok := seenAffects[key]; ok {
			continue
		}
		seenAffects[key] = struct{}{}
		statements.queue(
			"insert canonical affect",
			`INSERT INTO advisory_affects(advisory_id, ecosystem, package) VALUES($1,$2,$3)`,
			canonical.Advisory.ID,
			affected.Ecosystem,
			affected.Package,
		)
	}
	statements.queue(
		"replace advisory aliases",
		`DELETE FROM advisory_aliases WHERE canonical_id=$1`,
		canonical.Advisory.ID,
	)
	if !claimAliases {
		// A retired canonical owns no alias: its ids resolve to the successor or stay in its own history.
		canonicalIDs = nil
	}
	for _, id := range canonicalIDs {
		statements.queue(
			"insert advisory alias",
			`INSERT INTO advisory_aliases(alias_id, canonical_id) VALUES($1,$2)`,
			id,
			canonical.Advisory.ID,
		)
	}
	if result.CreatedRevision {
		statements.queue(
			"insert canonical revision",
			`INSERT INTO advisory_revisions(advisory_id, revision, content_hash, data, changed_fields)
			VALUES($1,$2,$3,$4,$5)`,
			canonical.Advisory.ID,
			result.Revision,
			contentHash,
			revisionData,
			changedFields,
		)
	}
	return nil
}

func insertAdvisoryRevisionSyncRunLinks(ctx context.Context, tx pgx.Tx, tenantID shared.ID, links []advisoryRevisionSyncRunLink) error {
	if len(links) == 0 {
		return nil
	}
	if tenantID.IsZero() {
		return fmt.Errorf("%w: sync run provenance requires tenant context", shared.ErrValidation)
	}
	for start := 0; start < len(links); start += advisory.MaxMaterializationBatch {
		end := start + advisory.MaxMaterializationBatch
		if end > len(links) {
			end = len(links)
		}
		chunk := links[start:end]
		advisoryIDs := make([]string, len(chunk))
		revisions := make([]int64, len(chunk))
		syncRunIDs := make([]string, len(chunk))
		for index, link := range chunk {
			advisoryIDs[index] = link.AdvisoryID
			revisions[index] = link.Revision
			syncRunIDs[index] = link.SyncRunID.String()
		}
		tag, err := tx.Exec(ctx, `INSERT INTO advisory_revision_sync_runs(advisory_id,revision,sync_run_id)
			SELECT links.advisory_id,links.revision,runs.id
			FROM unnest($1::text[],$2::bigint[],$3::text[]) AS links(advisory_id,revision,sync_run_id)
			JOIN vulnerability_sync_runs runs ON runs.id=links.sync_run_id
			JOIN jobs ON jobs.id=runs.durable_job_id AND jobs.tenant_id=$4`, advisoryIDs, revisions, syncRunIDs, tenantID.String())
		if err != nil {
			return fmt.Errorf("link canonical revisions to sync runs: %w", err)
		}
		if tag.RowsAffected() != int64(len(chunk)) {
			return fmt.Errorf("link canonical revisions to sync runs: inserted %d of %d: %w", tag.RowsAffected(), len(chunk), shared.ErrNotFound)
		}
	}
	return nil
}

// snapshotPrepared carries everything a single snapshot record needs once its bulk reads are done.
type snapshotPrepared struct {
	record        advisory.ObservationRecord
	canonicalIDs  []string
	observationID string
	contentHash   string
	payload       []byte
}

// loadSnapshotConnections returns, for each snapshot record, the current observations that are connected to it, itself
// included, and every id that they name. Each round reads the observations that name the ids of the round before, so the
// number of queries follows the longest chain of aliases and not the number of records.
func loadSnapshotConnections(ctx context.Context, tx pgx.Tx, prepared []snapshotPrepared, ids []string) ([][]advisory.Observation, []string, error) {
	type node struct {
		observation advisory.Observation
		names       []string
		taken       bool
	}
	named := map[string][]*node{}
	seen := map[[2]string]*node{}
	known := map[string]bool{}
	for _, id := range ids {
		known[id] = true
	}
	for next := ids; len(next) > 0; {
		rows, err := tx.Query(ctx, `SELECT normalized_payload FROM advisory_observations WHERE is_current AND identity_ids && $1::text[] ORDER BY source_id, record_id`, next)
		if err != nil {
			return nil, nil, fmt.Errorf("load connected snapshot observations: %w", err)
		}
		next = nil
		var payload []byte
		if _, err := pgx.ForEachRow(rows, []any{&payload}, func() error {
			var observation advisory.Observation
			if err := json.Unmarshal(payload, &observation); err != nil {
				return fmt.Errorf("decode advisory observation: %w", err)
			}
			key := [2]string{observation.SourceID, observation.RecordID}
			if seen[key] != nil {
				return nil
			}
			entry := &node{observation: observation, names: observationIDs(observation)}
			seen[key] = entry
			for _, id := range entry.names {
				named[id] = append(named[id], entry)
				if !known[id] {
					known[id] = true
					next, ids = append(next, id), append(ids, id)
				}
			}
			return nil
		}); err != nil {
			return nil, nil, fmt.Errorf("read connected snapshot observations: %w", err)
		}
	}
	connected := make([][]advisory.Observation, len(prepared))
	// Multiple snapshot records can reach the same component through another
	// source. Walk and sort each component once, then share its observation slice.
	component := make(map[string]int, len(ids))
	for index, current := range prepared {
		o := current.record.Observation
		member := seen[[2]string{o.SourceID, o.RecordID}]
		if member == nil || member.observation.Advisory.ID != o.Advisory.ID {
			return nil, nil, fmt.Errorf("missing current snapshot observation %s", o.RecordID)
		}
		if first, ok := component[o.Advisory.ID]; ok {
			connected[index] = connected[first]
			continue
		}
		for queue := slices.Clone(current.canonicalIDs); len(queue) > 0; queue = queue[1:] {
			id := queue[0]
			if _, ok := component[id]; ok {
				continue
			}
			component[id] = index
			for _, entry := range named[id] {
				if entry.taken {
					continue
				}
				entry.taken = true
				connected[index] = append(connected[index], entry.observation)
				queue = append(queue, entry.names...)
			}
		}
		sort.Slice(connected[index], func(i, j int) bool {
			left, right := connected[index][i], connected[index][j]
			if left.SourceID != right.SourceID {
				return left.SourceID < right.SourceID
			}
			return left.RecordID < right.RecordID
		})
	}
	return connected, ids, nil
}

// ownsConnections reports whether the canonical of the id can be written in a batch: it is the canonical of all the
// observations, no other canonical owns one of their ids, and it holds no id that they do not name. held lists the ids of
// each canonical.
func ownsConnections(id string, observations []advisory.Observation, owners map[string]string, held map[string][]string) bool {
	canonical, err := advisory.Merge(observations)
	if err != nil || canonical.Advisory.ID != id {
		return false
	}
	named := make(map[string]bool, len(canonical.Advisory.Aliases)+1)
	for _, name := range append(canonical.Advisory.Aliases, id) {
		if owner, owned := owners[name]; owned && owner != id {
			return false
		}
		named[name] = true
	}
	return !slices.ContainsFunc(held[id], func(name string) bool { return !named[name] })
}

// bulkLoadPreviousCanonicals loads the newest revision for every advisory in a chunk in one query.
func bulkLoadPreviousCanonicals(ctx context.Context, tx pgx.Tx, advisoryIDs []string) (map[string]advisory.Canonical, map[string]string, map[string]int64, error) {
	previous := make(map[string]advisory.Canonical, len(advisoryIDs))
	hashes := make(map[string]string, len(advisoryIDs))
	revisions := make(map[string]int64, len(advisoryIDs))
	if len(advisoryIDs) == 0 {
		return previous, hashes, revisions, nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (advisory_id) advisory_id, data, content_hash, revision
		FROM advisory_revisions
		WHERE advisory_id = ANY($1::text[])
		ORDER BY advisory_id, revision DESC`, advisoryIDs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load advisory revisions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var advisoryID, hash string
		var payload []byte
		var revision int64
		if err := rows.Scan(&advisoryID, &payload, &hash, &revision); err != nil {
			return nil, nil, nil, fmt.Errorf("scan advisory revision: %w", err)
		}
		canonical, err := decodeCanonical(payload)
		if err != nil {
			return nil, nil, nil, err
		}
		previous[advisoryID] = canonical
		hashes[advisoryID] = hash
		revisions[advisoryID] = revision
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, fmt.Errorf("iterate advisory revisions: %w", err)
	}
	return previous, hashes, revisions, nil
}

// upsertSnapshotObservations retires and rewrites a whole chunk's observations in two statements.
func upsertSnapshotObservations(ctx context.Context, tx pgx.Tx, prepared []snapshotPrepared) error {
	if len(prepared) == 0 {
		return nil
	}
	sourceIDs := make([]string, len(prepared))
	recordIDs := make([]string, len(prepared))
	ids := make([]string, len(prepared))
	identityIDs := make([]string, len(prepared))
	payloads := make([]string, len(prepared))
	// raw_payload is BYTEA and RawPayload is arbitrary bytes, so it travels as [][]byte through a
	// bytea[] parameter. Routing it through text[] would corrupt or reject any payload containing NUL
	// bytes or invalid UTF-8.
	rawPayloads := make([][]byte, len(prepared))
	rawReferences := make([]string, len(prepared))
	hashes := make([]string, len(prepared))
	syncRunIDs := make([]string, len(prepared))
	absences := make([]bool, len(prepared))
	observedAt := make([]time.Time, len(prepared))
	for index, current := range prepared {
		sourceIDs[index] = current.record.Observation.SourceID
		recordIDs[index] = current.record.Observation.RecordID
		ids[index] = current.observationID
		encodedIdentity, err := json.Marshal(current.record.IdentityIDs())
		if err != nil {
			return fmt.Errorf("encode observation identities: %w", err)
		}
		identityIDs[index] = string(encodedIdentity)
		payloads[index] = string(current.payload)
		rawPayloads[index] = current.record.RawPayload
		rawReferences[index] = current.record.RawReference
		hashes[index] = current.contentHash
		syncRunIDs[index] = current.record.SyncRunID
		absences[index] = current.record.Observation.AbsenceRetirement
		observedAt[index] = current.record.ObservedAt
	}

	// Retire the prior current rows for this chunk's (source, record) pairs in one statement.
	if _, err := tx.Exec(ctx, `UPDATE advisory_observations SET is_current=FALSE
		WHERE is_current AND (source_id, record_id) IN (
			SELECT pair.source_id, pair.record_id
			FROM unnest($1::text[],$2::text[]) AS pair(source_id, record_id)
		)`, sourceIDs, recordIDs); err != nil {
		return fmt.Errorf("retire prior observations: %w", err)
	}

	tag, err := tx.Exec(ctx, `INSERT INTO advisory_observations(
			id, source_id, record_id, identity_ids, normalized_payload, raw_payload, raw_reference,
			content_hash, sync_run_id, absence_retirement, is_current, observed_at
		)
		SELECT incoming.id, incoming.source_id, incoming.record_id,
			ARRAY(SELECT jsonb_array_elements_text(incoming.identity_ids::jsonb)),
			incoming.normalized_payload::jsonb,
			incoming.raw_payload,
			incoming.raw_reference,
			incoming.content_hash, NULLIF(incoming.sync_run_id,''), incoming.absence_retirement,
			TRUE, incoming.observed_at
		FROM unnest($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::bytea[],$7::text[],$8::text[],$9::text[],$10::boolean[],$11::timestamptz[])
			AS incoming(id, source_id, record_id, identity_ids, normalized_payload, raw_payload,
				raw_reference, content_hash, sync_run_id, absence_retirement, observed_at)
		ON CONFLICT (source_id, record_id, content_hash) DO UPDATE SET
			identity_ids=EXCLUDED.identity_ids, normalized_payload=EXCLUDED.normalized_payload,
			raw_payload=EXCLUDED.raw_payload, raw_reference=EXCLUDED.raw_reference,
			sync_run_id=EXCLUDED.sync_run_id, absence_retirement=EXCLUDED.absence_retirement,
			is_current=TRUE, observed_at=EXCLUDED.observed_at`,
		ids, sourceIDs, recordIDs, identityIDs, payloads, rawPayloads, rawReferences,
		hashes, syncRunIDs, absences, observedAt)
	if err != nil {
		return fmt.Errorf("upsert advisory observations: %w", err)
	}
	if tag.RowsAffected() != int64(len(prepared)) {
		return fmt.Errorf("upsert advisory observations: wrote %d of %d", tag.RowsAffected(), len(prepared))
	}
	return nil
}

// materializeSnapshotChunk materializes up to MaxMaterializationBatch snapshot records with a bounded
// number of round-trips instead of roughly five per record.
//
// Most snapshot records are independent: each is a distinct (source, record) member of one source, and
// the caller has already rejected members carrying legacy cross-record aliases. For those, the whole
// chunk's aliases and previous revisions are read once and each record's canonical value is computed
// from itself plus database state, which is what collapses the round-trip count.
//
// Other sources can describe the same advisory. Their connected observations are read in bulk as well, and most records
// are still written in the batch. A record goes to the per-identity path when it shares a group with another snapshot
// record, when the group has another canonical id, when another canonical holds one of its ids, or when its own
// canonical still holds an id that no record of the group names.
//
// The batch takes two observation statements, one connected-observation load for each step of the longest alias chain,
// two alias loads, one previous-revision load, and one batched write group.
func (r *AdvisoryMaterializer) materializeSnapshotChunk(ctx context.Context, tx pgx.Tx, chunk []advisory.ObservationRecord) ([]advisory.MaterializationResult, []advisoryRevisionSyncRunLink, error) {
	if len(chunk) == 0 {
		return nil, nil, nil
	}
	prepared := make([]snapshotPrepared, len(chunk))
	aliasIDs := make([]string, 0, len(chunk)*2)
	advisoryIDs := make([]string, 0, len(chunk))
	for index, record := range chunk {
		hash, err := record.ContentHash()
		if err != nil {
			return nil, nil, fmt.Errorf("hash observation: %w", err)
		}
		payload, err := json.Marshal(record.Observation)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal observation: %w", err)
		}
		identities := record.IdentityIDs()
		prepared[index] = snapshotPrepared{
			record:        record,
			canonicalIDs:  identities,
			observationID: observationID(record.Observation.SourceID, record.Observation.RecordID, hash),
			contentHash:   hash,
			payload:       payload,
		}
		aliasIDs = append(aliasIDs, identities...)
		advisoryIDs = append(advisoryIDs, record.Observation.Advisory.ID)
	}

	if err := upsertSnapshotObservations(ctx, tx, prepared); err != nil {
		return nil, nil, err
	}
	if err := clearWithheldRecords(ctx, tx, chunk); err != nil {
		return nil, nil, err
	}
	connected, aliasIDs, err := loadSnapshotConnections(ctx, tx, prepared, aliasIDs)
	if err != nil {
		return nil, nil, err
	}
	aliasOwners, err := loadAliasOwners(ctx, tx, aliasIDs)
	if err != nil {
		return nil, nil, err
	}
	held, err := loadHeldAliases(ctx, tx, advisoryIDs)
	if err != nil {
		return nil, nil, err
	}

	results := make([]advisory.MaterializationResult, len(chunk))
	links := make([]advisoryRevisionSyncRunLink, 0, len(chunk))
	var statements advisoryStatementBatch
	batched := 0
	// Records that share an id through any current observation form one group, which is materialized once. An alias row
	// alone connects nothing: an earlier version can have left it with an advisory whose records dropped the alias.
	// The first observation in a sorted component uniquely identifies it.
	groups := map[[2]string][]int{}
	var groupOrder [][2]string
	for index, group := range connected {
		key := [2]string{group[0].SourceID, group[0].RecordID}
		if _, seen := groups[key]; !seen {
			groupOrder = append(groupOrder, key)
		}
		groups[key] = append(groups[key], index)
	}
	independent := make([]bool, len(prepared))
	for _, key := range groupOrder {
		members := groups[key]
		if len(members) == 1 && ownsConnections(prepared[members[0]].record.Observation.Advisory.ID, connected[members[0]], aliasOwners, held) {
			independent[members[0]] = true
			continue
		}
		records := make([]advisory.ObservationRecord, 0, len(members))
		identities := map[string]struct{}{}
		for _, index := range members {
			records = append(records, prepared[index].record)
			for _, id := range prepared[index].canonicalIDs {
				identities[id] = struct{}{}
			}
		}
		identityIDs := make([]string, 0, len(identities))
		for id := range identities {
			identityIDs = append(identityIDs, id)
		}
		sort.Strings(identityIDs)
		result, pendingLinks, err := r.materializeConnected(ctx, tx, records, identityIDs, true)
		if err != nil {
			return nil, nil, err
		}
		// Every member of the group reports the one canonical result they collapsed into.
		for _, index := range members {
			results[index] = result
		}
		links = append(links, pendingLinks...)
	}
	// After the connected groups, because a group can write the canonical of an independent record when it takes an id
	// that the canonical holds.
	previousByID, previousHashes, previousRevisions, err := bulkLoadPreviousCanonicals(ctx, tx, advisoryIDs)
	if err != nil {
		return nil, nil, err
	}
	for index, current := range prepared {
		if !independent[index] {
			continue
		}
		canonical, err := advisory.Merge(connected[index])
		if err != nil {
			return nil, nil, fmt.Errorf("merge advisory observations: %w", err)
		}
		advisoryID := canonical.Advisory.ID
		contentHash, err := canonical.ContentHash()
		if err != nil {
			return nil, nil, fmt.Errorf("hash canonical advisory: %w", err)
		}
		previousHash := previousHashes[advisoryID]
		result := advisory.MaterializationResult{
			Canonical:   canonical,
			ContentHash: contentHash,
			Revision:    previousRevisions[advisoryID],
		}
		if previousHash != "" {
			result.ChangedFields = advisory.Diff(previousByID[advisoryID], canonical)
		}
		if previousHash != contentHash {
			result.Revision = previousRevisions[advisoryID] + 1
			result.CreatedRevision = true
		}
		if err := queueCanonicalWrite(&statements, canonical, result, contentHash, true); err != nil {
			return nil, nil, err
		}
		results[index] = result
		batched++
		if result.CreatedRevision {
			for _, runID := range observationSyncRunIDs([]advisory.ObservationRecord{current.record}) {
				links = append(links, advisoryRevisionSyncRunLink{
					AdvisoryID: advisoryID,
					Revision:   result.Revision,
					SyncRunID:  runID,
				})
			}
		}
	}
	if batched > 0 {
		if err := statements.execute(ctx, tx); err != nil {
			return nil, nil, err
		}
	}
	return results, links, nil
}

func insertSourceSnapshotResults(ctx context.Context, tx pgx.Tx, syncRunID shared.ID, results []advisory.MaterializationResult) error {
	for start := 0; start < len(results); start += advisory.MaxMaterializationBatch {
		end := start + advisory.MaxMaterializationBatch
		if end > len(results) {
			end = len(results)
		}
		chunk := results[start:end]
		resultIndexes := make([]int, len(chunk))
		advisoryIDs := make([]string, len(chunk))
		revisions := make([]int64, len(chunk))
		contentHashes := make([]string, len(chunk))
		changedFields := make([]string, len(chunk))
		createdRevisions := make([]bool, len(chunk))
		for index, result := range chunk {
			fields, err := json.Marshal(append([]advisory.ChangedField{}, result.ChangedFields...))
			if err != nil {
				return fmt.Errorf("encode source snapshot result changes: %w", err)
			}
			resultIndexes[index] = start + index
			advisoryIDs[index] = result.Canonical.Advisory.ID
			revisions[index] = result.Revision
			contentHashes[index] = result.ContentHash
			changedFields[index] = string(fields)
			createdRevisions[index] = result.CreatedRevision
		}
		tag, err := tx.Exec(ctx, `INSERT INTO vulnerability_source_snapshot_results(
			sync_run_id,result_index,advisory_id,revision,content_hash,changed_fields,created_revision
		)
		SELECT $1,results.result_index,results.advisory_id,results.revision,results.content_hash,
			results.changed_fields::jsonb,results.created_revision
		FROM unnest($2::integer[],$3::text[],$4::bigint[],$5::text[],$6::text[],$7::boolean[])
			AS results(result_index,advisory_id,revision,content_hash,changed_fields,created_revision)`,
			syncRunID.String(), resultIndexes, advisoryIDs, revisions, contentHashes, changedFields, createdRevisions)
		if err != nil {
			return fmt.Errorf("record source snapshot results: %w", err)
		}
		if tag.RowsAffected() != int64(len(chunk)) {
			return fmt.Errorf("record source snapshot results: inserted %d of %d", tag.RowsAffected(), len(chunk))
		}
	}
	return nil
}

func normalizeObservationBatch(records []advisory.ObservationRecord) ([]advisory.ObservationRecord, []string, error) {
	normalized := make([]advisory.ObservationRecord, 0, len(records))
	seen := map[string]string{}
	identities := map[string]struct{}{}
	for _, record := range records {
		normalizedRecord, err := record.Normalize()
		if err != nil {
			return nil, nil, fmt.Errorf("normalize advisory observation: %w", err)
		}
		hash, err := normalizedRecord.ContentHash()
		if err != nil {
			return nil, nil, err
		}
		key := normalizedRecord.Observation.SourceID + "\x00" + normalizedRecord.Observation.RecordID
		if oldHash, ok := seen[key]; ok && oldHash != hash {
			return nil, nil, fmt.Errorf("%w: provider record %s appears with two payloads", shared.ErrConflict, key)
		}
		seen[key] = hash
		for _, id := range normalizedRecord.IdentityIDs() {
			identities[id] = struct{}{}
		}
		normalized = append(normalized, normalizedRecord)
	}
	identityIDs := make([]string, 0, len(identities))
	for id := range identities {
		identityIDs = append(identityIDs, id)
	}
	sort.Strings(identityIDs)
	return normalized, identityIDs, nil
}

type advisoryStatementBatch struct {
	batch      pgx.Batch
	operations []string
}

func (b *advisoryStatementBatch) queue(operation, sql string, arguments ...any) {
	b.batch.Queue(sql, arguments...)
	b.operations = append(b.operations, operation)
}

func (b *advisoryStatementBatch) execute(ctx context.Context, tx pgx.Tx) error {
	results := tx.SendBatch(ctx, &b.batch)
	for _, operation := range b.operations {
		if _, err := results.Exec(); err != nil {
			_ = results.Close()
			return fmt.Errorf("%s: %w", operation, err)
		}
	}
	if err := results.Close(); err != nil {
		return fmt.Errorf("close advisory statement batch: %w", err)
	}
	return nil
}

func (r *AdvisoryMaterializer) upsertObservation(ctx context.Context, tx pgx.Tx, record advisory.ObservationRecord) error {
	hash, err := record.ContentHash()
	if err != nil {
		return fmt.Errorf("hash observation: %w", err)
	}
	payload, err := json.Marshal(record.Observation)
	if err != nil {
		return fmt.Errorf("marshal observation: %w", err)
	}
	id := observationID(record.Observation.SourceID, record.Observation.RecordID, hash)
	var statements advisoryStatementBatch
	statements.queue(
		"retire prior observation",
		`UPDATE advisory_observations SET is_current=FALSE WHERE source_id=$1 AND record_id=$2 AND is_current`,
		record.Observation.SourceID,
		record.Observation.RecordID,
	)
	statements.queue(
		"upsert advisory observation",
		`INSERT INTO advisory_observations(id, source_id, record_id, identity_ids, normalized_payload, raw_payload, raw_reference, content_hash, sync_run_id, absence_retirement, is_current, observed_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,''),$10,TRUE,$11)
		ON CONFLICT (source_id, record_id, content_hash) DO UPDATE SET
			identity_ids=EXCLUDED.identity_ids, normalized_payload=EXCLUDED.normalized_payload,
			raw_payload=EXCLUDED.raw_payload, raw_reference=EXCLUDED.raw_reference,
			sync_run_id=EXCLUDED.sync_run_id, absence_retirement=EXCLUDED.absence_retirement,
			is_current=TRUE, observed_at=EXCLUDED.observed_at`,
		id,
		record.Observation.SourceID,
		record.Observation.RecordID,
		record.IdentityIDs(),
		payload,
		record.RawPayload,
		record.RawReference,
		hash,
		record.SyncRunID,
		record.Observation.AbsenceRetirement,
		record.ObservedAt,
	)
	return statements.execute(ctx, tx)
}

// lockRecordIdentities locks the records, and then the ids that they name now or named before in one sorted order. The
// record lock keeps two writers of one record apart when they name different ids.
func lockRecordIdentities(ctx context.Context, tx pgx.Tx, records []advisory.ObservationRecord, identityIDs []string) error {
	sources, recordIDs, keys := make([]string, 0, len(records)), make([]string, 0, len(records)), make([]string, 0, len(records))
	for _, record := range records {
		sources = append(sources, record.Observation.SourceID)
		recordIDs = append(recordIDs, record.Observation.RecordID)
		keys = append(keys, "record/"+record.Observation.SourceID+"/"+record.Observation.RecordID)
	}
	sort.Strings(keys)
	ids := append([]string{}, identityIDs...)
	var batch pgx.Batch
	batch.Queue(lockIdentities, keys)
	batch.Queue(`SELECT o.identity_ids FROM advisory_observations o
		JOIN unnest($1::text[], $2::text[]) AS k(source_id, record_id) ON o.source_id=k.source_id AND o.record_id=k.record_id
		WHERE o.is_current`, sources, recordIDs).Query(func(rows pgx.Rows) error {
		var stored []string
		_, err := pgx.ForEachRow(rows, []any{&stored}, func() error {
			ids = append(ids, stored...)
			return nil
		})
		return err
	})
	if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
		return fmt.Errorf("lock advisory records: %w", err)
	}
	sort.Strings(ids)
	if _, err := tx.Exec(ctx, lockIdentities, slices.Compact(ids)); err != nil {
		return fmt.Errorf("lock advisory identities: %w", err)
	}
	return nil
}

// lockIdentities takes the locks in the order of the array.
const lockIdentities = `SELECT pg_advisory_xact_lock(hashtextextended(id, 0)) FROM unnest($1::text[]) AS id`

// followStoredRecord adds what other documents contributed to the current observation of the record. It also returns the
// ids that the current observation has and the record no longer has. The caller holds the lock of the advisory identity,
// so two documents of one advisory cannot read the same state. The row lock covers a displacement by a record that
// shares only an alias.
//
// The table lock of the later write comes before the row lock. A snapshot holds a stronger table lock while it writes the
// rows, so a row lock taken first would leave both waiting for each other.
func followStoredRecord(ctx context.Context, tx pgx.Tx, record advisory.ObservationRecord) (advisory.ObservationRecord, []string, error) {
	recordID, hasDocument := record.Observation.RecordID, record.Observation.Advisory.Document != ""
	var ids []string
	var payload []byte
	var batch pgx.Batch
	batch.Queue(`LOCK TABLE advisory_observations IN ROW EXCLUSIVE MODE`)
	batch.Queue(`SELECT identity_ids, CASE WHEN $3 THEN normalized_payload END FROM advisory_observations WHERE source_id=$1 AND record_id=$2 AND is_current FOR UPDATE`,
		record.Observation.SourceID, recordID, hasDocument).QueryRow(func(row pgx.Row) error {
		if err := row.Scan(&ids, &payload); !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return nil
	})
	if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
		return advisory.ObservationRecord{}, nil, fmt.Errorf("load current observation %s: %w", recordID, err)
	}
	if hasDocument {
		var err error
		record, err = joinStoredDocuments(ctx, tx, record, payload)
		if err != nil {
			return advisory.ObservationRecord{}, nil, err
		}
	}
	return record, advisory.LostIDs(ids, record.IdentityIDs()), nil
}

func joinStoredDocuments(ctx context.Context, tx pgx.Tx, record advisory.ObservationRecord, payload []byte) (advisory.ObservationRecord, error) {
	var stored advisory.Observation
	if payload != nil {
		if err := json.Unmarshal(payload, &stored); err != nil {
			return advisory.ObservationRecord{}, fmt.Errorf("decode current observation %s: %w", record.Observation.RecordID, err)
		}
	}
	if incoming := record.Observation.Advisory; incoming.DocumentIncomplete != nil {
		if err := stored.Advisory.CheckReplacement(incoming); err != nil {
			return advisory.ObservationRecord{}, err
		}
		held, _, err := loadWithheldAdvisory(ctx, tx, record.Observation.SourceID, record.Observation.RecordID)
		if err != nil {
			return advisory.ObservationRecord{}, err
		}
		if err := held.Advisory.CheckReplacement(incoming); err != nil {
			return advisory.ObservationRecord{}, err
		}
	}
	if stored.Advisory.BlocksOmission(record.Observation.Advisory, false) {
		return advisory.ObservationRecord{}, advisory.ErrStaleDocument
	}
	// An explicit inert listing or a concurrent import can already have
	// emptied this document. Only signed omissions advance an empty watermark.
	// A withheld contribution still needs clearing even if the accepted one
	// is gone. Its release is rechecked under lock by clearWithheldDocuments.
	if incoming := record.Observation.Advisory; incoming.DocumentOmission && !record.Observation.SignatureVerified {
		current := make(advisory.DocumentRecords)
		current.Add(record.Observation.RecordID, stored.Advisory, false)
		entries := current[incoming.Document]
		if len(entries) == 0 || entries[0].Retracted {
			var held bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM advisory_withheld_records
 WHERE source_id=$1 AND record_id=$2
 AND data->'Documents' @> jsonb_build_array(jsonb_build_object('Document',$3::text)))`,
				record.Observation.SourceID, record.Observation.RecordID, incoming.Document).Scan(&held); err != nil {
				return advisory.ObservationRecord{}, fmt.Errorf("check withheld document contribution: %w", err)
			}
			if !held {
				return advisory.ObservationRecord{}, advisory.ErrStaleDocument
			}
		}
	}
	record.Observation = advisory.JoinObservation(stored, record.Observation)
	return record, nil
}

func observationID(sourceID, recordID, hash string) string {
	digest := sha256.Sum256([]byte(sourceID + "\x00" + recordID + "\x00" + hash))
	return hex.EncodeToString(digest[:])
}

func (r *AdvisoryMaterializer) loadConnectedObservations(ctx context.Context, tx pgx.Tx, identities []string, lock bool) ([]advisory.Observation, error) {
	known := map[string]struct{}{}
	for _, identity := range identities {
		known[identity] = struct{}{}
	}
	var observations []advisory.Observation
	for {
		ids := make([]string, 0, len(known))
		for id := range known {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		query := `SELECT normalized_payload FROM advisory_observations WHERE is_current AND identity_ids && $1::text[] ORDER BY source_id, record_id`
		if lock {
			query += ` FOR UPDATE`
		}
		rows, err := tx.Query(ctx, query, ids)
		if err != nil {
			return nil, fmt.Errorf("load connected observations: %w", err)
		}
		observations = observations[:0]
		changed := false
		for rows.Next() {
			var payload []byte
			if err := rows.Scan(&payload); err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan advisory observation: %w", err)
			}
			var observation advisory.Observation
			if err := json.Unmarshal(payload, &observation); err != nil {
				rows.Close()
				return nil, fmt.Errorf("decode advisory observation: %w", err)
			}
			observations = append(observations, observation)
			for _, id := range observationIDs(observation) {
				if _, ok := known[id]; !ok {
					known[id] = struct{}{}
					changed = true
				}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("iterate advisory observations: %w", err)
		}
		rows.Close()
		if !changed {
			break
		}
	}
	sort.Slice(observations, func(i, j int) bool {
		return observations[i].SourceID+"\x00"+observations[i].RecordID < observations[j].SourceID+"\x00"+observations[j].RecordID
	})
	return observations, nil
}

func observationIDs(observation advisory.Observation) []string {
	ids := append([]string{observation.Advisory.ID}, observation.Advisory.Aliases...)
	seen := map[string]struct{}{}
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// loadHeldAliases returns the ids that each canonical holds. It locks nothing.
func loadHeldAliases(ctx context.Context, tx pgx.Tx, canonicals []string) (map[string][]string, error) {
	rows, err := tx.Query(ctx, `SELECT canonical_id, alias_id FROM advisory_aliases WHERE canonical_id = ANY($1::text[]) ORDER BY alias_id`, canonicals)
	if err != nil {
		return nil, fmt.Errorf("expand advisory aliases: %w", err)
	}
	held := map[string][]string{}
	var canonicalID, id string
	if _, err := pgx.ForEachRow(rows, []any{&canonicalID, &id}, func() error {
		held[canonicalID] = append(held[canonicalID], id)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read advisory aliases: %w", err)
	}
	return held, nil
}

// Lock only the aliases of the current group. Other groups must acquire their
// identity locks before taking their own row locks.
func loadAliasOwners(ctx context.Context, tx pgx.Tx, ids []string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT alias_id, canonical_id FROM advisory_aliases WHERE alias_id = ANY($1::text[]) ORDER BY alias_id FOR UPDATE`, ids)
	if err != nil {
		return nil, fmt.Errorf("load advisory aliases: %w", err)
	}
	owners := map[string]string{}
	var id, owner string
	_, err = pgx.ForEachRow(rows, []any{&id, &owner}, func() error {
		owners[id] = owner
		return nil
	})
	return owners, err
}

// subsumedOwners returns, sorted, the existing canonicals that the merge subsumes (their id is now one of the merged
// canonical's identities). An id that any other canonical owns is a conflict.
func subsumedOwners(canonical advisory.Canonical, ids []string, owners map[string]string) ([]string, error) {
	var subsumed []string
	for _, id := range ids {
		owner, owned := owners[id]
		if !owned || owner == canonical.Advisory.ID {
			continue
		}
		if !advisory.Subsumes(canonical, owner) {
			return nil, advisory.NewConflictError(advisory.ConflictAliasOwned, fmt.Sprintf("alias %s maps to %s", id, owner), id, owner, canonical.Advisory.ID)
		}
		subsumed = append(subsumed, owner)
	}
	sort.Strings(subsumed)
	return slices.Compact(subsumed), nil
}

func loadPreviousCanonical(ctx context.Context, tx pgx.Tx, id string) (advisory.Canonical, string, int64, error) {
	var payload []byte
	var hash string
	var revision int64
	err := tx.QueryRow(ctx, `SELECT data, content_hash, revision FROM advisory_revisions WHERE advisory_id=$1 ORDER BY revision DESC LIMIT 1`, id).Scan(&payload, &hash, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return advisory.Canonical{}, "", 0, nil
	}
	if err != nil {
		return advisory.Canonical{}, "", 0, fmt.Errorf("load advisory revision: %w", err)
	}
	canonical, err := decodeCanonical(payload)
	if err != nil {
		return advisory.Canonical{}, "", 0, err
	}
	return canonical, hash, revision, nil
}

func decodeCanonical(payload []byte) (advisory.Canonical, error) {
	var envelope canonicalRevisionEnvelope
	if err := json.Unmarshal(payload, &envelope); err == nil && envelope.Version == 1 {
		return envelope.Value, nil
	}
	var legacy advisory.Advisory
	if err := json.Unmarshal(payload, &legacy); err != nil {
		return advisory.Canonical{}, fmt.Errorf("decode canonical projection: %w", err)
	}
	return advisory.Canonical{Advisory: legacy, Status: advisory.StatusActive}, nil
}

func (r *AdvisoryMaterializer) GetCanonical(ctx context.Context, id string) (advisory.Canonical, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	var canonicalID string
	if err := r.pool.QueryRow(ctx, `SELECT canonical_id FROM advisory_aliases WHERE alias_id=$1`, id).Scan(&canonicalID); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return advisory.Canonical{}, fmt.Errorf("resolve advisory alias: %w", err)
		}
		canonicalID = id
	}
	var payload []byte
	err := r.pool.QueryRow(ctx, `SELECT data FROM advisory_revisions WHERE advisory_id=$1 ORDER BY revision DESC LIMIT 1`, canonicalID).Scan(&payload)
	if errors.Is(err, pgx.ErrNoRows) {
		err = r.pool.QueryRow(ctx, `SELECT data FROM advisories WHERE id=$1`, canonicalID).Scan(&payload)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return advisory.Canonical{}, fmt.Errorf("advisory %s: %w", id, shared.ErrNotFound)
	}
	if err != nil {
		return advisory.Canonical{}, fmt.Errorf("load canonical advisory: %w", err)
	}
	return decodeCanonical(payload)
}

// Resolve the owner in the same snapshot as the requested revision. Any history
// pins an ID to its own revisions, even if the number or time filter excludes them all.
const advisoryHistoryOwnerSQL = `COALESCE(
	(SELECT advisory_id FROM advisory_revisions WHERE advisory_id=$1 LIMIT 1),
	(SELECT canonical_id FROM advisory_aliases WHERE alias_id=$1))`

func (r *AdvisoryMaterializer) GetCanonicalAtRevision(ctx context.Context, id string, revision int64) (advisory.Canonical, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	var payload []byte
	if err := r.pool.QueryRow(ctx, `SELECT data FROM advisory_revisions
		WHERE advisory_id=`+advisoryHistoryOwnerSQL+` AND revision=$2`, id, revision).Scan(&payload); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return advisory.Canonical{}, fmt.Errorf("advisory %s revision %d: %w", id, revision, shared.ErrNotFound)
		}
		return advisory.Canonical{}, fmt.Errorf("load canonical advisory revision: %w", err)
	}
	return decodeCanonical(payload)
}

func (r *AdvisoryMaterializer) CurrentRevision(ctx context.Context, id string) (int64, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	var canonicalID string
	if err := r.pool.QueryRow(ctx, `SELECT canonical_id FROM advisory_aliases WHERE alias_id=$1`, id).Scan(&canonicalID); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return 0, fmt.Errorf("resolve advisory alias: %w", err)
		}
		canonicalID = id
	}
	var revision int64
	if err := r.pool.QueryRow(ctx, `SELECT revision FROM advisory_revisions WHERE advisory_id=$1 ORDER BY revision DESC LIMIT 1`, canonicalID).Scan(&revision); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, fmt.Errorf("advisory %s: %w", id, shared.ErrNotFound)
		}
		return 0, fmt.Errorf("load current advisory revision: %w", err)
	}
	return revision, nil
}

func (r *AdvisoryMaterializer) ByPackage(ctx context.Context, ecosystem, packageName string) ([]advisory.Advisory, error) {
	rows, err := r.pool.Query(ctx, `SELECT a.data FROM advisories a JOIN advisory_affects af ON af.advisory_id=a.id WHERE af.ecosystem=$1 AND af.package=$2 ORDER BY a.id COLLATE "C"`, ecosystem, packageName)
	if err != nil {
		return nil, fmt.Errorf("list canonical advisories by package: %w", err)
	}
	defer rows.Close()
	out := make([]advisory.Advisory, 0)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, fmt.Errorf("scan canonical advisory by package: %w", err)
		}
		var item advisory.Advisory
		if err := json.Unmarshal(payload, &item); err != nil {
			return nil, fmt.Errorf("decode canonical advisory by package: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (r *AdvisoryMaterializer) ByCPE(ctx context.Context, part, vendor, product string) ([]advisory.Advisory, error) {
	rows, err := r.pool.Query(ctx, `SELECT a.data FROM advisories a JOIN advisory_cpe_affects af ON af.advisory_id=a.id WHERE af.cpe_part=$1 AND af.cpe_vendor=$2 AND af.cpe_product=$3 ORDER BY a.id COLLATE "C"`, strings.ToLower(strings.TrimSpace(part)), strings.ToLower(strings.TrimSpace(vendor)), strings.ToLower(strings.TrimSpace(product)))
	if err != nil {
		return nil, fmt.Errorf("list canonical advisories by CPE: %w", err)
	}
	defer rows.Close()
	out := make([]advisory.Advisory, 0)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, fmt.Errorf("scan canonical advisory by CPE: %w", err)
		}
		var item advisory.Advisory
		if err := json.Unmarshal(payload, &item); err != nil {
			return nil, fmt.Errorf("decode canonical advisory by CPE: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (r *AdvisoryMaterializer) ListAdvisoryRevisions(ctx context.Context, after string, snapshotAt time.Time, limit int) (ports.AdvisoryRevisionPage, error) {
	if snapshotAt.IsZero() {
		return ports.AdvisoryRevisionPage{}, fmt.Errorf("%w: advisory corpus snapshot time is required", shared.ErrValidation)
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := r.pool.Query(ctx, `SELECT advisory_id,revision,created_at FROM (
		SELECT DISTINCT ON (advisory_id) advisory_id,revision,created_at
		FROM advisory_revisions WHERE advisory_id>$1 AND created_at<=$2
		ORDER BY advisory_id,revision DESC
	) latest ORDER BY advisory_id COLLATE "C" LIMIT $3`, strings.ToUpper(strings.TrimSpace(after)), snapshotAt, limit+1)
	if err != nil {
		return ports.AdvisoryRevisionPage{}, fmt.Errorf("list advisory corpus: %w", err)
	}
	defer rows.Close()
	page := ports.AdvisoryRevisionPage{}
	for rows.Next() {
		var item ports.AdvisoryRevisionRef
		if err := rows.Scan(&item.ID, &item.Revision, &item.CreatedAt); err != nil {
			return ports.AdvisoryRevisionPage{}, fmt.Errorf("scan advisory corpus: %w", err)
		}
		page.Items = append(page.Items, item)
	}
	if err := rows.Err(); err != nil {
		return ports.AdvisoryRevisionPage{}, err
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		page.Next = page.Items[len(page.Items)-1].ID
	}
	return page, nil
}

func (r *AdvisoryMaterializer) AdvisoryRevisionAt(ctx context.Context, advisoryID string, snapshotAt time.Time) (ports.AdvisoryRevisionRef, error) {
	advisoryID = strings.ToUpper(strings.TrimSpace(advisoryID))
	if advisoryID == "" || snapshotAt.IsZero() {
		return ports.AdvisoryRevisionRef{}, fmt.Errorf("%w: advisory corpus snapshot identity is required", shared.ErrValidation)
	}
	var item ports.AdvisoryRevisionRef
	if err := r.pool.QueryRow(ctx, `SELECT advisory_id,revision,created_at FROM advisory_revisions
		WHERE advisory_id=`+advisoryHistoryOwnerSQL+` AND created_at<=$2
		ORDER BY revision DESC LIMIT 1`, advisoryID, snapshotAt).Scan(&item.ID, &item.Revision, &item.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ports.AdvisoryRevisionRef{}, fmt.Errorf("advisory %s at snapshot: %w", advisoryID, shared.ErrNotFound)
		}
		return ports.AdvisoryRevisionRef{}, fmt.Errorf("load advisory revision at snapshot: %w", err)
	}
	return item, nil
}

func (r *AdvisoryMaterializer) MarkAdvisoryEvaluated(ctx context.Context, tenantID shared.ID, advisoryID string, revision int64, evaluatedAt time.Time) error {
	contextTenant, ok := shared.TenantFrom(ctx)
	tenantID = shared.TenantOrDefault(tenantID)
	advisoryID = strings.ToUpper(strings.TrimSpace(advisoryID))
	if !ok || shared.TenantOrDefault(contextTenant) != tenantID || advisoryID == "" || revision <= 0 || evaluatedAt.IsZero() {
		return fmt.Errorf("%w: advisory evaluation checkpoint is invalid", shared.ErrValidation)
	}
	return WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM advisory_revisions WHERE advisory_id=$1 AND revision=$2)`, advisoryID, revision).Scan(&exists); err != nil {
			return fmt.Errorf("check advisory revision: %w", err)
		}
		if !exists {
			return fmt.Errorf("advisory %s revision %d: %w", advisoryID, revision, shared.ErrNotFound)
		}
		_, err := tx.Exec(ctx, `INSERT INTO advisory_evaluation_checkpoints(tenant_id,advisory_id,evaluated_revision,evaluated_at)
			VALUES($1,$2,$3,$4)
			ON CONFLICT (tenant_id,advisory_id) DO UPDATE SET
				evaluated_revision=GREATEST(advisory_evaluation_checkpoints.evaluated_revision,EXCLUDED.evaluated_revision),
				evaluated_at=CASE WHEN EXCLUDED.evaluated_revision>advisory_evaluation_checkpoints.evaluated_revision THEN EXCLUDED.evaluated_at ELSE advisory_evaluation_checkpoints.evaluated_at END`,
			tenantID.String(), advisoryID, revision, evaluatedAt.UTC())
		if err != nil {
			return fmt.Errorf("mark advisory evaluated: %w", err)
		}
		return nil
	})
}

func (r *AdvisoryMaterializer) OldestUnevaluatedAdvisory(ctx context.Context, tenantID shared.ID) (*vulnerabilityintel.EvaluationLag, error) {
	contextTenant, ok := shared.TenantFrom(ctx)
	tenantID = shared.TenantOrDefault(tenantID)
	if !ok || shared.TenantOrDefault(contextTenant) != tenantID {
		return nil, fmt.Errorf("%w: tenant context is required", shared.ErrValidation)
	}
	var lag *vulnerabilityintel.EvaluationLag
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		var item vulnerabilityintel.EvaluationLag
		err := tx.QueryRow(ctx, `WITH current_revisions AS (
				SELECT advisory_id,max(revision) AS current_revision FROM advisory_revisions GROUP BY advisory_id
			), lagged AS (
				SELECT current_revisions.advisory_id,current_revisions.current_revision,
					COALESCE(checkpoints.evaluated_revision,0) AS evaluated_revision,
					min(revisions.created_at) AS changed_at
				FROM current_revisions
				LEFT JOIN advisory_evaluation_checkpoints checkpoints
					ON checkpoints.tenant_id=$1 AND checkpoints.advisory_id=current_revisions.advisory_id
				JOIN advisory_revisions revisions
					ON revisions.advisory_id=current_revisions.advisory_id
					AND revisions.revision>COALESCE(checkpoints.evaluated_revision,0)
				WHERE COALESCE(checkpoints.evaluated_revision,0)<current_revisions.current_revision
				GROUP BY current_revisions.advisory_id,current_revisions.current_revision,checkpoints.evaluated_revision
			)
			SELECT advisory_id,current_revision,evaluated_revision,changed_at FROM lagged ORDER BY changed_at,advisory_id COLLATE "C" LIMIT 1`, tenantID.String()).Scan(&item.AdvisoryID, &item.CurrentRevision, &item.EvaluatedRevision, &item.ChangedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("load oldest unevaluated advisory: %w", err)
		}
		lag = &item
		return nil
	})
	return lag, err
}

func (r *AdvisoryMaterializer) GetVulnerabilityAdvisory(ctx context.Context, id string) (vulnerabilityintel.AdvisoryItem, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	var owner string
	var revision int64
	var payload []byte
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT advisory_id,revision,data FROM advisory_revisions
			WHERE advisory_id=COALESCE((SELECT canonical_id FROM advisory_aliases WHERE alias_id=$1),$1)
			ORDER BY revision DESC LIMIT 1`, id).Scan(&owner, &revision, &payload)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return vulnerabilityintel.AdvisoryItem{}, fmt.Errorf("advisory %s: %w", id, shared.ErrNotFound)
	}
	if err != nil {
		return vulnerabilityintel.AdvisoryItem{}, fmt.Errorf("load current advisory: %w", err)
	}
	canonical, err := decodeCanonical(payload)
	if err != nil {
		return vulnerabilityintel.AdvisoryItem{}, err
	}
	if canonical.Advisory.ID != owner {
		return vulnerabilityintel.AdvisoryItem{}, fmt.Errorf("advisory revision does not match its owner")
	}
	return vulnerabilityintel.AdvisoryItem{Canonical: canonical, Revision: revision}, nil
}

func (r *AdvisoryMaterializer) ListVulnerabilityAdvisories(ctx context.Context, tenantID shared.ID, query vulnerabilityintel.AdvisoryQuery) (vulnerabilityintel.AdvisoryPage, error) {
	contextTenant, ok := shared.TenantFrom(ctx)
	tenantID = shared.TenantOrDefault(tenantID)
	if !ok || shared.TenantOrDefault(contextTenant) != tenantID {
		return vulnerabilityintel.AdvisoryPage{}, fmt.Errorf("%w: tenant context is required", shared.ErrValidation)
	}
	query = query.Normalize()
	if err := validateAdvisoryQuery(query); err != nil {
		return vulnerabilityintel.AdvisoryPage{}, err
	}
	statuses := make([]string, 0, len(query.Statuses))
	for _, status := range query.Statuses {
		statuses = append(statuses, string(status))
	}
	var kev bool
	if query.KEV != nil {
		kev = *query.KEV
	}
	var minCVSS, maxCVSS float64
	if query.MinCVSS != nil {
		minCVSS = *query.MinCVSS
	}
	if query.MaxCVSS != nil {
		maxCVSS = *query.MaxCVSS
	}
	riskPriorities := append([]int{}, query.RiskPriorities...)
	for _, priority := range riskPriorities {
		if priority < 1 || priority > 5 {
			return vulnerabilityintel.AdvisoryPage{}, fmt.Errorf("%w: invalid advisory risk priority", shared.ErrValidation)
		}
	}
	riskTrends := make([]string, len(query.RiskTrends))
	for index, trend := range query.RiskTrends {
		if !trend.Valid() {
			return vulnerabilityintel.AdvisoryPage{}, fmt.Errorf("%w: invalid advisory risk trend", shared.ErrValidation)
		}
		riskTrends[index] = string(trend)
	}
	detectionStates := make([]string, len(query.DetectionStates))
	for index, state := range query.DetectionStates {
		if !state.Valid() {
			return vulnerabilityintel.AdvisoryPage{}, fmt.Errorf("%w: invalid advisory detection state", shared.ErrValidation)
		}
		detectionStates[index] = string(state)
	}
	actionStates := make([]string, len(query.ActionStates))
	for index, state := range query.ActionStates {
		if !state.Valid() {
			return vulnerabilityintel.AdvisoryPage{}, fmt.Errorf("%w: invalid advisory action state", shared.ErrValidation)
		}
		actionStates[index] = string(state)
	}
	page := vulnerabilityintel.AdvisoryPage{}
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH latest AS (
			SELECT DISTINCT ON (revisions.advisory_id) revisions.advisory_id,revisions.revision,revisions.data,revisions.changed_fields,revisions.created_at
			FROM advisory_revisions revisions ORDER BY revisions.advisory_id,revisions.revision DESC
		), ranked_risk AS (
			SELECT assessment.advisory_id,assessment.priority,assessment.risk_score,assessment.previous_assessment_id,
				row_number() OVER (PARTITION BY assessment.advisory_id ORDER BY assessment.priority,assessment.risk_score DESC,assessment.assessed_at DESC,assessment.id DESC) rank
			FROM vulnerability_current_risk_assessments current
			JOIN vulnerability_risk_assessments assessment ON assessment.tenant_id=current.tenant_id AND assessment.id=current.assessment_id
			WHERE current.tenant_id=$11
		), risk AS (
			SELECT current.advisory_id,current.priority,CASE
				WHEN current.previous_assessment_id IS NULL THEN 'new'
				WHEN current.priority<previous.priority OR (current.priority=previous.priority AND current.risk_score>previous.risk_score) THEN 'increased'
				WHEN current.priority>previous.priority OR (current.priority=previous.priority AND current.risk_score<previous.risk_score) THEN 'decreased'
				ELSE 'unchanged' END AS trend
			FROM ranked_risk current LEFT JOIN vulnerability_risk_assessments previous
				ON previous.tenant_id=$11 AND previous.id=current.previous_assessment_id WHERE current.rank=1
		)
		SELECT latest.advisory_id,latest.revision,latest.data,latest.changed_fields,latest.created_at FROM latest
		LEFT JOIN risk ON risk.advisory_id=latest.advisory_id
		WHERE latest.advisory_id>$1
		AND (COALESCE(cardinality($2::text[]),0)=0 OR latest.data#>>'{canonical,Status}'=ANY($2::text[]))
		AND ($3='' OR lower(latest.advisory_id) LIKE '%'||lower($3)||'%' OR lower(COALESCE(latest.data#>>'{canonical,Advisory,Summary}','')) LIKE '%'||lower($3)||'%'
			OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(latest.data#>'{canonical,Advisory,Aliases}')='array' THEN latest.data#>'{canonical,Advisory,Aliases}' ELSE '[]'::jsonb END) alias WHERE lower(alias) LIKE '%'||lower($3)||'%'))
		AND (NOT $4 OR COALESCE((latest.data#>>'{canonical,KEV}')::boolean,false)=$5)
		AND (NOT $6 OR COALESCE((latest.data#>>'{canonical,Advisory,CVSSScore}')::double precision,0)>=$7)
		AND (NOT $8 OR COALESCE((latest.data#>>'{canonical,Advisory,CVSSScore}')::double precision,0)<=$9)
		AND ($10='' OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(latest.data#>'{canonical,Sources}')='array' THEN latest.data#>'{canonical,Sources}' ELSE '[]'::jsonb END) source WHERE lower(source) LIKE '%'||lower($10)||'%'))
		AND (COALESCE(cardinality($12::int[]),0)=0 OR COALESCE(risk.priority,0)=ANY($12::int[]))
		AND (COALESCE(cardinality($13::text[]),0)=0 OR COALESCE(risk.trend,'none')=ANY($13::text[]))
		AND ($14='' OR EXISTS (SELECT 1 FROM vulnerability_occurrences occurrence
			LEFT JOIN engagements engagement ON engagement.tenant_id=occurrence.tenant_id AND engagement.id=occurrence.engagement_id
			WHERE occurrence.tenant_id=$11 AND occurrence.advisory_id=latest.advisory_id
			AND lower(concat_ws(' ',occurrence.engagement_id,COALESCE(engagement.business_asset_id,''),COALESCE(engagement.name,''),occurrence.component_id,occurrence.component_fingerprint,occurrence.package_name,occurrence.component_cpe)) LIKE '%'||lower($14)||'%'))
		AND (COALESCE(cardinality($15::text[]),0)=0 OR EXISTS (SELECT 1 FROM vulnerability_occurrences occurrence
			WHERE occurrence.tenant_id=$11 AND occurrence.advisory_id=latest.advisory_id AND occurrence.state=ANY($15::text[])))
		AND ((COALESCE(cardinality($16::text[]),0)=0 AND NOT $17) OR ($17 AND NOT EXISTS (SELECT 1 FROM vulnerability_actions action
			JOIN vulnerability_risk_transitions transition ON transition.tenant_id=action.tenant_id AND transition.id=action.transition_id
			WHERE action.tenant_id=$11 AND transition.advisory_id=latest.advisory_id)) OR EXISTS (
			SELECT 1 FROM vulnerability_actions action JOIN vulnerability_risk_transitions transition
			ON transition.tenant_id=action.tenant_id AND transition.id=action.transition_id
			WHERE action.tenant_id=$11 AND transition.advisory_id=latest.advisory_id AND action.status=ANY($16::text[])))
		ORDER BY latest.advisory_id COLLATE "C" LIMIT $18`, query.AfterID, statuses, query.Search, query.KEV != nil, kev, query.MinCVSS != nil, minCVSS, query.MaxCVSS != nil, maxCVSS, query.Source,
			tenantID.String(), riskPriorities, riskTrends, query.AffectedAsset, detectionStates, actionStates, query.NoActions, query.Limit+1)
		if err != nil {
			return fmt.Errorf("list vulnerability advisories: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var advisoryID string
			var item vulnerabilityintel.AdvisoryItem
			var payload, fields []byte
			if err := rows.Scan(&advisoryID, &item.Revision, &payload, &fields, &item.ChangedAt); err != nil {
				return fmt.Errorf("scan vulnerability advisory: %w", err)
			}
			canonical, err := decodeCanonical(payload)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(fields, &item.ChangedFields); err != nil {
				return fmt.Errorf("decode vulnerability advisory changes: %w", err)
			}
			item.Canonical = canonical
			page.Items = append(page.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return vulnerabilityintel.AdvisoryPage{}, err
	}
	if len(page.Items) > query.Limit {
		page.Items = page.Items[:query.Limit]
		page.Next = page.Items[len(page.Items)-1].Canonical.Advisory.ID
	}
	return page, nil
}

func (*AdvisoryMaterializer) SupportsServerAdvisoryFilters() bool { return true }

func (r *AdvisoryMaterializer) SummarizeVulnerabilityCoverage(ctx context.Context, tenantID shared.ID, requests []vulnerabilityintel.AdvisoryCoverageRequest) (map[string]vulnerabilityintel.AdvisoryCoverageSummary, error) {
	contextTenant, ok := shared.TenantFrom(ctx)
	tenantID = shared.TenantOrDefault(tenantID)
	if !ok || shared.TenantOrDefault(contextTenant) != tenantID {
		return nil, fmt.Errorf("%w: coverage summary tenant does not match context", shared.ErrValidation)
	}
	ids := make([]string, 0, len(requests))
	revisions := make([]int64, 0, len(requests))
	for _, request := range requests {
		id := strings.ToUpper(strings.TrimSpace(request.AdvisoryID))
		if id == "" || request.Revision <= 0 {
			return nil, fmt.Errorf("%w: invalid advisory coverage request", shared.ErrValidation)
		}
		ids, revisions = append(ids, id), append(revisions, request.Revision)
	}
	out := make(map[string]vulnerabilityintel.AdvisoryCoverageSummary, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH requested AS (
			SELECT advisory_id,revision FROM unnest($2::text[],$3::bigint[]) requested(advisory_id,revision)
		), inventory AS (
			SELECT count(*) FILTER (WHERE inventory.current_generation IS NOT NULL) AS current_count,
				COALESCE(bool_or(inventory.latest_admitted_generation>COALESCE(inventory.current_generation,0)),false) AS newer_unpublished,
				COALESCE(sum(sbom.identity_resolved),0) AS resolved_count,
				COALESCE(sum(sbom.identity_unsupported),0) AS unsupported_count
			FROM vulnerability_inventory_scopes inventory
			LEFT JOIN sboms sbom ON sbom.tenant_id=inventory.tenant_id AND sbom.id=inventory.current_sbom_id
			WHERE inventory.tenant_id=$1
		), work AS (
			SELECT COALESCE(bool_or(work.state<>'completed'),false) AS pending
			FROM vulnerability_inventory_scopes inventory
			JOIN vulnerability_inventory_work work ON work.tenant_id=inventory.tenant_id
				AND work.engagement_id=inventory.engagement_id AND work.inventory_scope=inventory.inventory_scope
				AND work.inventory_generation=inventory.current_generation AND work.sbom_id=inventory.current_sbom_id
			WHERE inventory.tenant_id=$1
		)
		SELECT requested.advisory_id,CASE
			WHEN EXISTS (SELECT 1 FROM vulnerability_occurrences occurrence WHERE occurrence.tenant_id=$1 AND occurrence.advisory_id=requested.advisory_id AND occurrence.state='detected') THEN 'affected'
			WHEN inventory.current_count=0 THEN 'incomplete_inventory'
			WHEN inventory.newer_unpublished THEN 'incomplete_inventory'
			WHEN COALESCE(checkpoint.evaluated_revision,0)<requested.revision THEN 'not_evaluated'
			WHEN work.pending THEN 'not_evaluated'
			WHEN inventory.unsupported_count>0 THEN 'unsupported_identity'
			ELSE 'evaluated_not_affected' END AS state,
			CASE
			WHEN EXISTS (SELECT 1 FROM vulnerability_occurrences occurrence WHERE occurrence.tenant_id=$1 AND occurrence.advisory_id=requested.advisory_id AND occurrence.state='detected') THEN 'active_occurrence'
			WHEN inventory.current_count=0 THEN 'no_authoritative_inventory'
			WHEN inventory.newer_unpublished THEN 'newer_inventory_not_authoritative'
			WHEN COALESCE(checkpoint.evaluated_revision,0)<requested.revision THEN 'advisory_revision_pending'
			WHEN work.pending THEN 'inventory_generation_pending'
			WHEN inventory.unsupported_count>0 THEN 'unsupported_component_identity'
			ELSE 'complete_evaluation' END AS reason
		FROM requested CROSS JOIN inventory CROSS JOIN work
		LEFT JOIN advisory_evaluation_checkpoints checkpoint ON checkpoint.tenant_id=$1 AND checkpoint.advisory_id=requested.advisory_id`, tenantID.String(), ids, revisions)
		if err != nil {
			return fmt.Errorf("summarize vulnerability coverage: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var advisoryID, state, reason string
			if err := rows.Scan(&advisoryID, &state, &reason); err != nil {
				return fmt.Errorf("scan vulnerability coverage: %w", err)
			}
			summary := vulnerabilityintel.AdvisoryCoverageSummary{State: vulnerabilityintel.CoverageState(state), Reason: reason}
			if !summary.State.Valid() {
				return fmt.Errorf("%w: invalid stored vulnerability coverage state", shared.ErrValidation)
			}
			out[advisoryID] = summary
		}
		return rows.Err()
	})
	return out, err
}

func (r *AdvisoryMaterializer) CountVulnerabilityAdvisoriesChangedSince(ctx context.Context, since time.Time) (int64, error) {
	if _, ok := shared.TenantFrom(ctx); !ok || since.IsZero() {
		return 0, fmt.Errorf("%w: tenant context and since are required", shared.ErrValidation)
	}
	var count int64
	if err := r.pool.QueryRow(ctx, `SELECT count(*) FROM (
		SELECT DISTINCT ON (advisory_id) advisory_id,created_at FROM advisory_revisions ORDER BY advisory_id,revision DESC
	) latest WHERE created_at>=$1`, since).Scan(&count); err != nil {
		return 0, fmt.Errorf("count changed vulnerability advisories: %w", err)
	}
	return count, nil
}

func (r *AdvisoryMaterializer) CountVulnerabilityAdvisoryDailyImpact(ctx context.Context, since time.Time) (vulnerabilityintel.AdvisoryDailyImpact, error) {
	if _, ok := shared.TenantFrom(ctx); !ok || since.IsZero() {
		return vulnerabilityintel.AdvisoryDailyImpact{}, fmt.Errorf("%w: tenant context and since are required", shared.ErrValidation)
	}
	var impact vulnerabilityintel.AdvisoryDailyImpact
	err := r.pool.QueryRow(ctx, `WITH history AS (
		SELECT advisory_id,min(created_at) AS first_ingested_at
		FROM advisory_revisions GROUP BY advisory_id
	), latest AS (
		SELECT DISTINCT ON (advisory_id) advisory_id,data
		FROM advisory_revisions ORDER BY advisory_id,revision DESC
	)
	SELECT count(*) FILTER (WHERE NULLIF(latest.data#>>'{canonical,PublishedAt}','')::timestamptz >= $1),
	       count(*) FILTER (WHERE history.first_ingested_at >= $1)
	FROM history JOIN latest USING(advisory_id)`, since.UTC()).Scan(&impact.NewlyDisclosed, &impact.NewlyIngested)
	if err != nil {
		return vulnerabilityintel.AdvisoryDailyImpact{}, fmt.Errorf("count vulnerability advisory daily impact: %w", err)
	}
	return impact, nil
}

func (r *AdvisoryMaterializer) ListVulnerabilityAdvisoryRevisions(ctx context.Context, query vulnerabilityintel.AdvisoryRevisionQuery) (vulnerabilityintel.AdvisoryRevisionPage, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return vulnerabilityintel.AdvisoryRevisionPage{}, fmt.Errorf("%w: tenant context is required", shared.ErrValidation)
	}
	tenantID = shared.TenantOrDefault(tenantID)
	query.AdvisoryID = strings.ToUpper(strings.TrimSpace(query.AdvisoryID))
	query.Limit = vulnerabilityintel.NormalizeLimit(query.Limit)
	if query.AdvisoryID == "" || query.BeforeRevision < 0 {
		return vulnerabilityintel.AdvisoryRevisionPage{}, fmt.Errorf("%w: advisory revision query is invalid", shared.ErrValidation)
	}
	// Resolve the owner and read its page in one snapshot. An ID with any history stays
	// pinned to it, even when the cursor excludes all its revisions.
	page := vulnerabilityintel.AdvisoryRevisionPage{}
	var found bool
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT COALESCE(revisions.revision,0),COALESCE(revisions.data,owner.data),
			revisions.changed_fields,COALESCE(revisions.created_at,owner.created_at),
			COALESCE(array_agg(links.sync_run_id ORDER BY links.sync_run_id) FILTER (WHERE jobs.id IS NOT NULL),'{}')
			FROM advisories owner
			LEFT JOIN LATERAL (
				SELECT revision,data,changed_fields,created_at FROM advisory_revisions
				WHERE advisory_id=owner.id AND ($2::bigint=0 OR revision<$2)
				ORDER BY revision DESC LIMIT $3
			) revisions ON true
			LEFT JOIN advisory_revision_sync_runs links ON links.advisory_id=owner.id AND links.revision=revisions.revision
			LEFT JOIN vulnerability_sync_runs runs ON runs.id=links.sync_run_id
			LEFT JOIN jobs ON jobs.id=runs.durable_job_id AND jobs.tenant_id=$4
			WHERE owner.id=COALESCE(
				(SELECT advisory_id FROM advisory_revisions WHERE advisory_id=$1 LIMIT 1),
				(SELECT canonical_id FROM advisory_aliases WHERE alias_id=$1),$1)
			GROUP BY owner.id,revisions.revision,revisions.data,revisions.changed_fields,revisions.created_at
			ORDER BY revisions.revision DESC`, query.AdvisoryID, query.BeforeRevision, query.Limit+1, tenantID.String())
		if err != nil {
			return fmt.Errorf("list advisory revisions: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item vulnerabilityintel.AdvisoryRevisionItem
			var payload, fields []byte
			var syncRunIDs []string
			if err := rows.Scan(&item.Revision, &payload, &fields, &item.ChangedAt, &syncRunIDs); err != nil {
				return fmt.Errorf("scan advisory revision: %w", err)
			}
			item.SyncRunIDs = make([]shared.ID, len(syncRunIDs))
			for index, runID := range syncRunIDs {
				item.SyncRunIDs[index] = shared.ID(runID)
			}
			canonical, err := decodeCanonical(payload)
			if err != nil {
				return err
			}
			found = true
			if item.Revision == 0 { // The owner exists but there are no revisions on this page.
				continue
			}
			if err := json.Unmarshal(fields, &item.ChangedFields); err != nil {
				return fmt.Errorf("decode advisory revision changes: %w", err)
			}
			item.Canonical = canonical
			page.Items = append(page.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return vulnerabilityintel.AdvisoryRevisionPage{}, err
	}
	if !found {
		return vulnerabilityintel.AdvisoryRevisionPage{}, fmt.Errorf("advisory %s: %w", query.AdvisoryID, shared.ErrNotFound)
	}
	if len(page.Items) > query.Limit {
		page.Items = page.Items[:query.Limit]
		page.Next = page.Items[len(page.Items)-1].Revision
	}
	return page, nil
}

func (r *AdvisoryMaterializer) ListVulnerabilitySyncRunRevisions(ctx context.Context, runIDs []shared.ID, limitPerRun int) (map[shared.ID]vulnerabilityintel.AdvisoryRevisionLinkPage, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return nil, fmt.Errorf("%w: tenant context is required", shared.ErrValidation)
	}
	tenantID = shared.TenantOrDefault(tenantID)
	if limitPerRun <= 0 || limitPerRun > vulnerabilityintel.MaxPageSize {
		return nil, fmt.Errorf("%w: invalid sync run revision limit", shared.ErrValidation)
	}
	ids := make([]string, 0, len(runIDs))
	for _, runID := range runIDs {
		if !runID.IsZero() {
			ids = append(ids, runID.String())
		}
	}
	out := make(map[shared.ID]vulnerabilityintel.AdvisoryRevisionLinkPage, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH ranked AS (
			SELECT links.sync_run_id,revisions.advisory_id,revisions.revision,revisions.created_at,
				row_number() OVER (PARTITION BY links.sync_run_id ORDER BY revisions.created_at DESC,revisions.advisory_id,revisions.revision DESC) AS rank
			FROM advisory_revision_sync_runs links
			JOIN advisory_revisions revisions ON revisions.advisory_id=links.advisory_id AND revisions.revision=links.revision
			JOIN vulnerability_sync_runs runs ON runs.id=links.sync_run_id
			JOIN jobs ON jobs.id=runs.durable_job_id AND jobs.tenant_id=$2
			WHERE links.sync_run_id=ANY($1::text[])
		)
		SELECT sync_run_id,advisory_id,revision,created_at FROM ranked WHERE rank<=$3 ORDER BY sync_run_id,rank`, ids, tenantID.String(), limitPerRun+1)
		if err != nil {
			return fmt.Errorf("list sync run advisory revisions: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var runID shared.ID
			var link vulnerabilityintel.AdvisoryRevisionLink
			if err := rows.Scan(&runID, &link.AdvisoryID, &link.Revision, &link.ChangedAt); err != nil {
				return fmt.Errorf("scan sync run advisory revision: %w", err)
			}
			page := out[runID]
			if len(page.Items) < limitPerRun {
				page.Items = append(page.Items, link)
			} else {
				page.Truncated = true
			}
			out[runID] = page
		}
		return rows.Err()
	})
	return out, err
}

func observationSyncRunIDs(records []advisory.ObservationRecord) []shared.ID {
	seen := map[shared.ID]struct{}{}
	for _, record := range records {
		runID := shared.ID(strings.TrimSpace(record.SyncRunID))
		if !runID.IsZero() {
			seen[runID] = struct{}{}
		}
	}
	out := make([]shared.ID, 0, len(seen))
	for runID := range seen {
		out = append(out, runID)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func validateAdvisoryQuery(query vulnerabilityintel.AdvisoryQuery) error {
	for _, status := range query.Statuses {
		if !status.Valid() {
			return fmt.Errorf("%w: invalid advisory status", shared.ErrValidation)
		}
	}
	if query.MinCVSS != nil && (*query.MinCVSS < 0 || *query.MinCVSS > 10) || query.MaxCVSS != nil && (*query.MaxCVSS < 0 || *query.MaxCVSS > 10) || query.MinCVSS != nil && query.MaxCVSS != nil && *query.MinCVSS > *query.MaxCVSS {
		return fmt.Errorf("%w: invalid CVSS range", shared.ErrValidation)
	}
	return nil
}
