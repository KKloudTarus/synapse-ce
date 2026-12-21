package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const engagementCols = `id, tenant_id, project_id, business_asset_id, name, client, status, authorized_from, authorized_to, created_at, updated_at, timezone, roe, live_recon, created_by, updated_by, host_asset_id, customer_contact, emergency_contact, risk_ceiling, exclusions_checked, requires_explicit_execution_authorization, assessment_project_id`

// EngagementRepository persists engagements and their scope to PostgreSQL.
type EngagementRepository struct{ pool *pgxpool.Pool }

// NewEngagementRepository returns a repository backed by the given pool.
func NewEngagementRepository(pool *pgxpool.Pool) *EngagementRepository {
	return &EngagementRepository{pool: pool}
}

var _ ports.EngagementRepository = (*EngagementRepository)(nil)
var _ ports.EngagementMutationLocker = (*EngagementRepository)(nil)
var _ ports.PromotionReconciliationScopeReader = (*EngagementRepository)(nil)
var _ ports.VulnerabilityReconciliationTenantStore = (*EngagementRepository)(nil)
var _ ports.DetectionReconciliationTenantStore = (*EngagementRepository)(nil)
var _ ports.HostEngagementLister = (*EngagementRepository)(nil)
var _ ports.AssessmentCycleBackfillSource = (*EngagementRepository)(nil)

// Create inserts the engagement and its scope targets in one transaction.
func (r *EngagementRepository) Create(ctx context.Context, e *engagement.Engagement) error {
	tenantID := shared.TenantOrDefault(e.TenantID)
	e.TenantID = tenantID
	return WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		roeJSON, err := json.Marshal(e.RoE)
		if err != nil {
			return fmt.Errorf("marshal roe: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO engagements (`+engagementCols+`) VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,NULLIF($17,''),$18,$19,$20,$21,$22,NULLIF($23,''))`,
			e.ID.String(), tenantID.String(), e.ProjectID.String(), e.BusinessAssetID.String(), e.Name, e.Client, string(e.Status),
			e.AuthorizedFrom, e.AuthorizedTo, e.Audit.CreatedAt, e.Audit.UpdatedAt, e.Timezone, roeJSON, e.LiveReconEnabled,
			e.Audit.CreatedBy, e.Audit.UpdatedBy, e.HostAssetID.String(),
			e.CustomerContact, e.EmergencyContact, e.RiskCeiling, e.ExclusionsChecked, e.RequiresExplicitExecutionAuthorization, e.AssessmentProjectID.String()); err != nil {
			return fmt.Errorf("insert engagement: %w", err)
		}

		i := 0
		insert := func(targets []engagement.Target, inScope bool) error {
			for _, target := range targets {
				stID := e.ID.String() + "-st-" + strconv.Itoa(i)
				i++
				if _, err := tx.Exec(ctx,
					`INSERT INTO scope_targets (id, tenant_id, engagement_id, in_scope, kind, value) VALUES ($1,$2,$3,$4,$5,$6)`,
					stID, tenantID.String(), e.ID.String(), inScope, string(target.Kind), target.Value); err != nil {
					return fmt.Errorf("insert scope target: %w", err)
				}
			}
			return nil
		}
		if err := insert(e.Scope.InScope, true); err != nil {
			return err
		}
		return insert(e.Scope.OutOfScope, false)
	})
}

// Update persists an existing engagement aggregate: the engagement row and its
// full scope target set, replaced atomically in one transaction (E1 scope CRUD +
// lifecycle). Returns shared.ErrNotFound if the engagement does not exist. Unlike
// Create's deterministic scope PKs, the replace path uses generated IDs.
func (r *EngagementRepository) ProjectContexts(ctx context.Context, tenantID shared.ID, projectIDs []shared.ID) (out map[shared.ID]*engagement.Engagement, err error) {
	tenantID = shared.TenantOrDefault(tenantID)
	ids := make([]string, len(projectIDs))
	for i, id := range projectIDs {
		ids[i] = id.String()
	}
	if len(ids) == 0 {
		return map[shared.ID]*engagement.Engagement{}, nil
	}
	out = map[shared.ID]*engagement.Engagement{}
	err = WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+engagementCols+` FROM engagements WHERE tenant_id=$1 AND project_id = ANY($2)`, tenantID.String(), ids)
		if err != nil {
			return fmt.Errorf("list project contexts: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanEngagement(rows)
			if err != nil {
				return err
			}
			out[e.ProjectID] = e
		}
		return rows.Err()
	})
	return out, err
}

func (r *EngagementRepository) Update(ctx context.Context, e *engagement.Engagement) error {
	tenantID := shared.TenantOrDefault(e.TenantID)
	e.TenantID = tenantID
	return WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		roeJSON, err := json.Marshal(e.RoE)
		if err != nil {
			return fmt.Errorf("marshal roe: %w", err)
		}
		ct, err := tx.Exec(ctx,
			`UPDATE engagements SET name=$2, client=$3, status=$4, authorized_from=$5, authorized_to=$6, timezone=$7, updated_at=$8, roe=$9, live_recon=$10, updated_by=$11, business_asset_id=NULLIF($12,''), customer_contact=$13, emergency_contact=$14, risk_ceiling=$15, exclusions_checked=$16, requires_explicit_execution_authorization=$17, assessment_project_id=NULLIF($18,'') WHERE id=$1`,
			e.ID.String(), e.Name, e.Client, string(e.Status),
			e.AuthorizedFrom, e.AuthorizedTo, e.Timezone, e.Audit.UpdatedAt, roeJSON, e.LiveReconEnabled, e.Audit.UpdatedBy, e.BusinessAssetID.String(),
			e.CustomerContact, e.EmergencyContact, e.RiskCeiling, e.ExclusionsChecked, e.RequiresExplicitExecutionAuthorization, e.AssessmentProjectID.String())
		if err != nil {
			return fmt.Errorf("update engagement: %w", err)
		}
		if ct.RowsAffected() == 0 {
			return shared.ErrNotFound
		}

		// Replace the scope atomically: clear then re-insert with generated PKs.
		if _, err := tx.Exec(ctx, `DELETE FROM scope_targets WHERE engagement_id=$1`, e.ID.String()); err != nil {
			return fmt.Errorf("clear scope: %w", err)
		}
		insert := func(targets []engagement.Target, inScope bool) error {
			for _, target := range targets {
				if _, err := tx.Exec(ctx,
					`INSERT INTO scope_targets (id, tenant_id, engagement_id, in_scope, kind, value) VALUES (gen_random_uuid()::text,$1,$2,$3,$4,$5)`,
					tenantID.String(), e.ID.String(), inScope, string(target.Kind), target.Value); err != nil {
					return fmt.Errorf("insert scope target: %w", err)
				}
			}
			return nil
		}
		if err := insert(e.Scope.InScope, true); err != nil {
			return err
		}
		return insert(e.Scope.OutOfScope, false)
	})
}

// Delete removes an engagement; ON DELETE CASCADE drops its scope, findings,
// comments, evidence, recon runs, and retests. Retained scan-run provenance
// deliberately uses RESTRICT and is surfaced as a conflict. Idempotent (no
// error if absent). Used to roll back a partially-materialized import.
func (r *EngagementRepository) Delete(ctx context.Context, id shared.ID) error {
	return WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM engagements WHERE id=$1`, id.String()); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && isForeignKeyBlock(pgErr.Code) {
				switch pgErr.ConstraintName {
				case "fk_scan_runs_engagement", "fk_scan_runs_engagement_tenant", "fk_scan_run_lanes_engagement":
					return fmt.Errorf("%w: engagement has retained scan-run provenance", shared.ErrConflict)
				case "ticket_mappings_engagement_fk", "ticket_intents_finding_fk":
					return fmt.Errorf("%w: engagement has retained durable ticket intents", shared.ErrConflict)
				}
			}
			// The evidence custody chain is append-only and its trigger raises P0001 rather than
			// a constraint violation, so it has no ConstraintName to switch on. Without this the
			// refusal reached the caller as an unclassified error and became a 500 marked
			// retryable, which it is not: every retry raises the same trigger. The sealed chain
			// is a safety invariant, so the answer is an honest refusal, never a weaker trigger.
			if errors.As(err, &pgErr) && pgErr.Code == "P0001" && strings.Contains(pgErr.Message, "append-only") {
				return fmt.Errorf("%w: engagement has sealed evidence, which is append-only and cannot be deleted", shared.ErrConflict)
			}
			return fmt.Errorf("delete engagement: %w", err)
		}
		return nil
	})
}

// GetByID returns the engagement with its full scope WITHOUT a tenant predicate. It is the
// INTERNAL execution-gate read (see ports.EngagementRepository.GetByID): the scope/window/RoE
// guard and the worker/agent execution paths, which act on an engagement a queued/authorized run
// already belongs to. User-facing access uses GetByIDInTenant (below), which adds the tenant
// predicate that blocks cross-tenant reads.
func (r *EngagementRepository) GetByID(ctx context.Context, id shared.ID) (out *engagement.Engagement, err error) {
	err = WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		out, err = r.get(ctx, tx, `id=$1`, id.String())
		return err
	})
	return out, err
}

// GetByIDInTenant loads an engagement scoped to tenantID. Empty input normalizes to the non-empty
// default tenant and never becomes a wildcard; cross-tenant access returns ErrNotFound.
func (r *EngagementRepository) GetByIDInTenant(ctx context.Context, tenantID, id shared.ID) (out *engagement.Engagement, err error) {
	tenantID = shared.TenantOrDefault(tenantID)
	err = WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		out, err = r.get(ctx, tx, `id=$1 AND project_id IS NULL AND host_asset_id IS NULL AND tenant_id=$2`, id.String(), tenantID.String())
		return err
	})
	return out, err
}

// GetByIDInTenantForUpdate loads a visible engagement under a row lock in the
// ambient tenant transaction. A notification producer holds that lock through
// its aggregate write, audit append, and outbox append so a concurrent mutation
// cannot overwrite the facts being captured.
func (r *EngagementRepository) GetByIDInTenantForUpdate(ctx context.Context, tenantID, id shared.ID) (out *engagement.Engagement, err error) {
	tenantID = shared.TenantOrDefault(tenantID)
	err = WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		out, err = r.get(ctx, tx, `id=$1 AND project_id IS NULL AND host_asset_id IS NULL AND tenant_id=$2 FOR UPDATE`, id.String(), tenantID.String())
		return err
	})
	return out, err
}

func (r *EngagementRepository) GetByProjectID(ctx context.Context, tenantID, projectID shared.ID) (out *engagement.Engagement, err error) {
	tenantID = shared.TenantOrDefault(tenantID)
	err = WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		out, err = r.get(ctx, tx, `project_id=$1 AND tenant_id=$2`, projectID.String(), tenantID.String())
		return err
	})
	return out, err
}

// GetByHostAssetID loads the hidden fleet host vulnerability context for one Kind=host asset.
func (r *EngagementRepository) GetByHostAssetID(ctx context.Context, tenantID, assetID shared.ID) (out *engagement.Engagement, err error) {
	if assetID.IsZero() {
		return nil, shared.ErrNotFound
	}
	tenantID = shared.TenantOrDefault(tenantID)
	err = WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		out, err = r.get(ctx, tx, `host_asset_id=$1 AND tenant_id=$2`, assetID.String(), tenantID.String())
		return err
	})
	return out, err
}

// ListPromotionReconciliationScopes returns every non-project tenant and engagement
// pair for process-local recovery. Each engagement query remains RLS-scoped.
//
// The tenant list is read and its rows closed before the first per-tenant transaction.
// Holding the tenant cursor open while WithTenant acquires a second connection
// deadlocks a one-connection pool.
func (r *EngagementRepository) ListPromotionReconciliationScopes(ctx context.Context) ([]ports.PromotionReconciliationScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tenants, err := r.pool.Query(ctx, `SELECT id FROM tenants WHERE id <> '' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list promotion reconciliation tenants: %w", err)
	}
	var tenantIDs []shared.ID
	for tenants.Next() {
		var tenantID shared.ID
		if err := tenants.Scan(&tenantID); err != nil {
			tenants.Close()
			return nil, fmt.Errorf("scan promotion reconciliation tenant: %w", err)
		}
		tenantIDs = append(tenantIDs, tenantID)
	}
	tenants.Close()
	if err := tenants.Err(); err != nil {
		return nil, fmt.Errorf("list promotion reconciliation tenants: %w", err)
	}
	var out []ports.PromotionReconciliationScope
	for _, tenantID := range tenantIDs {
		if err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id FROM engagements WHERE project_id IS NULL AND host_asset_id IS NULL ORDER BY id`)
			if err != nil {
				return fmt.Errorf("list promotion reconciliation engagements: %w", err)
			}
			defer rows.Close()
			for rows.Next() {
				var engagementID shared.ID
				if err := rows.Scan(&engagementID); err != nil {
					return fmt.Errorf("scan promotion reconciliation engagement: %w", err)
				}
				out = append(out, ports.PromotionReconciliationScope{TenantID: tenantID, EngagementID: engagementID})
			}
			if err := rows.Err(); err != nil {
				return fmt.Errorf("list promotion reconciliation engagements: %w", err)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// List returns the tenant's engagements, each with its scope loaded (consistent
// with the in-memory repository; the UI and the scope gate both rely on scope).
func (r *EngagementRepository) List(ctx context.Context, tenantID shared.ID) (out []*engagement.Engagement, err error) {
	tenantID = shared.TenantOrDefault(tenantID)
	err = WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+engagementCols+` FROM engagements WHERE tenant_id=$1 AND project_id IS NULL AND host_asset_id IS NULL ORDER BY created_at DESC`, tenantID.String())
		if err != nil {
			return fmt.Errorf("list engagements: %w", err)
		}
		for rows.Next() {
			e, err := scanEngagement(rows)
			if err != nil {
				rows.Close()
				return fmt.Errorf("scan engagement: %w", err)
			}
			out = append(out, e)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("list engagements: %w", err)
		}
		rows.Close()
		for _, e := range out {
			scope, err := loadScope(ctx, tx, e.ID)
			if err != nil {
				return err
			}
			e.Scope = scope
		}
		return nil
	})
	return out, err
}

// ListHostEngagements returns the tenant's hidden fleet host vulnerability contexts for operational
// aggregation (advisory reconciliation). Normal engagement lists continue to hide these rows.
func (r *EngagementRepository) ListHostEngagements(ctx context.Context, tenantID shared.ID) ([]*engagement.Engagement, error) {
	return r.listInternal(ctx, tenantID, `host_asset_id IS NOT NULL`, "host")
}

func (r *EngagementRepository) ListAssessmentCycleBackfillEngagements(ctx context.Context, tenantID, after shared.ID, snapshotAt time.Time, limit int) (out []*engagement.Engagement, err error) {
	if snapshotAt.IsZero() || limit < 1 || limit > 2000 {
		return nil, fmt.Errorf("%w: assessment cycle backfill page is invalid", shared.ErrValidation)
	}
	tenantID = shared.TenantOrDefault(tenantID)
	err = WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+engagementCols+` FROM engagements WHERE tenant_id=$1 AND project_id IS NULL AND host_asset_id IS NULL AND id COLLATE "C">$2 AND created_at<=$3 ORDER BY id COLLATE "C" LIMIT $4`, tenantID.String(), after.String(), snapshotAt.UTC(), limit)
		if err != nil {
			return fmt.Errorf("list assessment cycle backfill engagements: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanEngagement(rows)
			if err != nil {
				return fmt.Errorf("scan assessment cycle backfill engagement: %w", err)
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (r *EngagementRepository) ListAssessmentSnapshotBackfillEngagements(ctx context.Context, tenantID, after shared.ID, snapshotAt time.Time, limit int) ([]*engagement.Engagement, error) {
	return r.ListAssessmentCycleBackfillEngagements(ctx, tenantID, after, snapshotAt, limit)
}

// ListProjectEngagements returns the tenant's hidden Project analysis contexts for operational
// aggregation. Normal engagement lists remain unchanged and continue to hide these rows.
func (r *EngagementRepository) ListProjectEngagements(ctx context.Context, tenantID shared.ID) ([]*engagement.Engagement, error) {
	return r.listInternal(ctx, tenantID, `project_id IS NOT NULL`, "project")
}

func (r *EngagementRepository) listInternal(ctx context.Context, tenantID shared.ID, predicate, kind string) (out []*engagement.Engagement, err error) {
	tenantID = shared.TenantOrDefault(tenantID)
	err = WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+engagementCols+` FROM engagements WHERE tenant_id=$1 AND `+predicate+` ORDER BY created_at DESC`, tenantID.String())
		if err != nil {
			return fmt.Errorf("list %s engagements: %w", kind, err)
		}
		for rows.Next() {
			e, err := scanEngagement(rows)
			if err != nil {
				rows.Close()
				return fmt.Errorf("scan %s engagement: %w", kind, err)
			}
			out = append(out, e)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("list %s engagements: %w", kind, err)
		}
		rows.Close()
		for _, e := range out {
			scope, err := loadScope(ctx, tx, e.ID)
			if err != nil {
				return err
			}
			e.Scope = scope
		}
		return nil
	})
	return out, err
}

func (r *EngagementRepository) ListTenantIDs(ctx context.Context) ([]shared.ID, error) {
	// Migration 0002 seeded a tenants row with an empty id for the original single-tenant mode, and
	// every install still carries it. It cannot be reconciled: WithTenant maps an empty id to NULL,
	// which RLS denies, and 0129 already backfilled the rows that used to carry it to 'default'. Left
	// in the result it made every periodic reconciler log an error once a pass, forever, on a healthy
	// install. Filter it here so no caller has to know.
	rows, err := r.pool.Query(ctx, `SELECT id FROM tenants WHERE id <> '' ORDER BY id COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("list vulnerability reconciliation tenants: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0)
	for rows.Next() {
		var tenantID shared.ID
		if err := rows.Scan(&tenantID); err != nil {
			return nil, fmt.Errorf("scan vulnerability reconciliation tenant: %w", err)
		}
		out = append(out, tenantID)
	}
	return out, rows.Err()
}

// Probe batches start at engagementOwnerFirstProbeBatch tenants and double up to
// engagementOwnerMaxProbeBatch. Each tenant costs two statements (rebind, then the predicated
// read), and a batch runs to its end even after a hit, so a fixed 256-tenant batch made an owner
// near the front pay for 512 statements. Doubling keeps the tenants probed below 2R+8 for owner
// rank R, while a late owner still needs only a few round trips: 8 for rank 1,002.
const (
	engagementOwnerFirstProbeBatch = 8
	engagementOwnerMaxProbeBatch   = 256
)

// ResolveEngagementOwner returns the tenant recorded on the standalone engagement id, the same
// answer a GetByIDInTenant loop over ListTenantIDs gives, in one read-only transaction.
//
// The loop it replaces opened one transaction per tenant up to the owner, so startup cost grew
// with the owner's rank in the directory. Here the tenant list and every probe share one
// transaction. Each probe rebinds app.current_tenant with set_config(..., true) and then reads
// through the same predicate as GetByIDInTenant, so row-level security filters every read under
// the runtime role and a row counts only when its recorded tenant equals the tenant bound. Probes
// are pipelined in doubling batches: for owner rank R this is 1 transaction and about
// log2(R/8) probe round trips, plus one per further 256 tenants. An engagement no tenant owns
// returns ErrNotFound.
func (r *EngagementRepository) ResolveEngagementOwner(ctx context.Context, id shared.ID) (owner shared.ID, err error) {
	if id.IsZero() {
		return "", fmt.Errorf("%w: engagement owner lookup needs an engagement id", shared.ErrValidation)
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return "", fmt.Errorf("begin engagement owner lookup: %w", err)
	}
	defer func() {
		rbCtx, cancel := context.WithTimeout(context.Background(), ports.TenantRollbackTimeout)
		defer cancel()
		_ = tx.Rollback(rbCtx)
	}()
	tenants, err := tenantDirectory(ctx, tx)
	if err != nil {
		return "", err
	}
	for start, size := 0, engagementOwnerFirstProbeBatch; start < len(tenants); start, size = start+size, min(2*size, engagementOwnerMaxProbeBatch) {
		end := min(start+size, len(tenants))
		owner, err = probeEngagementOwner(ctx, tx, id, tenants[start:end])
		if err != nil || !owner.IsZero() {
			return owner, err
		}
	}
	return "", fmt.Errorf("%w: engagement %s is not recorded in any tenant", shared.ErrNotFound, id)
}

// tenantDirectory reads the nonempty tenant ids in the order ListTenantIDs returns them.
func tenantDirectory(ctx context.Context, tx pgx.Tx) ([]shared.ID, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM tenants WHERE id <> '' ORDER BY id COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("list engagement owner tenants: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0)
	for rows.Next() {
		var tenantID shared.ID
		if err := rows.Scan(&tenantID); err != nil {
			return nil, fmt.Errorf("scan engagement owner tenant: %w", err)
		}
		out = append(out, tenantID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list engagement owner tenants: %w", err)
	}
	return out, nil
}

// probeEngagementOwner asks each tenant in order, in one pipelined round trip, whether it records
// the engagement. It returns the first tenant whose bound read finds the row with that tenant
// recorded, or an empty id when none does.
func probeEngagementOwner(ctx context.Context, tx pgx.Tx, id shared.ID, tenants []shared.ID) (shared.ID, error) {
	batch := &pgx.Batch{}
	for _, tenantID := range tenants {
		batch.Queue(`SELECT set_config('app.current_tenant', $1, true)`, tenantID.String())
		batch.Queue(`SELECT tenant_id FROM engagements
			WHERE id=$1 AND project_id IS NULL AND host_asset_id IS NULL AND tenant_id=$2`, id.String(), tenantID.String())
	}
	results := tx.SendBatch(ctx, batch)
	defer func() { _ = results.Close() }()
	for _, tenantID := range tenants {
		if _, err := results.Exec(); err != nil {
			return "", fmt.Errorf("bind tenant %s for engagement owner lookup: %w", tenantID, err)
		}
		var recorded string
		err := results.QueryRow().Scan(&recorded)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("read engagement %s in tenant %s: %w", id, tenantID, err)
		}
		if recorded == tenantID.String() {
			return tenantID, nil
		}
	}
	return "", nil
}

func (r *EngagementRepository) ListReconciliationEngagements(ctx context.Context, tenantID, after shared.ID, snapshotAt time.Time, limit int) (ports.ReconciliationEngagementPage, error) {
	if snapshotAt.IsZero() {
		return ports.ReconciliationEngagementPage{}, fmt.Errorf("%w: reconciliation snapshot time is required", shared.ErrValidation)
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	tenantID = shared.TenantOrDefault(tenantID)
	page := ports.ReconciliationEngagementPage{}
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM engagements WHERE tenant_id=$1 AND id>$2 AND created_at<=$3 ORDER BY id COLLATE "C" LIMIT $4`, tenantID.String(), after.String(), snapshotAt, limit+1)
		if err != nil {
			return fmt.Errorf("list reconciliation engagements: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id shared.ID
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan reconciliation engagement: %w", err)
			}
			page.IDs = append(page.IDs, id)
		}
		return rows.Err()
	})
	if err != nil {
		return ports.ReconciliationEngagementPage{}, err
	}
	if len(page.IDs) > limit {
		page.IDs = page.IDs[:limit]
		page.Next = page.IDs[len(page.IDs)-1]
	}
	return page, nil
}

func (r *EngagementRepository) get(ctx context.Context, tx pgx.Tx, predicate string, args ...any) (*engagement.Engagement, error) {
	e, err := scanEngagement(tx.QueryRow(ctx, `SELECT `+engagementCols+` FROM engagements WHERE `+predicate, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select engagement: %w", err)
	}
	e.Scope, err = loadScope(ctx, tx, e.ID)
	return e, err
}

func loadScope(ctx context.Context, tx pgx.Tx, id shared.ID) (engagement.Scope, error) {
	rows, err := tx.Query(ctx,
		`SELECT in_scope, kind, value FROM scope_targets WHERE engagement_id=$1 ORDER BY id`, id.String())
	if err != nil {
		return engagement.Scope{}, fmt.Errorf("select scope: %w", err)
	}
	defer rows.Close()

	var scope engagement.Scope
	for rows.Next() {
		var (
			inScope     bool
			kind, value string
		)
		if err := rows.Scan(&inScope, &kind, &value); err != nil {
			return engagement.Scope{}, fmt.Errorf("scan scope: %w", err)
		}
		t := engagement.Target{Kind: engagement.TargetKind(kind), Value: value}
		normalized, err := engagement.NormalizeTarget(t, true)
		if err != nil {
			return engagement.Scope{}, fmt.Errorf("normalize stored scope target kind=%q value=%q: %w", kind, value, err)
		}
		if inScope {
			scope.InScope = append(scope.InScope, normalized)
		} else {
			scope.OutOfScope = append(scope.OutOfScope, normalized)
		}
	}
	return scope, rows.Err()
}

// rowScanner is satisfied by both pgx.Row and pgx.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanEngagement(row rowScanner) (*engagement.Engagement, error) {
	var (
		e                          engagement.Engagement
		idStr, ten, st             string
		projectID, businessAssetID pgtype.Text
		hostAssetID                pgtype.Text
		assessmentProjectID        pgtype.Text
		af, at                     pgtype.Timestamptz
		roeJSON                    []byte
	)
	if err := row.Scan(&idStr, &ten, &projectID, &businessAssetID, &e.Name, &e.Client, &st, &af, &at, &e.Audit.CreatedAt, &e.Audit.UpdatedAt, &e.Timezone, &roeJSON, &e.LiveReconEnabled, &e.Audit.CreatedBy, &e.Audit.UpdatedBy, &hostAssetID, &e.CustomerContact, &e.EmergencyContact, &e.RiskCeiling, &e.ExclusionsChecked, &e.RequiresExplicitExecutionAuthorization, &assessmentProjectID); err != nil {
		return nil, err
	}
	if len(roeJSON) > 0 {
		if err := json.Unmarshal(roeJSON, &e.RoE); err != nil {
			return nil, fmt.Errorf("unmarshal roe: %w", err)
		}
	}
	e.AssessmentProjectID = shared.ID(assessmentProjectID.String)
	e.ID = shared.ID(idStr)
	e.TenantID = shared.ID(ten)
	if projectID.Valid {
		e.ProjectID = shared.ID(projectID.String)
	}
	if businessAssetID.Valid {
		e.BusinessAssetID = shared.ID(businessAssetID.String)
	}
	if hostAssetID.Valid {
		e.HostAssetID = shared.ID(hostAssetID.String)
	}
	e.Status = engagement.Status(st)
	if af.Valid {
		t := af.Time
		e.AuthorizedFrom = &t
	}
	if at.Valid {
		t := at.Time
		e.AuthorizedTo = &t
	}
	return &e, nil
}
