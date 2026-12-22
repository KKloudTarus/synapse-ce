package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/audit"
	"github.com/KKloudTarus/synapse-ce/internal/domain/aup"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// AUPStore persists Acceptable-Use-Policy acceptances to PostgreSQL.
type AUPStore struct{ pool *pgxpool.Pool }

// NewAUPStore returns an AUP store backed by the given pool.
func NewAUPStore(pool *pgxpool.Pool) *AUPStore { return &AUPStore{pool: pool} }

var _ ports.AUPStore = (*AUPStore)(nil)

// Accepted reports whether the given policy version has been accepted.
func (s *AUPStore) Accepted(ctx context.Context, version string) (bool, error) {
	var ok bool
	if err := s.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM aup_acceptances WHERE policy_version=$1)`, version).Scan(&ok); err != nil {
		return false, fmt.Errorf("aup accepted: %w", err)
	}
	return ok, nil
}

// Save records an acceptance, idempotent per (actor, version) – this keeps
// per-actor history (the file dev sink keeps one record per version; both gate
// identically via Accepted's EXISTS-by-version).
// RBAC is enforced at the API edge. Should actor identifiers ever become attacker-
// influenced (e.g. a future external OIDC subject), key idempotency on a
// UNIQUE(actor, policy_version) constraint instead of a concatenated id.
func (s *AUPStore) Save(ctx context.Context, a aup.Acceptance) error {
	id := a.Actor + ":" + a.Version
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO aup_acceptances (id, actor, policy_version, accepted_at) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (id) DO NOTHING`,
		id, a.Actor, a.Version, a.AcceptedAt); err != nil {
		return fmt.Errorf("save aup: %w", err)
	}
	return nil
}

// AuditLog is an append-only, attributable audit log on PostgreSQL.
type AuditLog struct{ pool *pgxpool.Pool }

// NewAuditLog returns an audit log backed by the given pool.
func NewAuditLog(pool *pgxpool.Pool) *AuditLog { return &AuditLog{pool: pool} }

var (
	_ ports.AuditLogger                 = (*AuditLog)(nil)
	_ ports.AuditReader                 = (*AuditLog)(nil)
	_ ports.IdempotentAuditLogger       = (*AuditLog)(nil)
	_ ports.FirstObservationAuditLogger = (*AuditLog)(nil)
)

// auditChainLock is a fixed key for the transaction-scoped advisory lock that
// serializes audit appends, so the read-head/insert-next step is race-free even
// across connections (the chain head must be read and extended atomically).
//
// The key is one per deployment, covering every tenant, and the lock is transaction-scoped rather
// than statement-scoped. On the bound path that means it is taken inside the CALLER's transaction
// and held until the caller commits, so an audit append made early in a long transaction serializes
// every other audit append in the deployment behind it, and can deadlock against a transaction that
// takes the same row locks in the other order.
//
// The rule that keeps this safe: in a tenant-bound transaction, audit LAST. Every caller today
// (assessmentcycle, vulnerabilitycorrelation, vex, approval) records as its final statement.
// TestAuditIsTheLastStatementInABoundTransaction guards the rule.
const auditChainLock = 0x5359_4E41 // "SYNA"

// globalChainHeadSQL reads the head of the global (hash_version = 1) chain. The table also holds one
// chain per tenant (hash_version = 2), and its rows interleave with global ones by id, so the newest
// hashed row overall can belong to a tenant chain. Linking a global row to it would make
// VerifyGlobal, which checks the global chain on its own, report a break that append-only storage
// cannot repair. With no global row yet, the query returns nothing and the next global row starts the
// chain with an empty previous hash.
//
// The read walks audit_log backwards by id until it meets a global row, so its cost grows with the
// number of tenant rows written after the newest global one. Global appends only happen on a
// connection that bypasses row-level security, which the services refuse to start on, so the path
// is rare; the shared advisory lock still serializes it against tenant appends.
const globalChainHeadSQL = `SELECT hash FROM audit_log WHERE hash_version = 1 AND hash IS NOT NULL ORDER BY id DESC LIMIT 1`

// scanEntries reads audit rows in result order into entries.
func scanEntries(rows pgx.Rows) ([]ports.AuditEntry, error) {
	defer rows.Close()
	out := []ports.AuditEntry{}
	for rows.Next() {
		var (
			e        ports.AuditEntry
			meta     []byte
			hash     *string
			prevHash *string
		)
		if err := rows.Scan(&e.Actor, &e.Action, &e.Target, &meta, &e.At, &hash, &prevHash, &e.HashScheme); err != nil {
			return nil, fmt.Errorf("scan audit: %w", err)
		}
		if len(meta) > 0 {
			_ = json.Unmarshal(meta, &e.Metadata)
		}
		if hash != nil {
			e.Hash = *hash
		}
		if prevHash != nil {
			e.PreviousHash = *prevHash
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// List returns the calling tenant's most recent audit entries (newest first), capped at limit.
func (l *AuditLog) List(ctx context.Context, limit int) (out []ports.AuditEntry, err error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	err = WithContextTenant(ctx, l.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT actor, action, target, metadata, created_at, hash, previous_hash, hash_scheme
			   FROM audit_log ORDER BY id DESC LIMIT $1`, limit)
		if err != nil {
			return fmt.Errorf("list audit: %w", err)
		}
		out, err = scanEntries(rows)
		return err
	})
	return out, err
}

// Verify examines only the calling tenant's rows. The historical audit chain is
// global, so omitted links make a tenant-only result unavailable rather than falsely
// claiming a complete integrity check. Server maintenance code may use VerifyGlobal.
func (l *AuditLog) Verify(ctx context.Context) (audit.Report, error) {
	entries, err := l.tenantEntries(ctx)
	if err != nil {
		return audit.Report{}, err
	}
	report := audit.Verify(toRecords(entries))
	firstHashedPrevious := ""
	for _, entry := range entries {
		if entry.Hash != "" {
			firstHashedPrevious = entry.PreviousHash
			break
		}
	}
	if firstHashedPrevious != "" || !report.Intact {
		return audit.Report{
			Unchained: report.Unchained,
			Error:     "tenant-scoped audit verification is unavailable for the global hash chain; use server-only VerifyGlobal",
		}, nil
	}
	return report, nil
}

// VerifyGlobal re-derives the complete, globally linked audit chain. It deliberately
// bypasses tenant visibility and must only be called by server-side maintenance code,
// never by a tenant HTTP endpoint.
func (l *AuditLog) VerifyGlobal(ctx context.Context) (audit.Report, error) {
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return audit.Report{}, fmt.Errorf("global audit verify: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// audit_log forces row-level security, and its only policy admits the bound tenant's v2 rows.
	// A role that does not bypass RLS would therefore read zero rows here, and an empty chain
	// verifies as intact: a false pass. With row_security off Postgres raises an error instead of
	// applying a policy, so such a role fails loudly and only an identity that genuinely sees every
	// row can produce a report.
	if _, err := tx.Exec(ctx, "SELECT set_config('row_security', 'off', true)"); err != nil {
		return audit.Report{}, fmt.Errorf("global audit verify: require unfiltered read: %w", err)
	}
	// Read the chain each row belongs to alongside it. The table holds the legacy global chain
	// written before tenancy and, since migration 0085, one chain per tenant: audit_chain_link_v2_uniq
	// is (tenant_id, previous_hash), and appendTenantAudit reads its head per tenant. Every one of
	// those starts at an empty previous_hash, so verifying the rows as a single sequence reported a
	// break at the first row of the second tenant on every healthy multi-tenant restore.
	rows, err := tx.Query(ctx,
		`SELECT CASE WHEN hash_version = 2 THEN 'tenant ' || COALESCE(tenant_id, '') ELSE 'legacy global chain' END AS chain,
		        actor, action, target, metadata, created_at, hash, previous_hash, hash_scheme
		   FROM audit_log ORDER BY id ASC`)
	if err != nil {
		return audit.Report{}, fmt.Errorf("global audit verify: query: %w", err)
	}
	defer rows.Close()
	chains := map[string][]audit.Record{}
	for rows.Next() {
		var chain string
		var e ports.AuditEntry
		var meta []byte
		var hash, previous *string
		if err := rows.Scan(&chain, &e.Actor, &e.Action, &e.Target, &meta, &e.At, &hash, &previous, &e.HashScheme); err != nil {
			return audit.Report{}, fmt.Errorf("global audit verify: scan: %w", err)
		}
		if len(meta) > 0 {
			if err := json.Unmarshal(meta, &e.Metadata); err != nil {
				return audit.Report{}, fmt.Errorf("global audit verify: metadata: %w", err)
			}
		}
		record := audit.Record{Actor: e.Actor, Action: e.Action, Target: e.Target, Metadata: e.Metadata, At: e.At, Scheme: e.HashScheme}
		if hash != nil {
			record.Hash = *hash
		}
		if previous != nil {
			record.PreviousHash = *previous
		}
		chains[chain] = append(chains[chain], record)
	}
	if err := rows.Err(); err != nil {
		return audit.Report{}, fmt.Errorf("global audit verify: rows: %w", err)
	}
	return audit.VerifyChains(chains), nil
}

// MigrationMetadata returns each migration's latest recorded state in version order.
// It makes no schema changes and is intended for offline restore verification.
func (l *AuditLog) MigrationMetadata(ctx context.Context) ([]ports.MigrationMetadata, error) {
	rows, err := l.pool.Query(ctx, `SELECT version_id, is_applied
		FROM (
			SELECT DISTINCT ON (version_id) version_id, is_applied
			FROM goose_db_version
			WHERE version_id > 0
			ORDER BY version_id, id DESC
		) AS latest
		ORDER BY version_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("read migration metadata: %w", err)
	}
	defer rows.Close()
	out := []ports.MigrationMetadata{}
	for rows.Next() {
		var state ports.MigrationMetadata
		if err := rows.Scan(&state.Version, &state.Applied); err != nil {
			return nil, fmt.Errorf("scan migration metadata: %w", err)
		}
		out = append(out, state)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read migration metadata rows: %w", err)
	}
	return out, nil
}

var _ ports.RestoreAuditReader = (*AuditLog)(nil)
var _ ports.RestoreMigrationReader = (*AuditLog)(nil)

func (l *AuditLog) tenantEntries(ctx context.Context) (out []ports.AuditEntry, err error) {
	err = WithContextTenant(ctx, l.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT actor, action, target, metadata, created_at, hash, previous_hash, hash_scheme
			   FROM audit_log ORDER BY id ASC`)
		if err != nil {
			return fmt.Errorf("verify audit: %w", err)
		}
		out, err = scanEntries(rows)
		return err
	})
	return out, err
}

// Record appends an immutable audit entry (INSERT only – never update or delete), chaining it
// to the previous row. A transaction-scoped advisory lock serializes the read-head/insert so
// concurrent writers cannot fork the chain. The fork-guard unique index
// (migration 0033) is defense-in-depth on top of the lock: if the lock is ever bypassed, a
// concurrent append yields a 23505 unique violation – Record then re-reads the advanced head
// and re-chains (bounded), parity with the evidence store, rather than surfacing an opaque
// error. On the normal locked path the conflict is unreachable and the loop runs once.
// RecordOnce implements ports.IdempotentAuditLogger. Entries with a deterministic
// metadata idempotency_key are recovered without adding a second chain link.
func (l *AuditLog) RecordOnce(ctx context.Context, e ports.AuditEntry) error {
	if e.Metadata["idempotency_key"] == "" {
		return l.Record(ctx, e)
	}
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := l.recordOnce(ctx, e, false)
		if err == nil {
			return nil
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			continue
		}
		return err
	}
	return fmt.Errorf("append idempotent audit entry: %w after %d attempts", shared.ErrConflict, maxAttempts)
}

// RecordFirstObservation preserves the first immutable custody observation when
// a later delivery retry has a different wall-clock timestamp. It requires a
// tenant and deterministic key so the dedupe remains inside the existing
// tenant/action/key scope and its writer lock.
func (l *AuditLog) RecordFirstObservation(ctx context.Context, e ports.AuditEntry) error {
	if strings.TrimSpace(e.Metadata["idempotency_key"]) == "" {
		return fmt.Errorf("%w: first audit observation requires idempotency key", shared.ErrValidation)
	}
	tenant, ok := shared.TenantFrom(ctx)
	if !ok || tenant.IsZero() {
		return fmt.Errorf("%w: first audit observation requires tenant context", shared.ErrValidation)
	}
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := l.recordOnce(ctx, e, true)
		if err == nil {
			return nil
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			continue
		}
		return err
	}
	return fmt.Errorf("append first audit observation: %w after %d attempts", shared.ErrConflict, maxAttempts)
}

func (l *AuditLog) Record(ctx context.Context, e ports.AuditEntry) error {
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := l.recordOnce(ctx, e, false)
		if err == nil {
			return nil
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			continue // fork race (lock bypassed) – re-read the advanced head + re-chain
		}
		return err
	}
	return fmt.Errorf("append audit entry: %w after %d attempts", shared.ErrConflict, maxAttempts)
}

// recordOnce performs one locked read-head → chain → insert attempt. A 23505 unique violation
// propagates (wrapped) so Record can retry.
//
// When the caller is already inside a tenant transaction (TenantTransactionRunner.Run binds one
// onto the context), the entry is appended on THAT transaction rather than a private one. That is
// what makes the state change and its audit record atomic: a rolled-back business write can no
// longer leave a committed audit row claiming it happened, and a committed write can no longer
// lose its record because a separate audit transaction failed afterwards. Outside a bound
// transaction the audit log opens its own, as before.
func (l *AuditLog) recordOnce(ctx context.Context, e ports.AuditEntry, firstObservation bool) error {
	tenantID, tenantBound := shared.TenantFrom(ctx)
	if tenantBound {
		bound, isBound, err := contextTenantTx(ctx, tenantID)
		if err != nil {
			return err
		}
		if isBound {
			return appendOnNestedWithFirstObservation(ctx, bound, tenantID, e, firstObservation)
		}
	}
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("audit tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if tenantBound {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.current_tenant', $1, true)", tenantID.String()); err != nil {
			return fmt.Errorf("audit tx: set tenant: %w", err)
		}
	}
	if err := appendOnWithFirstObservation(ctx, tx, tenantID, tenantBound, e, firstObservation); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("audit commit: %w", err)
	}
	return nil
}

// appendOnNested writes one entry inside a savepoint on the caller's transaction.
//
// The savepoint is what keeps Record's retry alive on the bound path. A unique violation on the
// chain puts the whole enclosing transaction into the aborted state, so without a savepoint the
// retry's first statement fails with 25P02 instead of the 23505 the retry looks for, the fork race
// is never re-chained, and the caller's business transaction is lost along with it. Rolling back to
// the savepoint leaves the caller's own writes intact and lets the retry re-read the advanced head.
//
// pgx models a nested Begin as a savepoint, so this costs one SAVEPOINT and one RELEASE.
func appendOnNested(ctx context.Context, tx pgx.Tx, tenantID shared.ID, e ports.AuditEntry) error {
	return appendOnNestedWithFirstObservation(ctx, tx, tenantID, e, false)
}

func appendOnNestedWithFirstObservation(ctx context.Context, tx pgx.Tx, tenantID shared.ID, e ports.AuditEntry, firstObservation bool) error {
	nested, err := tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("audit savepoint: %w", err)
	}
	if err := appendOnWithFirstObservation(ctx, nested, tenantID, true, e, firstObservation); err != nil {
		// Roll back to the savepoint so the enclosing transaction stays usable and Record can
		// retry. The rollback error is deliberately not returned: the append error is the one the
		// caller must see, and Record dispatches its retry on that error's code.
		_ = nested.Rollback(ctx)
		return err
	}
	if err := nested.Commit(ctx); err != nil {
		return fmt.Errorf("audit savepoint release: %w", err)
	}
	return nil
}

// appendOn writes one entry on an existing transaction, choosing the tenant-chained or the
// global-chained form the same way whether the transaction was opened here or handed in by the
// caller. It never commits: whoever owns the transaction does.
func appendOn(ctx context.Context, tx pgx.Tx, tenantID shared.ID, tenantBound bool, e ports.AuditEntry) error {
	return appendOnWithFirstObservation(ctx, tx, tenantID, tenantBound, e, false)
}

func appendOnWithFirstObservation(ctx context.Context, tx pgx.Tx, tenantID shared.ID, tenantBound bool, e ports.AuditEntry, firstObservation bool) error {
	var rlsEnforced bool
	if err := tx.QueryRow(ctx, "SELECT row_security_active('audit_log'::regclass)").Scan(&rlsEnforced); err != nil {
		return fmt.Errorf("audit tx: inspect RLS: %w", err)
	}
	if tenantBound && rlsEnforced {
		return appendTenantAuditWithFirstObservation(ctx, tx, tenantID.String(), e, firstObservation)
	}
	if tenantBound && (firstObservation || e.Metadata["idempotency_key"] != "") {
		return appendGlobalAuditIdempotent(ctx, tx, tenantID.String(), e, firstObservation)
	}
	return appendAudit(ctx, tx, e)
}

// appendAudit extends the audit chain within an existing transaction.
func appendAudit(ctx context.Context, tx pgx.Tx, e ports.AuditEntry) error {
	e, err := normalizeAuditEntry(e)
	if err != nil {
		return err
	}
	meta, err := json.Marshal(e.Metadata)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(auditChainLock)); err != nil {
		return fmt.Errorf("audit lock: %w", err)
	}
	var prev *string
	if err := tx.QueryRow(ctx,
		globalChainHeadSQL).Scan(&prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("audit head: %w", err)
	}
	prevHash := ""
	if prev != nil {
		prevHash = *prev
	}
	hash := audit.ComputeHash(audit.CurrentHashScheme, prevHash, e.Actor, e.Action, e.Target, e.Metadata, e.At)
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_log (tenant_id, actor, action, target, metadata, hash_version, created_at, hash, previous_hash, hash_scheme)
		 VALUES ('', $1, $2, $3, $4, 1, $5, $6, $7, $8)`,
		e.Actor, e.Action, e.Target, string(meta), e.At, hash, prevHash, audit.CurrentHashScheme); err != nil {
		return fmt.Errorf("insert audit: %w", err)
	}
	return nil
}

// appendGlobalAuditIdempotent preserves idempotent dedupe when a server-side
// role bypasses RLS. The row remains in the historical v1 global chain;
// tenant_id only scopes the immutable idempotency key and is not a chain
// selector in this mode. firstObservation keeps RecordFirstObservation's later
// clock tolerance while RecordOnce keeps exact timestamp comparison.
func appendGlobalAuditIdempotent(ctx context.Context, tx pgx.Tx, tenantID string, e ports.AuditEntry, firstObservation bool) error {
	e, err := normalizeAuditEntry(e)
	if err != nil {
		return err
	}
	meta, err := json.Marshal(e.Metadata)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(auditChainLock)); err != nil {
		return fmt.Errorf("audit lock: %w", err)
	}
	matched, err := sameIdempotentAuditPayload(ctx, tx, tenantID, e, firstObservation)
	if err != nil {
		return err
	}
	if matched {
		return nil
	}
	var prev *string
	if err := tx.QueryRow(ctx,
		globalChainHeadSQL).Scan(&prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("audit head: %w", err)
	}
	prevHash := ""
	if prev != nil {
		prevHash = *prev
	}
	hash := audit.ComputeHash(audit.CurrentHashScheme, prevHash, e.Actor, e.Action, e.Target, e.Metadata, e.At)
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_log (tenant_id, actor, action, target, metadata, idempotency_key, hash_version, created_at, hash, previous_hash, hash_scheme)
		 VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), 1, $7, $8, $9, $10)`,
		tenantID, e.Actor, e.Action, e.Target, string(meta), e.Metadata["idempotency_key"], e.At, hash, prevHash, audit.CurrentHashScheme); err != nil {
		return fmt.Errorf("insert audit: %w", err)
	}
	return nil
}

// sameAuditPayload reports whether two entries would hash identically. It compares
// exactly the fields audit.ComputeHash covers — Hash/PreviousHash are assigned by
// the chain on append and are deliberately excluded.
func sameAuditPayload(left, right ports.AuditEntry) bool {
	return left.Actor == right.Actor && left.Action == right.Action &&
		left.Target == right.Target &&
		left.At.UTC().Truncate(time.Microsecond).Equal(right.At.UTC().Truncate(time.Microsecond)) &&
		maps.Equal(left.Metadata, right.Metadata)
}

// sameFirstObservationPayload compares the immutable observation content while
// deliberately excluding At. The first committed observation owns the timestamp
// and chain hash; a retry must never rewrite either one.
func sameFirstObservationPayload(left, right ports.AuditEntry) bool {
	return left.Actor == right.Actor && left.Action == right.Action &&
		left.Target == right.Target && maps.Equal(left.Metadata, right.Metadata)
}

func appendTenantAudit(ctx context.Context, tx pgx.Tx, tenantID string, e ports.AuditEntry) error {
	return appendTenantAuditWithFirstObservation(ctx, tx, tenantID, e, false)
}

func appendTenantAuditWithFirstObservation(ctx context.Context, tx pgx.Tx, tenantID string, e ports.AuditEntry, firstObservation bool) error {
	e, err := normalizeAuditEntry(e)
	if err != nil {
		return err
	}
	meta, err := json.Marshal(e.Metadata)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(auditChainLock)); err != nil {
		return fmt.Errorf("audit lock: %w", err)
	}
	matched, err := sameIdempotentAuditPayload(ctx, tx, tenantID, e, firstObservation)
	if err != nil {
		return err
	}
	if matched {
		return nil
	}
	var prev *string
	if err := tx.QueryRow(ctx,
		`SELECT hash FROM audit_log WHERE tenant_id = $1 AND hash_version = 2 AND hash IS NOT NULL ORDER BY id DESC LIMIT 1`, tenantID).Scan(&prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("audit head: %w", err)
	}
	prevHash := ""
	if prev != nil {
		prevHash = *prev
	}
	hash := audit.ComputeHash(audit.CurrentHashScheme, prevHash, e.Actor, e.Action, e.Target, e.Metadata, e.At)
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_log (tenant_id, actor, action, target, metadata, idempotency_key, hash_version, created_at, hash, previous_hash, hash_scheme)
		 VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), 2, $7, $8, $9, $10)`,
		tenantID, e.Actor, e.Action, e.Target, string(meta), e.Metadata["idempotency_key"], e.At, hash, prevHash, audit.CurrentHashScheme); err != nil {
		return fmt.Errorf("insert audit: %w", err) // 23505 propagates for Record's retry
	}
	return nil
}

// sameIdempotentAuditPayload finds the single tenant-scoped first winner while
// the caller holds auditChainLock. Ordinary RecordOnce keeps exact timestamp
// comparison; only RecordFirstObservation accepts a later observation time.
func sameIdempotentAuditPayload(ctx context.Context, tx pgx.Tx, tenantID string, e ports.AuditEntry, firstObservation bool) (bool, error) {
	key := e.Metadata["idempotency_key"]
	if key == "" {
		return false, nil
	}
	var stored ports.AuditEntry
	var storedMeta []byte
	err := tx.QueryRow(ctx,
		`SELECT actor, target, metadata, created_at FROM audit_log
		 WHERE tenant_id = $1 AND action = $2 AND idempotency_key = $3`,
		tenantID, e.Action, key).Scan(&stored.Actor, &stored.Target, &storedMeta, &stored.At)
	switch {
	case err == nil:
		if err := json.Unmarshal(storedMeta, &stored.Metadata); err != nil {
			return false, fmt.Errorf("decode idempotent audit metadata: %w", err)
		}
		stored.Action = e.Action
		if !sameAuditPayload(stored, e) && (!firstObservation || !sameFirstObservationPayload(stored, e)) {
			return false, fmt.Errorf("%w: audit idempotency key %q is already committed to different content", shared.ErrConflict, key)
		}
		return true, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return false, fmt.Errorf("check idempotent audit record: %w", err)
	default:
		return false, nil
	}
}

// normalizeAuditEntry replaces invalid UTF-8 in every hashed field before the entry is compared, hashed or
// stored (#1723). JSON encoding turns an invalid byte in metadata into U+FFFD, so a hash over the raw bytes
// never recomputes from the stored row; a text column refuses the bytes outright. Normalizing first makes
// the hashed and the stored entry one value.
func normalizeAuditEntry(e ports.AuditEntry) (ports.AuditEntry, error) {
	metadata, err := audit.NormalizeMetadata(e.Metadata)
	if err != nil {
		return ports.AuditEntry{}, fmt.Errorf("normalize audit metadata: %w", err)
	}
	e.Metadata = metadata
	e.Actor, e.Action, e.Target = audit.NormalizeText(e.Actor), audit.NormalizeText(e.Action), audit.NormalizeText(e.Target)
	return e, nil
}

// toRecords maps oldest-first audit entries to chain records for verification.
func toRecords(entries []ports.AuditEntry) []audit.Record {
	recs := make([]audit.Record, len(entries))
	for i, e := range entries {
		recs[i] = audit.Record{
			Actor: e.Actor, Action: e.Action, Target: e.Target,
			Metadata: e.Metadata, At: e.At, Hash: e.Hash, PreviousHash: e.PreviousHash,
			Scheme: e.HashScheme,
		}
	}
	return recs
}
