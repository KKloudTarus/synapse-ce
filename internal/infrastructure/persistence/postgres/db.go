// Package postgres provides PostgreSQL-backed repositories (pgx/v5) and applies
// migrations via goose. Used when SYNAPSE_DB_DSN is set; otherwise the server
// falls back to in-memory persistence for dev.
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver for goose
	"github.com/pressly/goose/v3"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/migrations"
)

// PoolConfig sizes the pgx connection pool. Zero values get sane defaults. Sizing the pool
// explicitly (the default pgx cap is max(4, NumCPU) ≈ 8) is required now that the durable
// agent path holds a connection-bearing advisory lock per active run – an unsized pool would
// starve HTTP handlers at low-tens concurrency.
type PoolConfig struct {
	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	// Nil preserves the default (capture enabled). Composition roots pass the
	// parsed SIEM switch so transaction setup never reads the environment.
	SIEMCaptureEnabled *bool
}

func (c *PoolConfig) withDefaults() {
	if c.MaxConns <= 0 {
		c.MaxConns = 32
	}
	if c.MaxConnLifetime <= 0 {
		c.MaxConnLifetime = time.Hour
	}
	if c.MaxConnIdleTime <= 0 {
		c.MaxConnIdleTime = 30 * time.Minute
	}
	if c.HealthCheckPeriod <= 0 {
		c.HealthCheckPeriod = time.Minute
	}
}

// buildPoolConfig parses the DSN and applies sizing. Extracted (and not connecting) so the
// override logic is unit-testable without a database. An explicit DSN `pool_max_conns` always
// wins (operator override); the configured default applies only when the DSN did not set it.
func buildPoolConfig(dsn string, pc PoolConfig) (*pgxpool.Config, error) {
	pc.withDefaults()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres parse dsn: %w", err)
	}
	if !strings.Contains(dsn, "pool_max_conns") {
		cfg.MaxConns = pc.MaxConns
	}
	cfg.MinConns = pc.MinConns
	cfg.MaxConnLifetime = pc.MaxConnLifetime
	cfg.MaxConnIdleTime = pc.MaxConnIdleTime
	cfg.HealthCheckPeriod = pc.HealthCheckPeriod
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	capture := "on"
	if pc.SIEMCaptureEnabled != nil && !*pc.SIEMCaptureEnabled {
		capture = "off"
	}
	// PostgreSQL accepts dotted custom GUCs at connection startup. Keep the
	// configured value on the pool so WithTenant can reassert it locally in
	// every transaction, even after a connection is reused.
	cfg.ConnConfig.RuntimeParams["app.siem_capture_enabled"] = capture
	return cfg, nil
}

// ConnectPool opens a sized pgx pool and verifies connectivity.
func ConnectPool(ctx context.Context, dsn string, pc PoolConfig) (*pgxpool.Pool, error) {
	cfg, err := buildPoolConfig(dsn, pc)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("postgres connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres ping: %w", err)
	}
	return pool, nil
}

// Connect opens a pgx pool with default sizing (back-compat wrapper).
func Connect(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return ConnectPool(ctx, dsn, PoolConfig{})
}

// PoolStatsSource exposes aggregate pool saturation through a driver-free port so the
// metrics adapter never depends on pgx.
type PoolStatsSource struct{ pool *pgxpool.Pool }

var _ ports.PoolStatsReader = (*PoolStatsSource)(nil)

// NewPoolStatsSource returns nil for a nil pool so a composition root can pass the result
// straight to an optional collector without constructing a typed-nil interface.
func NewPoolStatsSource(pool *pgxpool.Pool) *PoolStatsSource {
	if pool == nil {
		return nil
	}
	return &PoolStatsSource{pool: pool}
}

// PoolStats snapshots the pool's aggregate counters; it carries no connection identity.
func (s *PoolStatsSource) PoolStats() ports.PoolStats {
	stats := s.pool.Stat()
	return ports.PoolStats{
		AcquiredConns:        stats.AcquiredConns(),
		ConstructingConns:    stats.ConstructingConns(),
		IdleConns:            stats.IdleConns(),
		MaxConns:             stats.MaxConns(),
		TotalConns:           stats.TotalConns(),
		AcquireCount:         stats.AcquireCount(),
		CanceledAcquireCount: stats.CanceledAcquireCount(),
		EmptyAcquireCount:    stats.EmptyAcquireCount(),
		NewConnsCount:        stats.NewConnsCount(),
		MaxIdleDestroyCount:  stats.MaxIdleDestroyCount(),
		MaxLifetimeDestroy:   stats.MaxLifetimeDestroyCount(),
		AcquireDuration:      stats.AcquireDuration(),
		EmptyAcquireWaitTime: stats.EmptyAcquireWaitTime(),
	}
}

// singletonLockKey derives a stable advisory-lock key PER ROLE. Scoping by
// role lets one synapse-api AND one synapse-worker run together (each a singleton in its
// own role) while still refusing a second instance of the SAME role – the multi-process
// model the worker era needs, instead of a single global lock that would block the worker.
func singletonLockKey(role string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("synapse:singleton:" + role))
	return int64(h.Sum64())
}

func migrationLockKey() int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("synapse:migration"))
	return int64(h.Sum64())
}

// AcquireSingletonLock takes a session-level advisory lock (keyed by role) on a DEDICATED
// connection the caller holds for the whole process lifetime – releasing it drops the
// lock. A second instance OF THE SAME ROLE gets ok=false so it can fail fast (the repos
// still ignore tenant_id, so two same-role writers would race). Returns the held
// connection (retain it; Release at shutdown), whether the lock was obtained, and any error.
func AcquireSingletonLock(ctx context.Context, pool *pgxpool.Pool, role string) (*pgxpool.Conn, bool, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("acquire lock connection: %w", err)
	}
	var ok bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", singletonLockKey(role)).Scan(&ok); err != nil {
		conn.Release()
		return nil, false, fmt.Errorf("advisory lock: %w", err)
	}
	if !ok {
		conn.Release() // another instance of this role holds it
		return nil, false, nil
	}
	return conn, true, nil
}

// dsnForMigrate strips pgxpool-only query params (pool_*) from a DSN. ConnectPool (pgxpool)
// understands pool_max_conns etc., but goose migrates over database/sql via the pgx stdlib
// driver, whose pgconn.ParseConfig REJECTS those params ("unrecognized configuration
// parameter pool_max_conns"). Stripping them lets an operator set pool sizing in the DSN –
// the documented PR0 override – without breaking migrations at boot.
func dsnForMigrate(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		// keyword-form (or unparseable): best-effort field filter.
		if !strings.Contains(dsn, "pool_") {
			return dsn
		}
		fields := strings.Fields(dsn)
		kept := fields[:0]
		for _, f := range fields {
			if !strings.HasPrefix(f, "pool_") {
				kept = append(kept, f)
			}
		}
		return strings.Join(kept, " ")
	}
	q := u.Query()
	for k := range q {
		if strings.HasPrefix(k, "pool_") {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Migrate applies all pending goose migrations (idempotent; tracked in goose_db_version) under the
// migration lock, as MigrateLocked does. Test packages migrate one shared database in parallel; an
// unlocked run kept transactions open beside a locked run's CREATE INDEX CONCURRENTLY, which then failed
// with a lock timeout (SQLSTATE 55P03).
func Migrate(ctx context.Context, dsn string) error {
	return MigrateLocked(ctx, dsn)
}

// MigrateLocked applies the embedded migration set while holding a database-wide advisory lock.
// The lock and goose share the pool's sole connection, so the session lock is held for the
// complete migration run. Acquisition blocks until the caller's context expires.
func MigrateLocked(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsnForMigrate(dsn))
	if err != nil {
		return fmt.Errorf("migrate open: %w", err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := acquireMigrationLock(ctx, db); err != nil {
		return err
	}
	defer func() {
		// A network failure during cleanup must not turn a bounded migration startup
		// into an unbounded shutdown hang. Closing the sole connection also releases
		// the session lock if this best-effort unlock cannot complete.
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = db.ExecContext(releaseCtx, "SELECT pg_advisory_unlock($1)", migrationLockKey())
	}()
	if err := migrate(ctx, db); err != nil {
		return err
	}
	if err := backfillProjectLists(ctx, dsn); err != nil {
		return err
	}
	return nil
}

// migrationLockPoll is how often a waiting migrator retries the migration lock.
const migrationLockPoll = 200 * time.Millisecond

// acquireMigrationLock takes the session-level migration lock by polling pg_try_advisory_lock rather than
// blocking in pg_advisory_lock. A blocked pg_advisory_lock is a running statement with a snapshot, and a
// migration such as CREATE INDEX CONCURRENTLY waits for every older snapshot to end: the lock holder
// would wait for the waiter while the waiter waits for the lock, which PostgreSQL reports as a deadlock.
// Between polls the waiter runs no statement, so it holds no snapshot.
func acquireMigrationLock(ctx context.Context, db *sql.DB) error {
	for {
		var acquired bool
		if err := db.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", migrationLockKey()).Scan(&acquired); err != nil {
			return fmt.Errorf("acquire migration advisory lock: %w", err)
		}
		if acquired {
			return nil
		}
		timer := time.NewTimer(migrationLockPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("acquire migration advisory lock: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

func migrate(ctx context.Context, db *sql.DB) error {
	goose.SetBaseFS(migrations.FS)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("migrate dialect: %w", err)
	}
	if err := goose.UpContext(ctx, db, "."); err != nil {
		return fmt.Errorf("migrate up: %w", err)
	}
	return nil
}

// CheckDatabaseReady verifies the runtime pool can execute a trivial query.
func CheckDatabaseReady(ctx context.Context, pool *pgxpool.Pool) error {
	return checkDatabaseReady(ctx, pool)
}

type readinessQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func checkDatabaseReady(ctx context.Context, queryer readinessQueryer) error {
	var one int
	if err := queryer.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		return fmt.Errorf("database readiness: %w", err)
	}
	if one != 1 {
		return fmt.Errorf("database readiness returned %d", one)
	}
	return nil
}

// CheckMigrationsReady verifies the latest state of every embedded migration is applied. Goose
// retains down records, so the query considers only the newest row for each migration version.
func CheckMigrationsReady(ctx context.Context, pool *pgxpool.Pool) error {
	if err := checkMigrationsReady(ctx, pool); err != nil {
		return err
	}
	var ready bool
	if err := pool.QueryRow(ctx, `SELECT ready FROM project_list_backfill WHERE singleton`).Scan(&ready); err != nil {
		return fmt.Errorf("project list backfill readiness: %w", err)
	}
	if !ready {
		return fmt.Errorf("project list backfill is incomplete")
	}
	return nil
}

type migrationReadinessQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func checkMigrationsReady(ctx context.Context, queryer migrationReadinessQueryer) error {
	expected, err := embeddedMigrationVersions()
	if err != nil {
		return err
	}
	rows, err := queryer.Query(ctx, `SELECT version_id, is_applied
		FROM (
			SELECT DISTINCT ON (version_id) version_id, is_applied
			FROM goose_db_version
			WHERE version_id > 0
			ORDER BY version_id, id DESC
		) AS latest
		ORDER BY version_id`)
	if err != nil {
		return fmt.Errorf("migration readiness query: %w", err)
	}
	defer rows.Close()

	actual := make([]migrationState, 0, len(expected))
	for rows.Next() {
		var state migrationState
		if err := rows.Scan(&state.version, &state.applied); err != nil {
			return fmt.Errorf("migration readiness scan: %w", err)
		}
		actual = append(actual, state)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("migration readiness rows: %w", err)
	}
	return compareMigrationStates(expected, actual)
}

type migrationState struct {
	version int64
	applied bool
}

func embeddedMigrationVersions() ([]int64, error) {
	return migrationVersions(migrations.FS)
}

// EmbeddedMigrationCeiling returns the newest migration compiled into this binary.
func EmbeddedMigrationCeiling() (int, error) {
	v, err := embeddedMigrationVersions()
	if err != nil {
		return 0, err
	}
	return int(v[len(v)-1]), nil
}

func migrationVersions(source fs.FS) ([]int64, error) {
	entries, err := fs.ReadDir(source, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}

	versions := make([]int64, 0, len(entries))
	seen := make(map[int64]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("embedded migration %q has an invalid filename", entry.Name())
		}
		version, err := goose.NumericComponent(entry.Name())
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("embedded migration %q has invalid version %q", entry.Name(), prefix)
		}
		if previous, duplicate := seen[version]; duplicate {
			return nil, fmt.Errorf("embedded migrations %q and %q use duplicate version %d", previous, entry.Name(), version)
		}
		seen[version] = entry.Name()
		versions = append(versions, version)
	}
	if len(versions) == 0 {
		return nil, fmt.Errorf("no embedded SQL migrations found")
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	return versions, nil
}

func compareMigrationStates(expected []int64, actual []migrationState) error {
	if len(expected) == 0 {
		return fmt.Errorf("migration readiness: no embedded migrations expected")
	}

	want := make(map[int64]struct{}, len(expected))
	latestExpected := expected[0]
	for _, version := range expected {
		if _, duplicate := want[version]; duplicate {
			return fmt.Errorf("migration readiness: duplicate embedded migration %d", version)
		}
		want[version] = struct{}{}
		if version > latestExpected {
			latestExpected = version
		}
	}
	got := make(map[int64]bool, len(actual))
	for _, state := range actual {
		if _, duplicate := got[state.version]; duplicate {
			return fmt.Errorf("migration readiness: duplicate latest state for version %d", state.version)
		}
		got[state.version] = state.applied
	}
	for _, version := range expected {
		applied, ok := got[version]
		if !ok {
			return fmt.Errorf("migration readiness: embedded migration %d is missing", version)
		}
		if !applied {
			return fmt.Errorf("migration readiness: embedded migration %d is not applied", version)
		}
	}
	for version, applied := range got {
		if _, ok := want[version]; ok {
			continue
		}
		if version <= latestExpected {
			return fmt.Errorf("migration readiness: database contains divergent migration %d", version)
		}
		if !applied {
			return fmt.Errorf("migration readiness: newer migration %d is not applied", version)
		}
	}
	return nil
}

// ValidateMigrationRoleSeparation ensures migrations cannot run as the runtime role.
func ValidateMigrationRoleSeparation(migrationDSN, runtimeDSN string) error {
	migrationConfig, err := pgxpool.ParseConfig(migrationDSN)
	if err != nil {
		return fmt.Errorf("parse migration dsn: %w", err)
	}
	if migrationConfig.ConnConfig.User == "" {
		return fmt.Errorf("migration dsn has no user")
	}
	runtimeConfig, err := pgxpool.ParseConfig(runtimeDSN)
	if err != nil {
		return fmt.Errorf("parse runtime dsn: %w", err)
	}
	if runtimeConfig.ConnConfig.User == "" {
		return fmt.Errorf("runtime dsn has no user")
	}
	if migrationConfig.ConnConfig.User == runtimeConfig.ConnConfig.User {
		return fmt.Errorf("migration and runtime DSNs must use distinct database users")
	}
	return nil
}

func quoteIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}

// ValidateResponseRoleSeparation ensures the DDL, normal runtime, and halt-writer
// identities cannot be confused in a governed response deployment.
func ValidateResponseRoleSeparation(migrationDSN, runtimeDSN, haltWriterDSN string) error {
	migrationConfig, err := pgxpool.ParseConfig(migrationDSN)
	if err != nil {
		return fmt.Errorf("parse migration dsn: %w", err)
	}
	runtimeConfig, err := pgxpool.ParseConfig(runtimeDSN)
	if err != nil {
		return fmt.Errorf("parse runtime dsn: %w", err)
	}
	haltConfig, err := pgxpool.ParseConfig(haltWriterDSN)
	if err != nil {
		return fmt.Errorf("parse halt-writer dsn: %w", err)
	}
	if migrationConfig.ConnConfig.User == "" || runtimeConfig.ConnConfig.User == "" || haltConfig.ConnConfig.User == "" {
		return fmt.Errorf("migration, runtime, and halt-writer DSNs must each name a database user")
	}
	if migrationConfig.ConnConfig.User == runtimeConfig.ConnConfig.User || migrationConfig.ConnConfig.User == haltConfig.ConnConfig.User || runtimeConfig.ConnConfig.User == haltConfig.ConnConfig.User {
		return fmt.Errorf("migration, runtime, and halt-writer DSNs must use distinct database users")
	}
	return nil
}

// GrantRuntimePrivileges grants ordinary runtime DML, then removes its ability to create
// response halt fences or dispatches. When configured, the halt writer receives only the
// small table/sequence privileges necessary for its one atomic transaction.
func GrantRuntimePrivileges(ctx context.Context, adminDSN, runtimeDSN string, haltWriterDSNs ...string) error {
	runtimeConfig, err := pgxpool.ParseConfig(runtimeDSN)
	if err != nil {
		return fmt.Errorf("parse runtime dsn: %w", err)
	}
	role := runtimeConfig.ConnConfig.User
	if role == "" {
		return fmt.Errorf("runtime dsn has no user")
	}
	adminDB, err := sql.Open("pgx", dsnForMigrate(adminDSN))
	if err != nil {
		return fmt.Errorf("open admin dsn: %w", err)
	}
	defer func() { _ = adminDB.Close() }()

	quotedRole := quoteIdentifier(role)
	statements := []string{
		"ALTER ROLE " + quotedRole + " NOINHERIT",
		"REVOKE CREATE ON SCHEMA public FROM " + quotedRole,
		"REVOKE CREATE ON DATABASE " + quoteIdentifier(runtimeConfig.ConnConfig.Database) + " FROM " + quotedRole,
		"GRANT USAGE ON SCHEMA public TO " + quotedRole,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + quotedRole,
		"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO " + quotedRole,
		"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON response_halt_fences, response_halt_dispatches FROM " + quotedRole,
	}
	if len(haltWriterDSNs) > 1 {
		return fmt.Errorf("grant runtime privileges accepts at most one halt-writer DSN")
	}
	if len(haltWriterDSNs) == 1 && haltWriterDSNs[0] != "" {
		haltConfig, err := pgxpool.ParseConfig(haltWriterDSNs[0])
		if err != nil {
			return fmt.Errorf("parse halt-writer dsn: %w", err)
		}
		haltRole := haltConfig.ConnConfig.User
		if haltRole == "" {
			return fmt.Errorf("halt-writer dsn has no user")
		}
		// The halt-writer branch revokes every table privilege from its role before granting the three
		// halt tables back. Run against the runtime user it would undo the runtime grant above, and run
		// against the migration user it would strip the schema owner, so refuse before any statement.
		adminConfig, err := pgxpool.ParseConfig(adminDSN)
		if err != nil {
			return fmt.Errorf("parse admin dsn: %w", err)
		}
		if haltRole == role || haltRole == adminConfig.ConnConfig.User {
			return fmt.Errorf("halt-writer dsn must use a database user distinct from the runtime and migration users")
		}
		quotedHaltRole := quoteIdentifier(haltRole)
		statements = append(statements,
			"ALTER ROLE "+quotedHaltRole+" NOINHERIT",
			"REVOKE "+quotedHaltRole+" FROM "+quotedRole,
			"REVOKE "+quotedRole+" FROM "+quotedHaltRole,
			"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM "+quotedHaltRole,
			"REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM "+quotedHaltRole,
			"REVOKE CREATE ON SCHEMA public FROM "+quotedHaltRole,
			"REVOKE CREATE ON DATABASE "+quoteIdentifier(runtimeConfig.ConnConfig.Database)+" FROM "+quotedHaltRole,
			"GRANT USAGE ON SCHEMA public TO "+quotedHaltRole,
			"GRANT SELECT, INSERT, UPDATE ON response_halt_fences TO "+quotedHaltRole,
			"GRANT SELECT, INSERT ON response_halt_dispatches TO "+quotedHaltRole,
			"GRANT SELECT, INSERT ON response_audit_intents TO "+quotedHaltRole,
		)
	}
	// This registry intentionally sits outside a tenant session. Its single-row
	// lookup and row-locked admission use SECURITY DEFINER; never leave direct
	// DML or unscoped SELECT granted by the generic runtime grant.
	var inboundInstalled bool
	var capturePolicyInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regclass('public.notification_capture_policy') IS NOT NULL").Scan(&capturePolicyInstalled); err != nil {
		return fmt.Errorf("inspect notification capture policy: %w", err)
	}
	var projectListInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regclass('public.project_list_backfill') IS NOT NULL").Scan(&projectListInstalled); err != nil {
		return fmt.Errorf("inspect project list backfill: %w", err)
	}
	if projectListInstalled {
		statements = append(statements, "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE project_list_backfill FROM "+quotedRole)
	}
	if capturePolicyInstalled {
		statements = append(statements,
			"REVOKE ALL ON TABLE notification_capture_policy FROM "+quotedRole,
			"GRANT SELECT ON TABLE notification_capture_policy TO "+quotedRole,
		)
	}
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regclass('public.inbound_webhook_endpoints') IS NOT NULL").Scan(&inboundInstalled); err != nil {
		return fmt.Errorf("inspect inbound webhook registry: %w", err)
	}
	// A recorded binding decision is append-only in place: migration 0271's trigger refuses to rewrite the
	// actor or the reason. It deliberately leaves DELETE alone, because a BEFORE DELETE trigger fires for
	// a cascade too and would make an engagement carrying any binding impossible to delete. Revoking the
	// privilege draws the line where it belongs: the runtime role cannot erase a decision directly, while
	// the cascade still runs, because a referential action executes as the table owner and not as the
	// caller. Measured both ways before choosing it.
	var observationBindingsInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regclass('public.observation_finding_bindings') IS NOT NULL").Scan(&observationBindingsInstalled); err != nil {
		return fmt.Errorf("inspect observation binding store: %w", err)
	}
	if observationBindingsInstalled {
		statements = append(statements, "REVOKE DELETE ON TABLE observation_finding_bindings FROM "+quotedRole)
	}
	var scanRunBridgeInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regclass('public.scan_run_engagement_tenants') IS NOT NULL").Scan(&scanRunBridgeInstalled); err != nil {
		return fmt.Errorf("inspect scan run tenant bridge: %w", err)
	}
	if scanRunBridgeInstalled {
		// Migration 0144 revokes this bridge from PUBLIC and says runtime roles must reach it only
		// through the SECURITY DEFINER trigger functions, never by direct cross-tenant reads. The
		// blanket GRANT above hands it back to the runtime role by name. It maps every engagement
		// to its tenant and has no tenant column of its own to carry RLS, so a direct SELECT is the
		// whole engagement-to-tenant map and a direct UPDATE re-points new scan runs at another
		// tenant. The triggers that need it are SECURITY DEFINER and run as the owner.
		statements = append(statements, "REVOKE ALL ON TABLE scan_run_engagement_tenants FROM "+quotedRole)
	}
	if inboundInstalled {
		statements = append(statements,
			"REVOKE ALL ON TABLE inbound_webhook_endpoints FROM "+quotedRole,
			"GRANT SELECT ON TABLE inbound_webhook_endpoints TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_lookup_inbound_webhook(TEXT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_admit_inbound_webhook(TEXT,TEXT,TEXT,TEXT,INT,BOOLEAN) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_lock_inbound_webhook_event(TEXT,TEXT,TEXT,TEXT,TEXT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_provision_github_inbound_webhook(TEXT,TEXT,TEXT,TEXT,INT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_rotate_github_inbound_webhook(TEXT,TEXT,TEXT,INT,TEXT,TIMESTAMPTZ) TO "+quotedRole,
		)
	}
	var bitbucketInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_lock_bitbucket_inbound_webhook(text,text,text)') IS NOT NULL").Scan(&bitbucketInstalled); err != nil {
		return fmt.Errorf("inspect Bitbucket webhook functions: %w", err)
	}
	if bitbucketInstalled {
		statements = append(statements,
			"GRANT EXECUTE ON FUNCTION synapse_lock_bitbucket_inbound_webhook(TEXT,TEXT,TEXT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_provision_bitbucket_inbound_webhook(TEXT,TEXT,TEXT,TEXT,INT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_rotate_bitbucket_inbound_webhook(TEXT,TEXT,TEXT,INT,TEXT,TIMESTAMPTZ) TO "+quotedRole,
		)
	}
	var userKeyLookupInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_user_by_api_key_hash(text)') IS NOT NULL").Scan(&userKeyLookupInstalled); err != nil {
		return fmt.Errorf("inspect user key lookup: %w", err)
	}
	if userKeyLookupInstalled {
		// Migration 0278 revokes it from PUBLIC; the authentication path calls it by name.
		statements = append(statements, "GRANT EXECUTE ON FUNCTION synapse_user_by_api_key_hash(TEXT) TO "+quotedRole)
	}
	var userHashCountsInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_users_api_key_hash_counts(text[])') IS NOT NULL").Scan(&userHashCountsInstalled); err != nil {
		return fmt.Errorf("inspect user key hash counts: %w", err)
	}
	if userHashCountsInstalled {
		// Migration 0282 revokes it from PUBLIC; the identity backfill calls it by name under users RLS.
		statements = append(statements, "GRANT EXECUTE ON FUNCTION synapse_users_api_key_hash_counts(TEXT[]) TO "+quotedRole)
	}
	var jiraInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_provision_jira_inbound_webhook(text,text,text,text,integer)') IS NOT NULL").Scan(&jiraInstalled); err != nil {
		return fmt.Errorf("inspect Jira webhook functions: %w", err)
	}
	if jiraInstalled {
		statements = append(statements,
			"GRANT EXECUTE ON FUNCTION synapse_provision_jira_inbound_webhook(TEXT,TEXT,TEXT,TEXT,INT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_rotate_jira_inbound_webhook(TEXT,TEXT,TEXT,INT,TEXT,TIMESTAMPTZ) TO "+quotedRole,
		)
	}
	var documentAuthorityInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_can_release_document(text,text,text,text)') IS NOT NULL").Scan(&documentAuthorityInstalled); err != nil {
		return fmt.Errorf("inspect document authority function: %w", err)
	}
	if documentAuthorityInstalled {
		statements = append(statements, "GRANT EXECUTE ON FUNCTION synapse_can_release_document(TEXT,TEXT,TEXT,TEXT) TO "+quotedRole)
	}
	// The Teams link offers (#1420) are global and owner-only like the inbound registry: the runtime
	// role offers and claims a code only through the SECURITY DEFINER functions of migration 0229.
	var teamsLinkInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regclass('public.teams_link_offers') IS NOT NULL").Scan(&teamsLinkInstalled); err != nil {
		return fmt.Errorf("inspect Teams link offers: %w", err)
	}
	if teamsLinkInstalled {
		statements = append(statements,
			"REVOKE ALL ON TABLE teams_link_offers FROM "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_offer_teams_link(TEXT,TEXT,TEXT,TIMESTAMPTZ) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_claim_teams_link(TEXT) TO "+quotedRole,
		)
	}
	// The identity platform tables are global and owner-only. The runtime role reaches them solely
	// through the exact-match SECURITY DEFINER functions of migration 0206; tenant-owned identity
	// tables keep the ordinary grant under FORCE RLS.
	var identityInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regclass('public.identity_credential_digests') IS NOT NULL").Scan(&identityInstalled); err != nil {
		return fmt.Errorf("inspect identity foundation: %w", err)
	}
	if identityInstalled {
		statements = append(statements,
			"REVOKE ALL ON TABLE identity_persons, identity_person_audit, identity_person_membership_index, identity_credential_digests FROM "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_identity_route_credential(TEXT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_identity_person_memberships(TEXT,TEXT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_identity_person_epoch(TEXT,TEXT) TO "+quotedRole,
			// The general person command is owner-only; the runtime role may only create a person.
			"REVOKE ALL ON FUNCTION synapse_identity_person_command(TEXT,TEXT,TEXT,TEXT) FROM "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_identity_create_person(TEXT,TEXT) TO "+quotedRole,
		)
	}
	var sessionRetryInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_identity_switch_retry_tenant(text,text,text)') IS NOT NULL").Scan(&sessionRetryInstalled); err != nil {
		return fmt.Errorf("inspect identity retry locator: %w", err)
	}
	if sessionRetryInstalled {
		statements = append(statements, "GRANT EXECUTE ON FUNCTION synapse_identity_switch_retry_tenant(TEXT,TEXT,TEXT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_identity_lock_person_epoch(TEXT,TEXT) TO "+quotedRole,
			"REVOKE ALL ON TABLE identity_session_switch_retry_routes FROM "+quotedRole)
	}
	var sessionRetryDestinationLocatorInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_identity_switch_retry_destination_tenant(text,text,text)') IS NOT NULL").Scan(&sessionRetryDestinationLocatorInstalled); err != nil {
		return fmt.Errorf("inspect identity retry destination locator: %w", err)
	}
	if sessionRetryDestinationLocatorInstalled {
		statements = append(statements, "GRANT EXECUTE ON FUNCTION synapse_identity_switch_retry_destination_tenant(TEXT,TEXT,TEXT) TO "+quotedRole)
	}
	var recoveryLocatorInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_identity_recovery_activation_tenant(text)') IS NOT NULL").Scan(&recoveryLocatorInstalled); err != nil {
		return fmt.Errorf("inspect identity recovery locator: %w", err)
	}
	if recoveryLocatorInstalled {
		statements = append(statements,
			"GRANT EXECUTE ON FUNCTION synapse_identity_recovery_activation_tenant(TEXT) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_identity_recovery_person_epoch(TEXT,TEXT) TO "+quotedRole,
			// Migration 0211 calls this table "the sole global recovery lookup surface" and revokes
			// it from PUBLIC, but the blanket GRANT above hands it back to the runtime role by name.
			// The role reaches it through the SECURITY DEFINER locator, which takes an exact digest;
			// direct SELECT would list every recovery digest with its tenant and expiry, and direct
			// UPDATE would re-point an activation at another tenant. The sibling retry table is
			// revoked the same way below.
			"REVOKE ALL ON TABLE identity_recovery_activation_routes FROM "+quotedRole,
		)
	}
	var identityWriterFenceInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_identity_project_member_user(text,text,text,text,text,timestamptz)') IS NOT NULL").Scan(&identityWriterFenceInstalled); err != nil {
		return fmt.Errorf("inspect identity writer fence: %w", err)
	}
	if identityWriterFenceInstalled {
		statements = append(statements,
			"GRANT EXECUTE ON FUNCTION synapse_identity_project_member_user(TEXT,TEXT,TEXT,TEXT,TEXT,TIMESTAMPTZ) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_identity_mirror_member_user(TEXT,TEXT,TIMESTAMPTZ) TO "+quotedRole)
	}
	var identityAccessGuardInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_identity_usable_admin_access(text,text,timestamptz)') IS NOT NULL").Scan(&identityAccessGuardInstalled); err != nil {
		return err
	}
	if identityAccessGuardInstalled {
		statements = append(statements, "GRANT EXECUTE ON FUNCTION synapse_identity_usable_admin_access(TEXT,TEXT,TIMESTAMPTZ) TO "+quotedRole)
	}
	var identityInvitationRouteInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_identity_invitation_tenant(text)') IS NOT NULL").Scan(&identityInvitationRouteInstalled); err != nil {
		return err
	}
	if identityInvitationRouteInstalled {
		statements = append(statements, "GRANT EXECUTE ON FUNCTION synapse_identity_invitation_tenant(TEXT) TO "+quotedRole)
	}
	var identityCrossTenantAdmissionInstalled bool
	if err := adminDB.QueryRowContext(ctx, "SELECT to_regprocedure('public.synapse_identity_admission_source(text,text,text,timestamptz)') IS NOT NULL").Scan(&identityCrossTenantAdmissionInstalled); err != nil {
		return err
	}
	if identityCrossTenantAdmissionInstalled {
		statements = append(statements,
			"GRANT EXECUTE ON FUNCTION synapse_identity_admission_source(TEXT,TEXT,TEXT,TIMESTAMPTZ) TO "+quotedRole,
			"GRANT EXECUTE ON FUNCTION synapse_identity_revoke_admission_source(TEXT,TEXT,TEXT,TIMESTAMPTZ) TO "+quotedRole)
	}
	tx, err := adminDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin runtime privilege grant: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, statement := range statements {
		// #nosec G701 -- SQL is fixed apart from quoteIdentifier-escaped DSN identifiers; PostgreSQL cannot bind identifiers as parameters.
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			// ALTER ROLE and REVOKE on another role need more than schema ownership. PostgreSQL 16 lets a
			// non-superuser alter a role only when it holds CREATEROLE and ADMIN OPTION on that role, and
			// following the documented setup (owner role for migrations, separate runtime role, both created
			// by the superuser) leaves admin with the superuser. The bare "permission denied to alter role"
			// arrives after the schema has already applied, which reads far worse than it is, so name the
			// grants the migration identity is missing.
			if isInsufficientPrivilege(err) {
				return fmt.Errorf("grant runtime privileges: %w: the migration role must hold CREATEROLE and "+
					"ADMIN OPTION on the runtime role. Run, as the database superuser: "+
					"ALTER ROLE <migration_role> CREATEROLE; GRANT <runtime_role> TO <migration_role> WITH ADMIN OPTION; "+
					"and the same GRANT for the halt-writer role whenever SYNAPSE_DB_HALT_WRITER_DSN is set. "+
					"The schema is already applied at this point; only the role grants are missing", err)
			}
			return fmt.Errorf("grant runtime privileges: %w", err)
		}
	}
	// Check after the blanket grant, so a concurrently created table cannot retain DML.
	// PostgreSQL quotes the role as an identifier. Both tables can be absent during a phased upgrade.
	for _, query := range []string{
		`SELECT format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.correlation_pending_detections FROM %I', $1::text)
		 WHERE to_regclass('public.correlation_pending_detections') IS NOT NULL`,
		`SELECT format('REVOKE ALL ON public.correlation_pending_backfill_progress FROM %I', $1::text)
		 WHERE to_regclass('public.correlation_pending_backfill_progress') IS NOT NULL`,
	} {
		var revoke string
		err := tx.QueryRowContext(ctx, query, role).Scan(&revoke)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("prepare correlation privileges: %w", err)
		}
		if _, err := tx.ExecContext(ctx, revoke); err != nil {
			return fmt.Errorf("restrict correlation privileges: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit runtime privileges: %w", err)
	}
	return nil
}

// isInsufficientPrivilege reports whether err is PostgreSQL's 42501. The grant loop uses it to turn
// "permission denied to alter role" into a message naming the grants the migration role is missing.
func isInsufficientPrivilege(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "42501"
	}
	// goose drives these statements through database/sql, which can flatten the driver error.
	return strings.Contains(err.Error(), "SQLSTATE 42501") || strings.Contains(err.Error(), "permission denied to alter role")
}
