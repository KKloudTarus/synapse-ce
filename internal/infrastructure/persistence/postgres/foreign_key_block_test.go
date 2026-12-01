package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// restrictSQLStateFor is the SQLSTATE a server of the given server_version_num raises when an
// ON DELETE RESTRICT foreign key blocks a delete. Tests that assert the raw code of such a delete
// compare against it so they pin the exact code on both sides of the PostgreSQL 18 change.
func restrictSQLStateFor(serverVersionNum int) string {
	if serverVersionNum >= 180000 {
		return sqlStateRestrictViolation
	}
	return sqlStateForeignKeyViolation
}

// serverVersionNum reads server_version_num through a migration-test transaction.
func serverVersionNum(t *testing.T, tx *sql.Tx) int {
	t.Helper()
	var version int
	if err := tx.QueryRow(`SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
		t.Fatalf("read server_version_num: %v", err)
	}
	return version
}

func TestIsForeignKeyBlock(t *testing.T) {
	for _, tc := range []struct {
		code string
		want bool
	}{
		{code: "23503", want: true}, // NO ACTION on every version, RESTRICT before PostgreSQL 18
		{code: "23001", want: true}, // RESTRICT on PostgreSQL 18
		{code: "23505", want: false},
		{code: "23514", want: false},
		{code: "23502", want: false},
		{code: "P0001", want: false},
		{code: "", want: false},
	} {
		if got := isForeignKeyBlock(tc.code); got != tc.want {
			t.Errorf("isForeignKeyBlock(%q) = %v, want %v", tc.code, got, tc.want)
		}
	}
}

func TestRestrictSQLStateFor(t *testing.T) {
	for _, tc := range []struct {
		version int
		want    string
	}{
		{version: 160004, want: "23503"},
		{version: 170012, want: "23503"},
		{version: 180000, want: "23001"},
		{version: 180007, want: "23001"},
	} {
		if got := restrictSQLStateFor(tc.version); got != tc.want {
			t.Errorf("restrictSQLStateFor(%d) = %q, want %q", tc.version, got, tc.want)
		}
	}
}

// TestForeignKeyBlockOnServer runs the three foreign-key failures against whichever server
// SYNAPSE_TEST_DB_DSN names: a RESTRICT delete, a NO ACTION delete, and an insert that names a
// missing parent. The RESTRICT delete must reach the caller as ErrConflict on PostgreSQL 17 (23503)
// and on PostgreSQL 18 (23001), and the missing parent stays 23503 on both.
func TestForeignKeyBlockOnServer(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var version int
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TEMP TABLE fk_block_parent (id int PRIMARY KEY) ON COMMIT DROP`,
		`CREATE TEMP TABLE fk_block_restrict (pid int REFERENCES fk_block_parent(id) ON DELETE RESTRICT) ON COMMIT DROP`,
		`CREATE TEMP TABLE fk_block_no_action (pid int REFERENCES fk_block_parent(id)) ON COMMIT DROP`,
		`INSERT INTO fk_block_parent VALUES (1),(2)`,
		`INSERT INTO fk_block_restrict VALUES (1)`,
		`INSERT INTO fk_block_no_action VALUES (2)`,
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	failing := func(t *testing.T, stmt string) *pgconn.PgError {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT fk_block`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, stmt)
		if _, rbErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT fk_block`); rbErr != nil {
			t.Fatal(rbErr)
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) {
			t.Fatalf("%s: want a PostgreSQL error, got %v", stmt, err)
		}
		return pgErr
	}

	t.Run("a RESTRICT delete is a block and maps to a conflict", func(t *testing.T) {
		pgErr := failing(t, `DELETE FROM fk_block_parent WHERE id=1`)
		if want := restrictSQLStateFor(version); pgErr.Code != want {
			t.Fatalf("server %d raised %s, want %s", version, pgErr.Code, want)
		}
		if !isForeignKeyBlock(pgErr.Code) {
			t.Fatalf("isForeignKeyBlock(%s) = false", pgErr.Code)
		}
		if err := sourcePackageError(pgErr); !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("mapped RESTRICT delete = %v, want ErrConflict", err)
		}
	})
	t.Run("a NO ACTION delete stays 23503", func(t *testing.T) {
		pgErr := failing(t, `DELETE FROM fk_block_parent WHERE id=2`)
		if pgErr.Code != sqlStateForeignKeyViolation || !isForeignKeyBlock(pgErr.Code) {
			t.Fatalf("server %d raised %s for a NO ACTION delete", version, pgErr.Code)
		}
	})
	t.Run("an insert naming a missing parent stays 23503", func(t *testing.T) {
		pgErr := failing(t, `INSERT INTO fk_block_restrict VALUES (99)`)
		if pgErr.Code != sqlStateForeignKeyViolation {
			t.Fatalf("server %d raised %s for a missing parent", version, pgErr.Code)
		}
	})
}

// TestEngagementDeleteBlockedByScanRunProvenance deletes an engagement that a retained scan run
// still references through fk_scan_runs_engagement (ON DELETE RESTRICT). Before the PostgreSQL 18
// mapping the 23001 fell through and the caller got an unclassified error instead of ErrConflict.
func TestEngagementDeleteBlockedByScanRunProvenance(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	// Registered first so it runs last: t.Cleanup callbacks run after defers, and reset needs the pool.
	t.Cleanup(pool.Close)

	const (
		tenant     = "fk-block-engagement-tenant"
		engagement = "fk-block-engagement"
		run        = "fk-block-engagement-run"
	)
	reset := func() error {
		for _, stmt := range []string{
			`DELETE FROM scan_runs WHERE tenant_id=$1`,
			`DELETE FROM engagements WHERE tenant_id=$1`,
			`DELETE FROM tenants WHERE id=$1`,
		} {
			if _, err := pool.Exec(context.Background(), stmt, tenant); err != nil {
				return fmt.Errorf("%s: %w", stmt, err)
			}
		}
		return nil
	}
	if err := reset(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reset(); err != nil {
			t.Errorf("reset fixture: %v", err)
		}
	})
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1,$1)`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := WithTenant(ctx, pool, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO engagements (id, tenant_id, name) VALUES ($1,$2,'FK block')`, engagement, tenant); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO scan_runs (id, tenant_id, engagement_id, created_at, manifest, finding_keys)
			VALUES ($1,$2,$3,now(),'{}'::jsonb,'[]'::jsonb)`, run, tenant, engagement)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	err = NewEngagementRepository(pool).Delete(shared.WithTenant(ctx, shared.ID(tenant)), shared.ID(engagement))
	if !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("delete engagement with a retained scan run = %v, want ErrConflict", err)
	}
}
