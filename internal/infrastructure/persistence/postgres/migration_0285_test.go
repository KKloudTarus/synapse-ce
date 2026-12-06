package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
)

const pendingIndex = "detection_provenance_current_pending_idx"

// TestMigration0285PendingPagesReadThePendingIndex (#1819): a page of pending detections is read from the
// pending-only index, with the cursor in the index condition, so a tenant whose detections are mostly
// complete does not read every complete row to fill a page. The plan checked is the generic one, which is
// what a cached prepared statement runs, under a role that RLS applies to. A status bound as a parameter
// instead of written in the query cannot use the partial index in a generic plan.
func TestMigration0285PendingPagesReadThePendingIndex(t *testing.T) {
	fixture := newDetectionProvenancePostgresFixture(t) // migrates
	requirePendingIndex(t, fixture.pool.QueryRow(context.Background(), pendingIndexQuery))

	role := newDetectionProvenanceRLSRole(t, fixture)
	var plan []byte
	err := withDetectionProvenanceRLSRole(context.Background(), fixture.pool, fixture.tenant, role, func(tx pgx.Tx) error {
		// A sequential scan is ruled out so the plan shows which index a page reads, whatever the size of
		// the shared test table.
		if _, err := tx.Exec(context.Background(), `SET LOCAL enable_seqscan = off`); err != nil {
			return err
		}
		results, err := tx.Conn().PgConn().Exec(context.Background(), `EXPLAIN (FORMAT JSON, GENERIC_PLAN) `+listPendingProvenanceSQL).ReadAll()
		if err != nil {
			return err
		}
		if len(results) != 1 || len(results[0].Rows) != 1 {
			t.Fatalf("explain returned %d results", len(results))
		}
		plan = results[0].Rows[0][0]
		return nil
	})
	if err != nil {
		t.Fatalf("explain the pending page: %v", err)
	}
	var explained []struct {
		Plan map[string]any `json:"Plan"`
	}
	if err := json.Unmarshal(plan, &explained); err != nil || len(explained) != 1 {
		t.Fatalf("decode plan: %v\n%s", err, plan)
	}
	scan := findPlanNode(explained[0].Plan, func(node map[string]any) bool { _, ok := node["Index Name"]; return ok })
	if scan == nil || scan["Index Name"] != pendingIndex {
		t.Fatalf("the generic plan of a pending page does not read %s:\n%s", pendingIndex, plan)
	}
	cond, _ := scan["Index Cond"].(string)
	if !strings.Contains(cond, "ROW(engagement_id, detection_id) > ROW($2, $3)") {
		t.Fatalf("the cursor is not an index condition (%q):\n%s", cond, plan)
	}
	if filter, ok := scan["Filter"]; ok {
		t.Fatalf("the pending index scan still filters rows (%v):\n%s", filter, plan)
	}
}

// TestMigration0285KeepsAValidIndexAndRebuildsAnInvalidOne: the migration builds the index, its down
// step removes it, a valid index built ahead of the upgrade is kept as it is, and an invalid one left by
// an interrupted build is replaced.
func TestMigration0285KeepsAValidIndexAndRebuildsAnInvalidOne(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 285, 284)
	up := func() {
		t.Helper()
		if err := goose.UpTo(isolated.db, ".", 285); err != nil {
			t.Fatalf("migrate up to 0285: %v", err)
		}
	}
	down := func() {
		t.Helper()
		if err := goose.DownTo(isolated.db, ".", 284); err != nil {
			t.Fatalf("migrate down to 0284: %v", err)
		}
		var left sql.NullString
		if err := isolated.db.QueryRow(`SELECT to_regclass($1)::text`, pendingIndex).Scan(&left); err != nil || left.Valid {
			t.Fatalf("down left %v (err %v)", left, err)
		}
	}
	oid := func() int64 {
		t.Helper()
		var id int64
		if err := isolated.db.QueryRow(`SELECT to_regclass($1)::oid::bigint`, pendingIndex).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	up()
	requirePendingIndex(t, isolated.db.QueryRow(pendingIndexQuery))
	down()

	// Built ahead of the upgrade: the migration records it and keeps it.
	if _, err := isolated.db.Exec(`CREATE INDEX CONCURRENTLY ` + pendingIndex + ` ON detection_provenance_current (tenant_id, engagement_id, detection_id) WHERE status = 'pending'`); err != nil {
		t.Fatalf("build the index ahead: %v", err)
	}
	ahead := oid()
	up()
	if got := oid(); got != ahead {
		t.Fatalf("the migration rebuilt a valid index (oid %d, was %d)", got, ahead)
	}
	requirePendingIndex(t, isolated.db.QueryRow(pendingIndexQuery))
	down()

	// An interrupted build: a unique build over two pending rows fails and leaves an invalid index of
	// the same name, with the wrong columns.
	const tenant, engagement = "pending-index-tenant", "pending-index-engagement"
	if _, err := isolated.db.Exec(`INSERT INTO tenants(id,name) VALUES ($1,$1)`, tenant); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	withMigrationTenant(t, isolated.db, tenant, func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO engagements(id,tenant_id,name) VALUES ($1,$2,$1)`, engagement, tenant); err != nil {
			t.Fatalf("seed engagement: %v", err)
		}
		if _, err := tx.Exec(`INSERT INTO detection_provenance_current(tenant_id,engagement_id,detection_id,status,pending_input,updated_at)
			VALUES ($1,$2,'d1','pending','\x00',now()),($1,$2,'d2','pending','\x00',now())`, tenant, engagement); err != nil {
			t.Fatalf("seed pending rows: %v", err)
		}
	})
	if _, err := isolated.db.Exec(`CREATE UNIQUE INDEX CONCURRENTLY ` + pendingIndex + ` ON detection_provenance_current (status)`); err == nil {
		t.Fatal("the unique build over duplicate statuses succeeded; the test needs it to fail")
	}
	var valid bool
	if err := isolated.db.QueryRow(`SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, pendingIndex).Scan(&valid); err != nil || valid {
		t.Fatalf("interrupted build valid=%t err=%v, want an invalid index left behind", valid, err)
	}
	up()
	requirePendingIndex(t, isolated.db.QueryRow(pendingIndexQuery))
}

const pendingIndexQuery = `SELECT i.indisvalid, pg_get_indexdef(i.indexrelid), pg_get_expr(i.indpred, i.indrelid)
	FROM pg_index i WHERE i.indexrelid = to_regclass('` + pendingIndex + `')`

func requirePendingIndex(t *testing.T, row interface{ Scan(...any) error }) {
	t.Helper()
	var valid bool
	var definition string
	var predicate sql.NullString
	if err := row.Scan(&valid, &definition, &predicate); err != nil {
		t.Fatalf("read %s: %v", pendingIndex, err)
	}
	if !valid || !strings.Contains(definition, "(tenant_id, engagement_id, detection_id)") || strings.Contains(definition, "UNIQUE") ||
		predicate.String != "(status = 'pending'::text)" {
		t.Fatalf("%s valid=%t def=%q predicate=%q, want a valid index on (tenant_id, engagement_id, detection_id) of pending rows",
			pendingIndex, valid, definition, predicate.String)
	}
}

// findPlanNode returns the first node of an EXPLAIN (FORMAT JSON) plan, depth first, that match accepts.
func findPlanNode(node map[string]any, match func(map[string]any) bool) map[string]any {
	if match(node) {
		return node
	}
	children, _ := node["Plans"].([]any)
	for _, child := range children {
		if next, ok := child.(map[string]any); ok {
			if found := findPlanNode(next, match); found != nil {
				return found
			}
		}
	}
	return nil
}
