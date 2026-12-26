package postgres

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"
)

const (
	evidenceHeadIndex        = "evidence_tenant_engagement_seq_idx"
	evidenceHeadIndexColumns = "(tenant_id, engagement_id, seq)"
)

// Sealing a link reads the head of the chain. The lookup must read one row, not sort the chain. The plan checked is
// the generic one, which a cached statement runs, in a table with many tenants: row-level security adds a condition
// on the tenant, and the planner then expects far fewer links than the engagement has.
func TestMigration0297ReadsTheChainHeadFromTheIndex(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 297, 297)
	const tenant, engagement, links = "chain-head-tenant", "chain-head-engagement", 4000
	for i := range 200 {
		other := fmt.Sprintf("chain-head-other-%d", i)
		seedEvidenceChains(t, isolated.db, other, 100, other+"-a", other+"-b", other+"-c")
	}
	seedEvidenceChains(t, isolated.db, tenant, links, engagement)
	var bypass bool
	if err := isolated.db.QueryRow(`SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&bypass); err != nil || bypass {
		t.Fatalf("bypass=%t err=%v: row-level security must apply to the test role", bypass, err)
	}

	for _, analyzed := range []bool{false, true} {
		if analyzed {
			if _, err := isolated.db.Exec(`ANALYZE evidence`); err != nil {
				t.Fatal(err)
			}
		}
		var head, plan string
		withMigrationTenant(t, isolated.db, tenant, func(tx *sql.Tx) {
			for _, statement := range []string{
				`SET LOCAL plan_cache_mode = force_generic_plan`, `PREPARE chain_head(text) AS ` + evidenceHeadSQL,
			} {
				if _, err := tx.Exec(statement); err != nil {
					t.Fatalf("%s: %v", statement, err)
				}
			}
			if err := tx.QueryRow(`EXECUTE chain_head('` + engagement + `')`).Scan(&head); err != nil || head != fmt.Sprintf("%s-%d", engagement, links) {
				t.Fatalf("head = %q, %v, want the last link", head, err)
			}
			if err := tx.QueryRow(`EXPLAIN (ANALYZE, FORMAT JSON) EXECUTE chain_head('` + engagement + `')`).Scan(&plan); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`DEALLOCATE chain_head`); err != nil {
				t.Fatal(err)
			}
		})
		var explained []struct {
			Plan map[string]any `json:"Plan"`
		}
		if err := json.Unmarshal([]byte(plan), &explained); err != nil || len(explained) != 1 {
			t.Fatalf("decode plan: %v\n%s", err, plan)
		}
		scan := findPlanNode(explained[0].Plan, func(node map[string]any) bool { return node["Index Name"] == evidenceHeadIndex })
		if scan == nil || scan["Actual Rows"] != float64(1) {
			t.Fatalf("analyzed=%t: the head lookup does not read one row from %s:\n%s", analyzed, evidenceHeadIndex, plan)
		}
		if removed, ok := scan["Rows Removed by Filter"].(float64); ok && removed != 0 {
			t.Fatalf("analyzed=%t: the head lookup discards %v rows:\n%s", analyzed, removed, plan)
		}
		if sorted := findPlanNode(explained[0].Plan, func(node map[string]any) bool { return node["Node Type"] == "Sort" }); sorted != nil {
			t.Fatalf("analyzed=%t: the head lookup sorts the chain:\n%s", analyzed, plan)
		}
	}
}

func TestMigration0297KeepsAValidIndexAndTheChainGuards(t *testing.T) {
	chain := newMigration0297Chain(t)

	chain.migrate(297)
	chain.requireUp()
	chain.migrate(296)
	chain.requireDown()

	// Built ahead of the upgrade: the migration keeps it.
	chain.exec(`CREATE INDEX CONCURRENTLY ` + evidenceHeadIndex + ` ON evidence ` + evidenceHeadIndexColumns)
	ahead, _ := chain.index(evidenceHeadIndex)
	chain.migrate(297)
	chain.requireUp()
	if got, _ := chain.index(evidenceHeadIndex); got != ahead {
		t.Fatalf("the migration rebuilt a valid index (oid %d, was %d)", got, ahead)
	}

	// Interrupted builds leave an invalid index of the same name, here with the wrong column.
	chain.breakIndex("idx_evidence_engagement")
	chain.migrate(296)
	chain.requireDown()
	chain.breakIndex(evidenceHeadIndex)
	chain.migrate(297)
	chain.requireUp()
	chain.migrate(296)

	// A valid index of that name with other columns: the table keeps its old index.
	chain.exec(`CREATE INDEX ` + evidenceHeadIndex + ` ON evidence (kind)`)
	if err := goose.UpTo(chain.db, ".", 297); err == nil {
		t.Fatal("the migration accepted an index with other columns")
	}
	if oid, _ := chain.index("idx_evidence_engagement"); oid == 0 {
		t.Fatal("the old index is gone although the new one is not usable")
	}
}

func TestMigration0297RejectsConflictingIndexes(t *testing.T) {
	for _, tc := range []struct {
		name, setup string
		down        bool
	}{
		{"unique new index", `CREATE UNIQUE INDEX ` + evidenceHeadIndex + ` ON evidence ` + evidenceHeadIndexColumns, false},
		{"invalid new index on another table", `CREATE TABLE other_index_owner (n int); INSERT INTO other_index_owner VALUES (1),(1)`, false},
		{"old index on another table", `DROP INDEX idx_evidence_engagement; CREATE TABLE other_index_owner (n int); CREATE INDEX idx_evidence_engagement ON other_index_owner (n)`, false},
		{"wrong restored index", `CREATE INDEX idx_evidence_engagement ON evidence (kind)`, true},
		{"new index on another table", `DROP INDEX ` + evidenceHeadIndex + `; CREATE TABLE other_index_owner (n int); CREATE INDEX ` + evidenceHeadIndex + ` ON other_index_owner (n)`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := newMigration0297Chain(t)
			if tc.down {
				chain.migrate(297)
			}
			chain.exec(tc.setup)
			if tc.name == "invalid new index on another table" {
				if _, err := chain.db.Exec(`CREATE UNIQUE INDEX CONCURRENTLY ` + evidenceHeadIndex + ` ON other_index_owner (n)`); err == nil {
					t.Fatal("expected duplicate values to invalidate the index")
				}
			}
			step, preserved := goose.UpTo, "idx_evidence_engagement"
			version := int64(297)
			if tc.down {
				step, preserved, version = goose.DownTo, evidenceHeadIndex, 296
			}
			if err := step(chain.db, ".", version); err == nil {
				t.Fatal("migration accepted a conflicting index")
			}
			if !chain.exists(preserved) {
				t.Fatalf("migration removed %s", preserved)
			}
			if tc.name == "invalid new index on another table" && !chain.exists(evidenceHeadIndex) {
				t.Fatal("migration removed another table's invalid index")
			}
		})
	}
}

// Evidence accepts new links while each index statement waits for an older transaction.
func TestMigration0297DoesNotBlockNewLinks(t *testing.T) {
	chain := newMigration0297Chain(t)
	for _, step := range []struct{ name, before string }{
		{"build", ``},
		{"drop", `CREATE INDEX ` + evidenceHeadIndex + ` ON evidence ` + evidenceHeadIndexColumns},
	} {
		if step.before != "" {
			chain.exec(step.before)
		}
		older := chain.openWriter(step.name + "-older")
		done := make(chan error, 1)
		go func() { done <- goose.UpTo(chain.db, ".", 297) }()
		chain.waitForBlockedSession()
		if err := chain.openWriter(step.name + "-newer").Commit(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		select {
		case err := <-done:
			t.Fatalf("%s: the migration ended before the older transaction: %v", step.name, err)
		default:
		}
		if err := older.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		chain.requireUp()
		chain.migrate(296)
	}

	// Dropping an invalid index does lock the table. It gives up instead of holding new links back.
	chain.breakIndex(evidenceHeadIndex)
	older := chain.openWriter("cleanup-older")
	var pgErr *pgconn.PgError
	if err := goose.UpTo(chain.db, ".", 297); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("migrate beside an open transaction = %v, want a lock timeout", err)
	}
	if err := older.Commit(); err != nil {
		t.Fatal(err)
	}
	chain.migrate(297)
	chain.requireUp()
}

const chainTenant, chainEngagement = "chain-guard-tenant", "chain-guard-engagement"

type migration0297Chain struct {
	t  *testing.T
	db *sql.DB
}

func newMigration0297Chain(t *testing.T) migration0297Chain {
	t.Helper()
	chain := migration0297Chain{t: t, db: newIsolatedMigrationDB(t, 297, 296).db}
	seedEvidenceChains(t, chain.db, chainTenant, 3, chainEngagement)
	return chain
}

func (c migration0297Chain) exec(statement string) {
	c.t.Helper()
	if _, err := c.db.Exec(statement); err != nil {
		c.t.Fatalf("%s: %v", statement, err)
	}
}

func (c migration0297Chain) migrate(version int64) {
	c.t.Helper()
	step := goose.UpTo
	if version < 297 {
		step = goose.DownTo
	}
	if err := step(c.db, ".", version); err != nil {
		c.t.Fatalf("migrate to %d: %v", version, err)
	}
}

// index returns a valid index, or zero values when there is none.
func (c migration0297Chain) index(name string) (oid int64, definition string) {
	c.t.Helper()
	err := c.db.QueryRow(`SELECT indexrelid::bigint, pg_get_indexdef(indexrelid) FROM pg_index
		WHERE indexrelid = to_regclass($1) AND indisvalid`, name).Scan(&oid, &definition)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.t.Fatal(err)
	}
	return oid, definition
}

func (c migration0297Chain) exists(name string) (exists bool) {
	c.t.Helper()
	if err := c.db.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, name).Scan(&exists); err != nil {
		c.t.Fatal(err)
	}
	return exists
}

func (c migration0297Chain) breakIndex(name string) {
	c.t.Helper()
	if _, err := c.db.Exec(`CREATE UNIQUE INDEX CONCURRENTLY ` + name + ` ON evidence (kind)`); err == nil {
		c.t.Fatal("the unique build over equal kinds succeeded; the test needs it to fail")
	}
	if oid, _ := c.index(name); oid != 0 || !c.exists(name) {
		c.t.Fatalf("%s is not an invalid index", name)
	}
}

func (c migration0297Chain) openWriter(id string) *sql.Tx {
	c.t.Helper()
	tx, err := c.db.Begin()
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = tx.Rollback() })
	for _, statement := range []string{
		`SET LOCAL lock_timeout = '3s'`,
		`SELECT set_config('app.current_tenant', '` + chainTenant + `', true)`,
		`INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,hash_scheme)
			VALUES ('` + id + `','` + chainTenant + `','` + chainEngagement + `','note','` + id + `','before-` + id + `','',2)`,
	} {
		if _, err := tx.Exec(statement); err != nil {
			c.t.Fatalf("seal %s: %v", id, err)
		}
	}
	return tx
}

func (c migration0297Chain) waitForBlockedSession() {
	c.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		var blocked bool
		if err := c.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid)
			WHERE NOT l.granted AND a.datname = current_database())`).Scan(&blocked); err != nil {
			c.t.Fatal(err)
		}
		if blocked {
			return
		}
	}
	c.t.Fatal("the migration never waited for the older transaction")
}

func (c migration0297Chain) requireDown() {
	c.t.Helper()
	if c.exists(evidenceHeadIndex) {
		c.t.Fatal("down left the new index")
	}
	if _, definition := c.index("idx_evidence_engagement"); !strings.HasSuffix(definition, "(engagement_id)") {
		c.t.Fatalf("down restored %q", definition)
	}
}

func (c migration0297Chain) requireUp() {
	c.t.Helper()
	if _, definition := c.index(evidenceHeadIndex); !strings.HasSuffix(definition, evidenceHeadIndexColumns) || strings.Contains(definition, "UNIQUE") {
		c.t.Fatalf("%s = %q, want a valid index on %s", evidenceHeadIndex, definition, evidenceHeadIndexColumns)
	}
	if c.exists("idx_evidence_engagement") {
		c.t.Fatal("the index that is no longer needed is still there")
	}
	withMigrationTenant(c.t, c.db, chainTenant, func(tx *sql.Tx) {
		for _, guard := range []struct{ name, statement, code, constraint string }{
			{"fork", `INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,hash_scheme)
				VALUES ('fork','` + chainTenant + `','` + chainEngagement + `','note','fork','` + chainEngagement + `-1','',2)`, "23505", "evidence_chain_link_uniq"},
			{"update", `UPDATE evidence SET sha256='x'`, "P0001", ""},
			{"delete", `DELETE FROM evidence`, "P0001", ""},
			{"truncate", `TRUNCATE evidence CASCADE`, "P0001", ""},
		} {
			if _, err := tx.Exec(`SAVEPOINT guard`); err != nil {
				c.t.Fatal(err)
			}
			var pgErr *pgconn.PgError
			if _, err := tx.Exec(guard.statement); !errors.As(err, &pgErr) || pgErr.Code != guard.code || pgErr.ConstraintName != guard.constraint {
				c.t.Fatalf("%s of a sealed chain = %v, want SQLSTATE %s", guard.name, err, guard.code)
			}
			if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT guard`); err != nil {
				c.t.Fatal(err)
			}
		}
	})
}

func seedEvidenceChains(t *testing.T, db *sql.DB, tenant string, links int, engagements ...string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO tenants(id,name) VALUES ($1,$1)`, tenant); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		for _, engagement := range engagements {
			if _, err := tx.Exec(`INSERT INTO engagements(id,tenant_id,name) VALUES ($1,$2,$1)`, engagement, tenant); err != nil {
				t.Fatalf("seed engagement: %v", err)
			}
			if _, err := tx.Exec(`INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,hash_scheme)
				SELECT $1::text||'-'||n, $2::text, $1::text, 'note', $1::text||'-'||n, CASE WHEN n=1 THEN '' ELSE $1::text||'-'||(n-1) END, '', 2
				FROM generate_series(1,$3::int) n ORDER BY n`, engagement, tenant, links); err != nil {
				t.Fatalf("seed chain: %v", err)
			}
		}
	})
}
