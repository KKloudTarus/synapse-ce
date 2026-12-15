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

const (
	batchRetentionIndex = "telemetry_batch_events_retention_idx"
	refsIndex           = "detection_provenance_transitions_telemetry_refs_idx"
)

// TestMigration0290AddsReceivedAtAndIndexes (#2052): the up step adds received_at with a server-time
// default to rows that existed before it, builds both indexes, and replaces an invalid index left by an
// interrupted build; the down step removes all three.
func TestMigration0290AddsReceivedAtAndIndexes(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 290, 289)
	const tenant = "batch-retention-tenant"
	if _, err := isolated.db.Exec(`INSERT INTO tenants(id,name) VALUES ($1,$1)`, tenant); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	withMigrationTenant(t, isolated.db, tenant, func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO telemetry_batch_events
			(tenant_id,agent_id,stream_id,asset_id,epoch,sequence,event_id,class,digest,schema_version,payload,observed_at)
			VALUES ($1,'agent','stream','asset',1,1,'before-0290','process','digest',1,'\x01','2001-01-01T00:00:00Z')`, tenant); err != nil {
			t.Fatalf("seed an event before 0290: %v", err)
		}
	})
	up := func() {
		t.Helper()
		if err := goose.UpTo(isolated.db, ".", 290); err != nil {
			t.Fatalf("migrate up to 0290: %v", err)
		}
	}
	down := func() {
		t.Helper()
		if err := goose.DownTo(isolated.db, ".", 289); err != nil {
			t.Fatalf("migrate down to 0289: %v", err)
		}
	}
	requireIndexes := func() {
		t.Helper()
		for name, want := range map[string]string{
			batchRetentionIndex: "(tenant_id, received_at, agent_id, stream_id, epoch, sequence, event_id)",
			refsIndex:           "USING gin (telemetry_refs jsonb_path_ops) WHERE ((telemetry_refs <> '[]'::jsonb) AND (telemetry_refs <> 'null'::jsonb))",
		} {
			var valid bool
			var definition string
			if err := isolated.db.QueryRow(`SELECT i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i WHERE i.indexrelid = to_regclass($1)`, name).Scan(&valid, &definition); err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			if !valid || !strings.Contains(definition, want) {
				t.Fatalf("%s valid=%t def=%q, want a valid index containing %q", name, valid, definition, want)
			}
		}
	}

	up()
	requireIndexes()
	var backfilled bool
	withMigrationTenant(t, isolated.db, tenant, func(tx *sql.Tx) {
		if err := tx.QueryRow(`SELECT received_at > '2001-01-02'::timestamptz FROM telemetry_batch_events WHERE event_id='before-0290'`).Scan(&backfilled); err != nil {
			t.Fatalf("read received_at of an existing event: %v", err)
		}
	})
	if !backfilled {
		t.Fatal("an event that predates 0290 took its observed_at as received_at, want the migration time")
	}

	down()
	var column sql.NullString
	if err := isolated.db.QueryRow(`SELECT column_name FROM information_schema.columns WHERE table_name='telemetry_batch_events' AND column_name='received_at'`).Scan(&column); err != sql.ErrNoRows {
		t.Fatalf("down kept received_at (%v, err %v)", column, err)
	}
	for _, name := range []string{batchRetentionIndex, refsIndex} {
		var left sql.NullString
		if err := isolated.db.QueryRow(`SELECT to_regclass($1)::text`, name).Scan(&left); err != nil || left.Valid {
			t.Fatalf("down left %s (%v, err %v)", name, left, err)
		}
	}

	// An interrupted build: a unique build over two rows of one tenant fails and leaves an invalid
	// index of the same name, with the wrong definition.
	withMigrationTenant(t, isolated.db, tenant, func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO engagements(id,tenant_id,name) VALUES ('e1',$1,'e1')`, tenant); err != nil {
			t.Fatalf("seed engagement: %v", err)
		}
		if _, err := tx.Exec(`INSERT INTO detection_provenance_transitions
			(tenant_id,engagement_id,detection_id,sequence,kind,status,entry_hash,occurred_at)
			VALUES ($1,'e1','d1',1,'received','pending','h1',now()),($1,'e1','d2',1,'received','pending','h2',now())`, tenant); err != nil {
			t.Fatalf("seed transitions: %v", err)
		}
	})
	if _, err := isolated.db.Exec(`CREATE UNIQUE INDEX CONCURRENTLY ` + refsIndex + ` ON detection_provenance_transitions (tenant_id)`); err == nil {
		t.Fatal("the unique build over a duplicate tenant succeeded; the test needs it to fail")
	}
	var valid bool
	if err := isolated.db.QueryRow(`SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, refsIndex).Scan(&valid); err != nil || valid {
		t.Fatalf("interrupted build valid=%t err=%v, want an invalid index left behind", valid, err)
	}
	up()
	requireIndexes()
}

// TestMigration0290RetentionStepReadsTheRetentionIndex: the generic plan of one expiry step, run under
// a role that RLS applies to, walks the tenant's events through the retention index with the cursor in
// the index condition. The reference guard's predicate matches the partial GIN
// index, so the planner can probe it once a tenant's transitions make a tenant-prefix scan expensive.
func TestMigration0290RetentionStepReadsTheRetentionIndex(t *testing.T) {
	fixture := newDetectionProvenancePostgresFixture(t) // migrates
	role := newDetectionProvenanceRLSRole(t, fixture)
	if _, err := fixture.pool.Exec(context.Background(), `GRANT SELECT, DELETE ON telemetry_batch_events TO `+role); err != nil {
		t.Fatalf("grant the RLS role: %v", err)
	}
	explain := func(query, asRole string) map[string]any {
		t.Helper()
		var plan []byte
		err := withDetectionProvenanceRLSRole(context.Background(), fixture.pool, fixture.tenant, asRole, func(tx pgx.Tx) error {
			// A sequential scan is ruled out so the plan shows which index a step reads, whatever the
			// size of the shared test table.
			if _, err := tx.Exec(context.Background(), `SET LOCAL enable_seqscan = off`); err != nil {
				return err
			}
			results, err := tx.Conn().PgConn().Exec(context.Background(), `EXPLAIN (FORMAT JSON, GENERIC_PLAN) `+query).ReadAll()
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
			t.Fatalf("explain: %v", err)
		}
		var explained []struct {
			Plan map[string]any `json:"Plan"`
		}
		if err := json.Unmarshal(plan, &explained); err != nil || len(explained) != 1 {
			t.Fatalf("decode plan: %v\n%s", err, plan)
		}
		return explained[0].Plan
	}

	step := explain(expireTelemetryBatchEventsSQL, role)
	scan := findPlanNode(step, func(node map[string]any) bool { return node["Index Name"] == batchRetentionIndex })
	if scan == nil {
		t.Fatalf("the expiry step does not read %s: %v", batchRetentionIndex, step)
	}
	if cond, _ := scan["Index Cond"].(string); !strings.Contains(cond, "ROW(received_at, agent_id, stream_id, epoch, sequence, event_id) > ROW(") {
		t.Fatalf("the cursor is not an index condition (%q): %v", cond, step)
	}

	// The guard's own predicate, without the tenant qual RLS adds: on this small shared table the
	// planner reads the tenant prefix instead, which hides whether the GIN index's predicate matches.
	guard := explain(`SELECT 1 FROM detection_provenance_transitions t
		WHERE t.telemetry_refs <> '[]'::jsonb AND t.telemetry_refs <> 'null'::jsonb AND t.telemetry_refs @> $1::jsonb`, "NONE")
	if findPlanNode(guard, func(node map[string]any) bool { return node["Index Name"] == refsIndex }) == nil {
		t.Fatalf("the reference guard's predicate cannot use %s: %v", refsIndex, guard)
	}
}
