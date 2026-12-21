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

const batchRetentionIndex = "telemetry_batch_events_retention_idx"

// TestMigration0290AddsReceivedAtAndIndexes: the up step adds received_at with a server-time default
// to rows that existed before it, builds the retention index, and replaces an invalid index left by an
// interrupted build; the down step removes both. It builds no index on telemetry_refs, which RLS keeps
// the retention guard from using.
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
		const want = "(tenant_id, received_at, agent_id, stream_id, epoch, sequence, event_id)"
		var valid bool
		var definition string
		if err := isolated.db.QueryRow(`SELECT i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i WHERE i.indexrelid = to_regclass($1)`, batchRetentionIndex).Scan(&valid, &definition); err != nil {
			t.Fatalf("read %s: %v", batchRetentionIndex, err)
		}
		if !valid || !strings.Contains(definition, want) {
			t.Fatalf("%s valid=%t def=%q, want a valid index containing %q", batchRetentionIndex, valid, definition, want)
		}
		var refs sql.NullString
		if err := isolated.db.QueryRow(`SELECT to_regclass('detection_provenance_transitions_telemetry_refs_idx')::text`).Scan(&refs); err != nil || refs.Valid {
			t.Fatalf("0290 built an index on telemetry_refs (%v, err %v), which the retention guard cannot use under RLS", refs, err)
		}
	}

	requireLock := func(want bool) {
		t.Helper()
		var function, trigger bool
		if err := isolated.db.QueryRow(`SELECT to_regprocedure('synapse_lock_telemetry_references()') IS NOT NULL,
			EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='detection_provenance_transitions'::regclass
				AND tgname='telemetry_reference_retention_lock' AND tgenabled='O')`).Scan(&function, &trigger); err != nil {
			t.Fatal(err)
		}
		if function != want || trigger != want {
			t.Fatalf("retention lock function=%t, trigger=%t, want both %t", function, trigger, want)
		}
	}

	up()
	requireLock(true)
	// Simulate an interrupted non-transactional migration just before Goose records success.
	if _, err := isolated.db.Exec(`DELETE FROM goose_db_version WHERE version_id=290`); err != nil {
		t.Fatal(err)
	}
	up()
	requireLock(true)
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
	requireLock(false)
	var column sql.NullString
	if err := isolated.db.QueryRow(`SELECT column_name FROM information_schema.columns WHERE table_name='telemetry_batch_events' AND column_name='received_at'`).Scan(&column); err != sql.ErrNoRows {
		t.Fatalf("down kept received_at (%v, err %v)", column, err)
	}
	var left sql.NullString
	if err := isolated.db.QueryRow(`SELECT to_regclass($1)::text`, batchRetentionIndex).Scan(&left); err != nil || left.Valid {
		t.Fatalf("down left %s (%v, err %v)", batchRetentionIndex, left, err)
	}

	// An interrupted build: a unique build over two rows of one tenant fails and leaves an invalid
	// index of the same name, with the wrong definition.
	withMigrationTenant(t, isolated.db, tenant, func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO telemetry_batch_events
			(tenant_id,agent_id,stream_id,asset_id,epoch,sequence,event_id,class,digest,schema_version,payload,observed_at)
			VALUES ($1,'agent','stream','asset',1,2,'second-before-0290','process','digest',1,'\x01','2001-01-01T00:00:00Z')`, tenant); err != nil {
			t.Fatalf("seed a second event: %v", err)
		}
	})
	if _, err := isolated.db.Exec(`CREATE UNIQUE INDEX CONCURRENTLY ` + batchRetentionIndex + ` ON telemetry_batch_events (tenant_id)`); err == nil {
		t.Fatal("the unique build over a duplicate tenant succeeded; the test needs it to fail")
	}
	var valid bool
	if err := isolated.db.QueryRow(`SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, batchRetentionIndex).Scan(&valid); err != nil || valid {
		t.Fatalf("interrupted build valid=%t err=%v, want an invalid index left behind", valid, err)
	}
	up()
	requireIndexes()
	requireLock(true)
}

// TestMigration0290RetentionStepReadsTheRetentionIndex: the generic plan of one expiry step, run under
// a role that RLS applies to, walks the tenant's events through the retention index with the cursor in
// the index condition. TestTelemetryBatchExpiryReadsReferencesOncePerStep covers the reference lookup
// with the complete statement.
func TestMigration0290RetentionStepReadsTheRetentionIndex(t *testing.T) {
	fixture := newDetectionProvenancePostgresFixture(t) // migrates
	role := newDetectionProvenanceRLSRole(t, fixture)
	if _, err := fixture.pool.Exec(context.Background(), `GRANT SELECT, DELETE ON telemetry_batch_events TO `+role); err != nil {
		t.Fatalf("grant the RLS role: %v", err)
	}
	explain := func(query string) map[string]any {
		t.Helper()
		var plan []byte
		err := withDetectionProvenanceRLSRole(context.Background(), fixture.pool, fixture.tenant, role, func(tx pgx.Tx) error {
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

	step := explain(expireTelemetryBatchEventsSQL)
	scan := findPlanNode(step, func(node map[string]any) bool { return node["Index Name"] == batchRetentionIndex })
	if scan == nil {
		t.Fatalf("the expiry step does not read %s: %v", batchRetentionIndex, step)
	}
	if cond, _ := scan["Index Cond"].(string); !strings.Contains(cond, "ROW(received_at, agent_id, stream_id, epoch, sequence, event_id) > ROW(") {
		t.Fatalf("the cursor is not an index condition (%q): %v", cond, step)
	}
}
