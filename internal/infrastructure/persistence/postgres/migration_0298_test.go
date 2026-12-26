package postgres

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestMigration0298BackfillsProjectIssueLists(t *testing.T) {
	ctx := context.Background()
	admin, err := Connect(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	writer := fmt.Sprintf("project_writer_%d", time.Now().UnixNano())
	partial := writer + "_partial"
	t.Cleanup(admin.Close)
	for _, role := range []string{writer, partial} {
		if _, err := admin.Exec(ctx, "CREATE ROLE "+quoteIdentifier(role)+" NOLOGIN NOINHERIT"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := admin.Exec(context.Background(), "DROP ROLE "+quoteIdentifier(role)); err != nil {
				t.Error(err)
			}
		})
	}
	db := newIsolatedMigrationDB(t, 298, 297)
	pool, err := Connect(ctx, db.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO tenants(id,name) VALUES ('tenant298','test');
			INSERT INTO projects(id,tenant_id,name,key,source_binding) VALUES ('p','tenant298','test','test','{}');
			INSERT INTO project_analyses(id,tenant_id,project_id,branch,created_at,payload,result)
			VALUES ('a','tenant298','p','main','2026-01-01T00:00:00Z',
				'{"tenant_id":"tenant298","project_id":"p","id":"a","source_ref":"main","created_at":"2026-01-01T00:00:00Z","internal_issues":[{"key":"x","severity":"low"}],"annotations":[{"finding_key":"x"}],"source_manifest":{},"file_changes":[],"snapshot":{},"delta":null,"coverage":null,"duplication":{},"coupling":null,"behavioral_hotspots":null}',
				'{"findings":[{"DedupKey":"x","RuleKey":"r1","kind":"quality","title":"then"}]}');
			INSERT INTO project_issues(id,tenant_id,project_id,issue_key,finding_identity,rule_key,issue_type,title,description,severity,
				finding_kind,status,version,first_seen_analysis_id,last_seen_analysis_id,first_seen_at,last_seen_at,created_at,updated_at)
			VALUES ('old-id','tenant298','p','x','x','','code_smell','now','','high','quality','open',1,'a','a',
				'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z');
            INSERT INTO project_issues(id,tenant_id,project_id,issue_key,finding_identity,rule_key,issue_type,title,description,severity,
                finding_kind,status,version,first_seen_analysis_id,last_seen_analysis_id,first_seen_at,last_seen_at,created_at,updated_at)
            SELECT 'delete-before-backfill',tenant_id,project_id,'y','y',rule_key,issue_type,title,description,severity,
                finding_kind,status,version,first_seen_analysis_id,last_seen_analysis_id,first_seen_at,last_seen_at,created_at,updated_at
            FROM project_issues WHERE id='old-id'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "GRANT "+quoteIdentifier(writer)+" TO "+quoteIdentifier(pool.Config().ConnConfig.User)); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		"GRANT SELECT, INSERT, UPDATE, DELETE ON project_issues TO " + quoteIdentifier(writer),
		"GRANT UPDATE ON project_issues TO " + quoteIdentifier(partial),
		"GRANT SELECT ON project_issues TO PUBLIC",
		"ALTER DEFAULT PRIVILEGES GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO " + quoteIdentifier(partial),
		"ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC",
	} {
		if _, err := db.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	// A stopped migrator has applied the DDL, but new readers must wait for data.
	if err := goose.UpTo(db.db, ".", 299); err != nil {
		t.Fatal(err)
	}
	var allowed bool
	if err := pool.QueryRow(ctx, `SELECT has_table_privilege($1, 'project_issue_counts', 'SELECT, INSERT, UPDATE, DELETE')`, partial).Scan(&allowed); err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("partial writer received counts privileges")
	}
	var publicAllowed bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.oid='project_issue_counts'::regclass AND a.grantee=0)`).Scan(&publicAllowed); err != nil {
		t.Fatal(err)
	}
	if publicAllowed {
		t.Fatal("PUBLIC retains counts privileges")
	}
	if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+quoteIdentifier(writer)); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE project_issues SET title=title WHERE id='old-id'`)
		if err == nil && tag.RowsAffected() != 1 {
			return fmt.Errorf("runtime updated %d issues", tag.RowsAffected())
		}
		return err
	}); err != nil {
		t.Fatalf("old runtime writer after migration: %v", err)
	}
	if err := CheckMigrationsReady(ctx, pool); err == nil {
		t.Fatal("partially backfilled migration was ready")
	}
	// Deleting an uncounted pre-upgrade row must not decrement the new aggregate.
	if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM project_issues WHERE id='delete-before-backfill'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db.dsn); err != nil {
		t.Fatal(err)
	}
	if err := CheckMigrationsReady(ctx, pool); err != nil {
		t.Fatalf("completed backfill was not ready: %v", err)
	}
	for _, table := range []string{"project_issue_counts", "project_branch_issues"} {
		requireMigrationRLS(t, db.db, table)
		requireMigrationPolicies(t, db.db, table, table+"_tenant_isolation")
	}
	requireMigrationIndexes(t, db.db, "project_analyses_pending_summary", "project_issues_pending_counts", "project_branch_issues_page")
	var payloadHas, summaryHas, summaryKept bool
	const strippedKeys = `ARRAY['internal_issues','annotations','source_manifest','file_changes','snapshot','delta','coverage','duplication','coupling','behavioral_hotspots']`
	if err := requireTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT payload ?& `+strippedKeys+`,
			list_summary ?| `+strippedKeys+`,
			list_summary ? 'source_ref' AND list_summary ? 'created_at' AND list_summary ? 'id'
			FROM project_analyses WHERE tenant_id=$1 AND id='a'`, "tenant298").Scan(&payloadHas, &summaryHas, &summaryKept)
	}); err != nil || !payloadHas || summaryHas || !summaryKept {
		t.Fatalf("payload retained fields=%t summary retained stripped fields=%t summary kept core fields=%t err=%v", payloadHas, summaryHas, summaryKept, err)
	}
	store := NewProjectAnalysisStore(pool)
	a, err := store.Latest(ctx, "tenant298", "p", "main")
	if err != nil {
		t.Fatal(err)
	}
	counts, err := store.CountIssuesByType(ctx, "tenant298", map[shared.ID]projectanalysis.Analysis{"p": a})
	if err != nil || counts["p"][rule.TypeCodeSmell] != 1 {
		t.Fatalf("backfilled counts = %v, %v", counts, err)
	}
	if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		var indexed bool
		var ruleKeys []string
		if err := tx.QueryRow(ctx, `SELECT branch_indexed, branch_rule_keys FROM project_analyses WHERE id='a'`).Scan(&indexed, &ruleKeys); err != nil {
			return err
		}
		if indexed || len(ruleKeys) != 0 {
			t.Errorf("migration eagerly indexed analysis indexed=%t rule_keys=%v", indexed, ruleKeys)
		}

		// Simulate a pre-upgrade writer between migration and rollout.
		_, err := tx.Exec(ctx, `INSERT INTO project_analyses(id,tenant_id,project_id,branch,created_at,payload,result)
			SELECT 'b',tenant_id,project_id,'other',created_at,payload || '{"id":"b","source_ref":"other"}',result
			FROM project_analyses WHERE id='a'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	page, err := store.ListBranchIssues(ctx, "tenant298", "p", "main", issue.ListFilter{}, nil)
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != "old-id" || page.Items[0].Title != "then" {
		t.Fatalf("backfilled page = %+v, %v", page, err)
	}
	other, err := store.ListBranchIssues(ctx, "tenant298", "p", "other", issue.ListFilter{}, nil)
	if err != nil || len(other.Items) != 1 || other.Items[0].LastSeenAnalysisID != "b" {
		t.Fatalf("rolling upgrade page = %+v, %v", other, err)
	}
	for _, table := range []string{"project_issue_counts", "project_branch_issues"} {
		var visible int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("unscoped %s rows = %d, %v", table, visible, err)
		}
	}
	// Triage-only updates leave the type bucket unchanged and do not touch project_issue_counts.
	if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		var before, after int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(n_tup_ins+n_tup_upd+n_tup_del,0) FROM pg_stat_xact_user_tables WHERE relid='project_issue_counts'::regclass`).Scan(&before); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE project_issues SET status='accepted', version=2, updated_at='2026-01-02T00:00:00Z' WHERE id='old-id'`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE(n_tup_ins+n_tup_upd+n_tup_del,0) FROM pg_stat_xact_user_tables WHERE relid='project_issue_counts'::regclass`).Scan(&after); err != nil {
			return err
		}
		if after != before {
			t.Errorf("triage-only update wrote %d project_issue_counts tuples, want 0", after-before)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	counts, err = store.CountIssuesByType(ctx, "tenant298", map[shared.ID]projectanalysis.Analysis{"p": a})
	if err != nil || counts["p"][rule.TypeCodeSmell] != 1 {
		t.Fatalf("counts after triage = %v, %v", counts, err)
	}
	for _, tc := range []struct {
		sql   string
		check func(projectanalysis.Analysis) error
	}{
		{"UPDATE project_issues SET issue_type='bug' WHERE id='old-id'", func(scan projectanalysis.Analysis) error {
			got, err := store.CountIssuesByType(ctx, "tenant298", map[shared.ID]projectanalysis.Analysis{"p": scan})
			if err != nil || got["p"][rule.TypeCodeSmell] != 0 || got["p"][rule.TypeBug] != 1 {
				t.Fatalf("counts after type change = %v, %v", got, err)
			}
			return nil
		}},
		{"UPDATE project_issues SET last_seen_analysis_id='b' WHERE id='old-id'", func(scan projectanalysis.Analysis) error {
			got, err := store.CountIssuesByType(ctx, "tenant298", map[shared.ID]projectanalysis.Analysis{"p": scan})
			if err != nil || got["p"][rule.TypeBug] != 0 {
				t.Fatalf("counts for moved-away analysis = %v, %v", got, err)
			}
			moved := scan
			moved.ID = "b"
			got, err = store.CountIssuesByType(ctx, "tenant298", map[shared.ID]projectanalysis.Analysis{"p": moved})
			if err != nil || got["p"][rule.TypeBug] != 1 {
				t.Fatalf("counts for new analysis = %v, %v", got, err)
			}
			return nil
		}},
		{"DELETE FROM project_issues WHERE id='old-id'", func(scan projectanalysis.Analysis) error {
			got, err := store.CountIssuesByType(ctx, "tenant298", map[shared.ID]projectanalysis.Analysis{"p": scan})
			if err != nil || got["p"][rule.TypeBug] != 0 {
				t.Fatalf("counts after delete = %v, %v", got, err)
			}
			return nil
		}},
	} {
		if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, tc.sql)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := tc.check(a); err != nil {
			t.Fatal(err)
		}
	}
	var countRows, branchRows int
	if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM project_issue_counts`).Scan(&countRows); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM project_branch_issues WHERE analysis_id='b'`).Scan(&branchRows)
	}); err != nil || countRows != 0 || branchRows != 1 {
		t.Fatalf("tenant rows: counts=%d branch=%d err=%v", countRows, branchRows, err)
	}
	if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM project_analyses WHERE id='b'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := WithTenant(ctx, pool, "tenant298", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM project_branch_issues WHERE analysis_id='b'`).Scan(&branchRows)
	}); err != nil || branchRows != 0 {
		t.Fatalf("branch rows after analysis delete = %d, err=%v", branchRows, err)
	}

	if err := goose.DownTo(db.db, ".", 297); err != nil {
		t.Fatalf("roll back 0298: %v", err)
	}
	for _, table := range []string{"project_issue_counts", "project_branch_issues"} {
		requireMigrationTable(t, db.db, table, false)
	}
	var columns int
	if err := db.db.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema='public' AND table_name='project_analyses' AND column_name IN ('list_summary','branch_indexed','branch_rule_keys')`).Scan(&columns); err != nil || columns != 0 {
		t.Fatalf("project_analyses columns after rollback = %d, err=%v", columns, err)
	}
}
