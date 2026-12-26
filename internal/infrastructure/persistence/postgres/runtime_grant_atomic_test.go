package postgres

import (
	"context"
	"testing"
)

func TestRuntimeGrantRollsBackWhenLaterGrantFails(t *testing.T) {
	f := newIdentityFixture(t)
	ctx := context.Background()
	role := f.runtime.Config().ConnConfig.User
	if _, err := f.admin.Exec(ctx, `REVOKE INSERT ON engagements FROM `+quoteIdentifier(role)); err != nil {
		t.Fatal(err)
	}
	// An installed webhook registry triggers a later grant for this missing function.
	if _, err := f.admin.Exec(ctx, `ALTER FUNCTION synapse_rotate_github_inbound_webhook(TEXT,TEXT,TEXT,INT,TEXT,TIMESTAMPTZ) RENAME TO missing_webhook_rotation`); err != nil {
		t.Fatal(err)
	}
	if err := GrantRuntimePrivileges(ctx, f.admin.Config().ConnString(), f.runtime.Config().ConnString()); err == nil {
		t.Fatal("grant succeeded with a missing function")
	}
	for _, table := range []string{"engagements", "correlation_pending_detections"} {
		var allowed bool
		if err := f.admin.QueryRow(ctx, `SELECT has_table_privilege($1, $2, 'INSERT')`, role, table).Scan(&allowed); err != nil {
			t.Fatal(err)
		}
		if allowed {
			t.Errorf("failed grant left INSERT privilege on %s", table)
		}
	}
}

func TestRuntimeGrantExcludesBackfillProgress(t *testing.T) {
	f := newIdentityFixture(t)
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `CREATE TABLE correlation_pending_backfill_progress (id integer)`); err != nil {
		t.Fatal(err)
	}
	if err := GrantRuntimePrivileges(ctx, f.admin.Config().ConnString(), f.runtime.Config().ConnString()); err != nil {
		t.Fatal(err)
	}
	var allowed bool
	if err := f.admin.QueryRow(ctx, `SELECT has_table_privilege($1, 'correlation_pending_backfill_progress', 'SELECT')`, f.runtime.Config().ConnConfig.User).Scan(&allowed); err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("runtime role can read migration backfill progress")
	}
}

func TestRuntimeCannotChangeProjectListReadiness(t *testing.T) {
	f := newIdentityFixture(t)
	ctx := context.Background()
	if err := GrantRuntimePrivileges(ctx, f.admin.Config().ConnString(), f.runtime.Config().ConnString()); err != nil {
		t.Fatal(err)
	}
	role := f.runtime.Config().ConnConfig.User
	for _, operation := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
		var allowed bool
		if err := f.admin.QueryRow(ctx, `SELECT has_table_privilege($1, 'project_list_backfill', $2)`, role, operation).Scan(&allowed); err != nil {
			t.Fatal(err)
		}
		if allowed {
			t.Errorf("runtime role may %s project_list_backfill", operation)
		}
	}
	var ready bool
	if err := f.runtime.QueryRow(ctx, `SELECT ready FROM project_list_backfill WHERE singleton`).Scan(&ready); err != nil {
		t.Fatal(err)
	}
	if _, err := f.runtime.Exec(ctx, `UPDATE project_list_backfill SET ready=true`); err == nil {
		t.Fatal("runtime role changed backfill readiness")
	}
}
