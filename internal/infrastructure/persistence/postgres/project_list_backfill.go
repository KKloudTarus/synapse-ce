package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Each batch commits independently so an interrupted migration can resume.
func backfillProjectLists(ctx context.Context, dsn string) error {
	pool, err := Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	tenants, err := listTenantIDs(ctx, pool, "project lists")
	if err != nil {
		return err
	}
	for _, tenant := range tenants {
		for _, query := range []string{
			`UPDATE project_analyses SET payload=payload
             WHERE tenant_id=$1 AND ctid IN (SELECT ctid FROM project_analyses WHERE tenant_id=$1 AND list_summary IS NULL LIMIT 500 FOR UPDATE)`,
			`UPDATE project_issues SET counts_indexed=true
             WHERE tenant_id=$1 AND ctid IN (SELECT ctid FROM project_issues WHERE tenant_id=$1 AND NOT counts_indexed LIMIT 500 FOR UPDATE)`,
		} {
			for {
				var changed int64
				err := requireTenant(ctx, pool, tenant, func(tx pgx.Tx) error {
					tag, err := tx.Exec(ctx, query, tenant)
					changed = tag.RowsAffected()
					return err
				})
				if err != nil {
					return fmt.Errorf("backfill project lists: %w", err)
				}
				if changed == 0 {
					break
				}
			}
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE project_list_backfill SET ready=true WHERE singleton`); err != nil {
		return fmt.Errorf("complete project list backfill: %w", err)
	}
	return nil
}
