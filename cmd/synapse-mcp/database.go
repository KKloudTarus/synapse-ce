package main

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
)

// openPostgres connects the pool the MCP catalog reads through. requireCurrentMigrations is set when
// auto-migration is off, so a schema behind the binary fails startup. The role check runs last:
// the finding and evidence reads filter by engagement and rely on row level security for the
// tenant boundary, so a SUPERUSER, BYPASSRLS, or table-owning role must not serve them (#2058).
func openPostgres(ctx context.Context, dsn string, requireCurrentMigrations bool) (*pgxpool.Pool, error) {
	pool, err := postgres.Connect(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("db connect failed: %w", err)
	}
	if requireCurrentMigrations {
		if err := postgres.CheckMigrationsReady(ctx, pool); err != nil {
			pool.Close()
			return nil, fmt.Errorf("database migrations are not current: %w", err)
		}
	}
	if err := postgres.CheckRLSRuntimeRole(ctx, pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("the mcp DB role cannot enforce row level security: %w", err)
	}
	return pool, nil
}
