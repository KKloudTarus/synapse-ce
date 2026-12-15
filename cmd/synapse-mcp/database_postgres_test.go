package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
)

const rolePassword = "mcp-role-password"

// adminPool migrates the test database and returns a pool on the administrative DSN, which
// creates the throwaway login roles below.
func adminPool(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := postgres.MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool, dsn
}

// loginRole creates a login role with the given attributes and the grants a runtime role needs,
// and returns the test DSN rewritten to log in as it.
func loginRole(t *testing.T, admin *pgxpool.Pool, dsn, prefix, attributes string) string {
	t.Helper()
	ctx := context.Background()
	role := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
	for _, stmt := range []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD '" + rolePassword + "' " + attributes,
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO " + role,
		"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO " + role,
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("role setup %q: %v", stmt, err)
		}
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = admin.Exec(bg, "DROP OWNED BY "+role)
		_, _ = admin.Exec(bg, "DROP ROLE IF EXISTS "+role)
	})
	u, err := url.Parse(dsn)
	if err != nil || !strings.HasPrefix(u.Scheme, "postgres") {
		t.Fatalf("SYNAPSE_TEST_DB_DSN must be a postgres:// URL for this test: %v", err)
	}
	u.User = url.UserPassword(role, rolePassword)
	return u.String()
}

// TestOpenPostgresRefusesRolesThatBypassRLS pins #2058: synapse-mcp reads findings and evidence by
// engagement and relies on row level security for the tenant boundary, so startup must refuse a
// role that row level security does not apply to.
func TestOpenPostgresRefusesRolesThatBypassRLS(t *testing.T) {
	admin, dsn := adminPool(t)
	cases := []struct {
		name       string
		attributes string
		refusal    string
	}{
		{name: "superuser", attributes: "SUPERUSER", refusal: "SUPERUSER"},
		{name: "bypassrls", attributes: "NOSUPERUSER BYPASSRLS", refusal: "BYPASSRLS"},
		{name: "rls-bound", attributes: "NOSUPERUSER NOBYPASSRLS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			roleDSN := loginRole(t, admin, dsn, "mcp_role_"+strings.ReplaceAll(tc.name, "-", "_"), tc.attributes)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			pool, err := openPostgres(ctx, roleDSN, true)
			if tc.refusal == "" {
				if err != nil {
					t.Fatalf("a NOSUPERUSER NOBYPASSRLS role must be accepted: %v", err)
				}
				pool.Close()
				return
			}
			if err == nil {
				pool.Close()
				t.Fatalf("a %s role must be refused at startup", tc.attributes)
			}
			if pool != nil {
				t.Fatal("a refused role must not return a pool")
			}
			msg := err.Error()
			if !strings.Contains(msg, "row level security") || !strings.Contains(msg, tc.refusal) {
				t.Fatalf("refusal must name row level security and %s: %v", tc.refusal, err)
			}
			if strings.Contains(msg, rolePassword) {
				t.Fatalf("refusal must not echo the DSN password: %v", err)
			}
		})
	}
}
