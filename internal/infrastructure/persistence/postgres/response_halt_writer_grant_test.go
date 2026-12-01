package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/testutil/pgtestdb"
)

// TestResponseHaltWriterGrantFollowsTheHaltDSN provisions the three roles the deployment guide
// describes (a non-superuser owner holding CREATEROLE and ADMIN OPTION on the runtime and halt-writer
// roles, a runtime role, a halt-writer role) in a database of its own, then drives the kill switch's
// halt-writer repository as the halt role. synapse-api always opens the halt-writer pool, so the
// migrator must grant that role whenever it is given the DSN, whatever the response execution
// setting. A grant that names only the runtime role leaves the kill switch failing with 42501.
func TestResponseHaltWriterGrantFollowsTheHaltDSN(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the halt-writer grant PostgreSQL test")
	}
	ctx := context.Background()
	super, err := pgx.Connect(ctx, pgtestdb.MaintenanceDSN(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("haltgrant_%d_%s", time.Now().UnixNano(), identityRandomHex(t, 4))
	owner, runtime, halt := name+"_owner", name+"_runtime", name+"_halt"
	password := identityRandomHex(t, 16)
	quote := func(v string) string { return pgx.Identifier{v}.Sanitize() }
	created := []string{}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := super.Exec(cleanup, `DROP DATABASE IF EXISTS `+quote(name)+` WITH (FORCE)`); err != nil {
			t.Error(err)
		}
		for i := len(created) - 1; i >= 0; i-- {
			if _, err := super.Exec(cleanup, `DROP ROLE IF EXISTS `+quote(created[i])); err != nil {
				t.Error(err)
			}
		}
		_ = super.Close(cleanup)
	})
	for _, role := range []string{runtime, halt, owner} {
		if _, err := super.Exec(ctx, `CREATE ROLE `+quote(role)+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE`); err != nil {
			t.Fatal(err)
		}
		created = append(created, role)
	}
	for _, statement := range []string{
		`ALTER ROLE ` + quote(owner) + ` CREATEROLE`,
		`GRANT ` + quote(runtime) + ` TO ` + quote(owner) + ` WITH ADMIN OPTION`,
		`GRANT ` + quote(halt) + ` TO ` + quote(owner) + ` WITH ADMIN OPTION`,
		`CREATE DATABASE ` + quote(name) + ` OWNER ` + quote(owner),
	} {
		if _, err := super.Exec(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	base, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	base.Path, base.RawPath = "/"+name, ""
	roleDSN := func(role string) string {
		u := *base
		u.User = url.UserPassword(role, password)
		return u.String()
	}
	ownerDSN, runtimeDSN, haltDSN := roleDSN(owner), roleDSN(runtime), roleDSN(halt)
	if err := Migrate(ctx, ownerDSN); err != nil {
		t.Fatalf("migrate as owner: %v", err)
	}
	ownerPool, err := Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ownerPool.Close)
	tenant := shared.ID("haltgrant-tenant")
	if _, err := ownerPool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	haltPool, err := ConnectPool(ctx, haltDSN, PoolConfig{MaxConns: 2})
	if err != nil {
		t.Fatalf("connect halt writer: %v", err)
	}
	t.Cleanup(haltPool.Close)
	writer := NewResponseHaltWriterRepository(haltPool)
	tenantCtx := shared.WithTenant(ctx, tenant)
	isDenied := func(err error) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == "42501"
	}

	// The grant the chart's migration Job ran with responseExecution.enabled=false: runtime DSN only.
	if err := GrantRuntimePrivileges(ctx, ownerDSN, runtimeDSN); err != nil {
		t.Fatalf("grant runtime only: %v", err)
	}
	if _, err := writer.CurrentHaltGeneration(tenantCtx); !isDenied(err) {
		t.Fatalf("an ungranted halt role must be refused with 42501, got %v", err)
	}
	t.Logf("runtime-only grant, CurrentHaltGeneration as halt role: %v", func() error { _, err := writer.CurrentHaltGeneration(tenantCtx); return err }())

	// The grant every migrator handed the halt DSN now runs.
	if err := GrantRuntimePrivileges(ctx, ownerDSN, runtimeDSN, haltDSN); err != nil {
		t.Fatalf("grant runtime and halt writer: %v", err)
	}
	current, err := writer.CurrentHaltGeneration(tenantCtx)
	if err != nil {
		t.Fatalf("granted halt role reads its generation: %v", err)
	}
	intent := responseAuditIntent("haltgrant:1", "response.halt_intent", tenant.String(), time.Now().UTC().Truncate(time.Microsecond))
	generation, _, dispatch, err := writer.AdvanceHaltGenerationWithAudit(tenantCtx, current, intent)
	if err != nil {
		t.Fatalf("granted halt role advances the halt generation: %v", err)
	}
	if generation != current+1 || dispatch.Generation != generation {
		t.Fatalf("generation=%d dispatch=%d, want %d", generation, dispatch.Generation, current+1)
	}

	// One identity for both roles would grant runtime DML and then revoke all of it again under the
	// halt-writer branch. The grant must refuse that before it touches a privilege.
	for label, shared := range map[string]string{"runtime": runtimeDSN, "owner": ownerDSN} {
		err := GrantRuntimePrivileges(ctx, ownerDSN, runtimeDSN, shared)
		if err == nil || !strings.Contains(err.Error(), "halt-writer") {
			t.Fatalf("halt-writer DSN sharing the %s user must be refused, got %v", label, err)
		}
	}
	var canInsert bool
	if err := ownerPool.QueryRow(ctx, `SELECT has_table_privilege($1, 'engagements', 'INSERT')`, runtime).Scan(&canInsert); err != nil {
		t.Fatal(err)
	}
	if !canInsert {
		t.Fatal("a refused grant stripped the runtime role's DML")
	}
}
