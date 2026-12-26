package postgres

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// globalChainFixture holds an isolated database with two writers: the admin pool, which bypasses
// audit_log row-level security and so appends to the global (hash_version = 1) chain, and a
// NOSUPERUSER NOBYPASSRLS runtime pool, which appends to per-tenant (hash_version = 2) chains.
type globalChainFixture struct {
	admin   *pgxpool.Pool
	runtime *pgxpool.Pool
	tenants []shared.ID
}

func newGlobalChainFixture(t *testing.T, tenantCount int) globalChainFixture {
	t.Helper()
	admin, dsn := freshAuditChainPool(t)
	ctx := context.Background()
	var rlsEnforced bool
	if err := admin.QueryRow(ctx, `SELECT row_security_active('audit_log'::regclass)`).Scan(&rlsEnforced); err != nil {
		t.Fatalf("inspect audit RLS on the admin pool: %v", err)
	}
	if rlsEnforced {
		t.Fatal("the admin pool must bypass audit_log RLS to append to the global chain")
	}
	role := uniqueProbeRole(t, dsn, "audit_head")
	runtime, err := runtimeAUPPool(ctx, admin, dsn, role)
	if err != nil {
		t.Fatalf("runtime role setup: %v", err)
	}
	t.Cleanup(runtime.Close)
	fixture := globalChainFixture{admin: admin, runtime: runtime}
	for i := 0; i < tenantCount; i++ {
		tenant := shared.ID(fmt.Sprintf("audit-head-%d-%s", i, randHex(t)))
		if _, err := admin.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant.String()); err != nil {
			t.Fatalf("seed tenant %s: %v", tenant, err)
		}
		fixture.tenants = append(fixture.tenants, tenant)
	}
	return fixture
}

func (f globalChainFixture) tenantAppend(t *testing.T, tenant shared.ID, action string, at time.Time) {
	t.Helper()
	entry := ports.AuditEntry{Actor: "system", Action: action, Target: tenant.String(), At: at}
	if err := NewAuditLog(f.runtime).Record(shared.WithTenant(context.Background(), tenant), entry); err != nil {
		t.Fatalf("tenant append %s for %s: %v", action, tenant, err)
	}
}

func (f globalChainFixture) globalAppend(t *testing.T, action string, at time.Time) {
	t.Helper()
	entry := ports.AuditEntry{Actor: "system", Action: action, Target: "global", At: at}
	if err := NewAuditLog(f.admin).Record(context.Background(), entry); err != nil {
		t.Fatalf("global append %s: %v", action, err)
	}
}

// globalKeyedAppend goes through appendGlobalAuditIdempotent: a tenant context on a connection that
// bypasses RLS keeps the idempotency key scoped to the tenant while the row joins the global chain.
func (f globalChainFixture) globalKeyedAppend(t *testing.T, tenant shared.ID, action, key string, at time.Time) {
	t.Helper()
	entry := ports.AuditEntry{
		Actor: "system", Action: action, Target: tenant.String(),
		Metadata: map[string]string{"idempotency_key": key}, At: at,
	}
	if err := NewAuditLog(f.admin).RecordOnce(shared.WithTenant(context.Background(), tenant), entry); err != nil {
		t.Fatalf("global keyed append %s: %v", action, err)
	}
}

type auditChainRow struct {
	id       int64
	version  int
	tenant   string
	action   string
	hash     string
	previous string
}

func (f globalChainFixture) rows(t *testing.T) []auditChainRow {
	t.Helper()
	rows, err := f.admin.Query(context.Background(),
		`SELECT id, hash_version, tenant_id, action, COALESCE(hash, ''), COALESCE(previous_hash, '')
		   FROM audit_log ORDER BY id ASC`)
	if err != nil {
		t.Fatalf("read audit rows: %v", err)
	}
	defer rows.Close()
	var out []auditChainRow
	for rows.Next() {
		var row auditChainRow
		if err := rows.Scan(&row.id, &row.version, &row.tenant, &row.action, &row.hash, &row.previous); err != nil {
			t.Fatalf("scan audit row: %v", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("audit rows: %v", err)
	}
	return out
}

// assertChainsLink checks every row's previous hash against the row before it in the same chain,
// the global chain (hash_version 1) and each tenant chain (hash_version 2) on their own.
func assertChainsLink(t *testing.T, rows []auditChainRow) {
	t.Helper()
	heads := map[string]string{}
	for _, row := range rows {
		chain := "global"
		if row.version == 2 {
			chain = "tenant " + row.tenant
		}
		if row.previous != heads[chain] {
			t.Fatalf("row %d (%s, %s) previous_hash=%q, want the %s head %q", row.id, row.action, chain, row.previous, chain, heads[chain])
		}
		heads[chain] = row.hash
	}
}

func (f globalChainFixture) assertVerified(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	report, err := NewAuditLog(f.admin).VerifyGlobal(ctx)
	if err != nil || !report.Intact {
		t.Fatalf("VerifyGlobal report=%+v err=%v, want intact", report, err)
	}
	for _, tenant := range f.tenants {
		report, err := NewAuditLog(f.runtime).Verify(shared.WithTenant(ctx, tenant))
		if err != nil || !report.Intact || report.Error != "" {
			t.Fatalf("tenant %s Verify report=%+v err=%v, want intact", tenant, report, err)
		}
	}
	assertChainsLink(t, f.rows(t))
}

// A global row written after newer tenant rows must link to the newest global row, never to a
// tenant row, for keyed and unkeyed entries alike.
func TestGlobalAuditAppendLinksToTheGlobalChainHead(t *testing.T) {
	f := newGlobalChainFixture(t, 2)
	base := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	tenantA, tenantB := f.tenants[0], f.tenants[1]

	f.globalAppend(t, "global.first", base)
	f.tenantAppend(t, tenantA, "tenant.a.1", base.Add(1*time.Second))
	f.tenantAppend(t, tenantB, "tenant.b.1", base.Add(2*time.Second))
	f.globalAppend(t, "global.unkeyed.after.tenant", base.Add(3*time.Second))
	f.tenantAppend(t, tenantA, "tenant.a.2", base.Add(4*time.Second))
	f.globalKeyedAppend(t, tenantB, "global.keyed.after.tenant", "keyed-"+randHex(t), base.Add(5*time.Second))
	f.tenantAppend(t, tenantB, "tenant.b.2", base.Add(6*time.Second))

	rows := f.rows(t)
	byAction := map[string]auditChainRow{}
	for _, row := range rows {
		byAction[row.action] = row
	}
	first, unkeyed, keyed := byAction["global.first"], byAction["global.unkeyed.after.tenant"], byAction["global.keyed.after.tenant"]
	if first.version != 1 || unkeyed.version != 1 || keyed.version != 1 {
		t.Fatalf("global rows hash_version = %d/%d/%d, want 1/1/1", first.version, unkeyed.version, keyed.version)
	}
	if unkeyed.previous != first.hash {
		t.Fatalf("unkeyed global row links to %q, want the previous global row %q (newest tenant row is %q)",
			unkeyed.previous, first.hash, byAction["tenant.b.1"].hash)
	}
	if keyed.previous != unkeyed.hash {
		t.Fatalf("keyed global row links to %q, want the previous global row %q (newest tenant row is %q)",
			keyed.previous, unkeyed.hash, byAction["tenant.a.2"].hash)
	}
	f.assertVerified(t)
}

// In a database that holds only tenant rows, the first global row starts a new chain.
func TestFirstGlobalAuditRowAfterTenantRowsStartsANewChain(t *testing.T) {
	for _, keyed := range []bool{false, true} {
		t.Run(fmt.Sprintf("keyed=%t", keyed), func(t *testing.T) {
			f := newGlobalChainFixture(t, 1)
			base := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
			tenant := f.tenants[0]
			f.tenantAppend(t, tenant, "tenant.only.1", base)
			f.tenantAppend(t, tenant, "tenant.only.2", base.Add(time.Second))
			if keyed {
				f.globalKeyedAppend(t, tenant, "global.genesis", "genesis-"+randHex(t), base.Add(2*time.Second))
			} else {
				f.globalAppend(t, "global.genesis", base.Add(2*time.Second))
			}
			for _, row := range f.rows(t) {
				if row.action == "global.genesis" && (row.version != 1 || row.previous != "") {
					t.Fatalf("first global row hash_version=%d previous_hash=%q, want 1 and empty", row.version, row.previous)
				}
			}
			f.assertVerified(t)
		})
	}
}

// Concurrent global and tenant appends share one advisory lock; every chain must still verify.
func TestConcurrentGlobalAndTenantAuditAppendsKeepEveryChainIntact(t *testing.T) {
	f := newGlobalChainFixture(t, 2)
	base := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	const perWriter = 12
	var wg sync.WaitGroup
	errs := make(chan error, 4*perWriter)
	run := func(name string, write func(i int) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if err := write(i); err != nil {
					errs <- fmt.Errorf("%s %d: %w", name, i, err)
					return
				}
			}
		}()
	}
	at := func(writer, i int) time.Time { return base.Add(time.Duration(writer*1000+i) * time.Millisecond) }
	adminLog, runtimeLog := NewAuditLog(f.admin), NewAuditLog(f.runtime)
	ctx := context.Background()
	run("global unkeyed", func(i int) error {
		return adminLog.Record(ctx, ports.AuditEntry{Actor: "system", Action: "global.unkeyed", Target: "global", At: at(0, i)})
	})
	run("global keyed", func(i int) error {
		return adminLog.RecordOnce(shared.WithTenant(ctx, f.tenants[0]), ports.AuditEntry{
			Actor: "system", Action: "global.keyed", Target: f.tenants[0].String(),
			Metadata: map[string]string{"idempotency_key": fmt.Sprintf("concurrent-%d", i)}, At: at(1, i),
		})
	})
	for w, tenant := range f.tenants {
		tenant := tenant
		run("tenant "+tenant.String(), func(i int) error {
			return runtimeLog.Record(shared.WithTenant(ctx, tenant), ports.AuditEntry{
				Actor: "system", Action: "tenant.concurrent", Target: tenant.String(), At: at(2+w, i),
			})
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	written := 0
	for _, row := range f.rows(t) {
		switch row.action {
		case "global.unkeyed", "global.keyed", "tenant.concurrent":
			written++
		}
	}
	if written != 4*perWriter {
		t.Fatalf("audit rows written = %d, want %d", written, 4*perWriter)
	}
	f.assertVerified(t)
}
