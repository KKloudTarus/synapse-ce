package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestSourceVerificationAndRetirementUnderRowLevelSecurity (#1559 section 7): under the runtime role the
// policy binds, the object listing returns only the bound tenant's object-backed analyses, a retirement
// commits with a tenant-chained audit row, and another tenant can neither read nor retire the analysis.
// The integration pool connects as the owner, which bypasses RLS, so this drops to a NOSUPERUSER
// NOBYPASSRLS role as the source attachment RLS test does.
func TestSourceVerificationAndRetirementUnderRowLevelSecurity(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	run := uuid.NewString()
	tenantID, otherTenant := shared.ID("tenant-retire-rls-"+run), shared.ID("tenant-retire-rls-other-"+run)
	projectID, otherProject := shared.ID("project-retire-rls-"+run), shared.ID("project-retire-rls-other-"+run)
	for _, row := range []struct{ tenant, project shared.ID }{{tenantID, projectID}, {otherTenant, otherProject}} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'source-retire-rls-test')`, row.tenant.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO projects (id, tenant_id, name, key, source_binding) VALUES ($1,$2,'source-retire-rls-test',$3,'{}'::jsonb)`, row.project.String(), row.tenant.String(), "retire-rls-"+uuid.NewString()); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		c := context.Background()
		// The tenant-chained audit row must go, or a later down-migration test refuses to run; see the
		// attachment RLS test for why the append-only trigger is suspended on one connection.
		if conn, err := pool.Acquire(c); err != nil {
			t.Errorf("acquire cleanup connection: %v", err)
		} else {
			if _, err := conn.Exec(c, `SET session_replication_role = replica`); err != nil {
				t.Errorf("suspend audit append-only trigger: %v", err)
			} else {
				if _, err := conn.Exec(c, `DELETE FROM audit_log WHERE tenant_id IN ($1,$2)`, tenantID.String(), otherTenant.String()); err != nil {
					t.Errorf("clear the tenant-chained audit rows: %v", err)
				}
				if _, err := conn.Exec(c, `SET session_replication_role = origin`); err != nil {
					t.Errorf("restore audit append-only trigger: %v", err)
				}
			}
			conn.Release()
		}
		for _, statement := range []string{`DELETE FROM project_analyses WHERE tenant_id IN ($1,$2)`, `DELETE FROM projects WHERE tenant_id IN ($1,$2)`, `DELETE FROM tenants WHERE id IN ($1,$2)`} {
			if _, err := pool.Exec(c, statement, tenantID.String(), otherTenant.String()); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})

	manifest := projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: "main.go", Available: true, Digest: strings.Repeat("a", 64), Bytes: 2}}}
	manifest.SetArtifactDigest()
	insert := func(tenant, project shared.ID, id, backend string) projectanalysis.Analysis {
		t.Helper()
		analysis := projectanalysis.Analysis{ID: id, TenantID: tenant.String(), ProjectID: project.String(), CreatedAt: time.Unix(1, 0).UTC(),
			SourceManifest: manifest, SourceBackend: backend,
			Capabilities: projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}, Highlighting: projectanalysis.Capability{Available: true}}}
		payload, err := json.Marshal(analysis)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO project_analyses (id, tenant_id, project_id, created_at, payload) VALUES ($1,$2,$3,$4,$5)`, id, tenant.String(), project.String(), analysis.CreatedAt, payload); err != nil {
			t.Fatal(err)
		}
		return analysis
	}
	local := insert(tenantID, projectID, "a-local-"+run, "")
	insert(tenantID, projectID, "b-object-"+run, projectanalysis.SourceBackendObject)
	insert(otherTenant, otherProject, "c-other-object-"+run, projectanalysis.SourceBackendObject)

	const rlsRole = "project_source_retire_rls_role"
	const rlsPassword = "project-source-retire-rls" //nolint:gosec // a throwaway local role for this test
	_, _ = pool.Exec(ctx, `DROP OWNED BY `+rlsRole)
	_, _ = pool.Exec(ctx, `DROP ROLE IF EXISTS `+rlsRole)
	for _, stmt := range []string{
		`CREATE ROLE ` + rlsRole + ` LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '` + rlsPassword + `'`,
		`GRANT USAGE ON SCHEMA public TO ` + rlsRole,
		`GRANT SELECT, UPDATE ON project_analyses TO ` + rlsRole,
		`GRANT SELECT, INSERT ON audit_log TO ` + rlsRole,
		`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ` + rlsRole,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("set up rls role (%s): %v", stmt, err)
		}
	}
	t.Cleanup(func() {
		c := context.Background()
		_, _ = pool.Exec(c, `DROP OWNED BY `+rlsRole)
		_, _ = pool.Exec(c, `DROP ROLE IF EXISTS `+rlsRole)
	})
	restricted, err := Connect(ctx, rewriteDSNCredentials(dsn, rlsRole, rlsPassword))
	if err != nil {
		t.Fatalf("connect as %s: %v", rlsRole, err)
	}
	t.Cleanup(restricted.Close)
	store := NewProjectAnalysisStore(restricted)

	page, err := store.ListSourceObjectAnalyses(ctx, tenantID, "", 10)
	if err != nil || len(page.Candidates) != 1 || page.Candidates[0].ID != "b-object-"+run || page.Scanned != 2 {
		t.Fatalf("object listing = %+v, %v", page, err)
	}
	if page, err := store.ListSourceRelocationCandidates(ctx, tenantID, "", 10); err != nil || len(page.Candidates) != 1 || page.Candidates[0].ID != local.ID {
		t.Fatalf("local listing = %+v, %v", page, err)
	}

	expect := ports.ExpectRetirement(local)
	audit := ports.AuditEntry{Actor: "ops", Action: ports.ProjectSourceRetireLostAuditAction, Target: local.ID, At: time.Now().UTC(), Metadata: map[string]string{"reason": "rls test"}}
	if _, err := store.GetSourceAnalysis(ctx, otherTenant, local.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant read the analysis: %v", err)
	}
	if err := store.RetireLostSource(ctx, otherTenant, local.ID, expect, audit); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant retired the analysis: %v", err)
	}
	if err := store.RetireLostSource(ctx, tenantID, local.ID, expect, audit); err != nil {
		t.Fatalf("retire under RLS: %v", err)
	}
	got, err := store.GetSourceAnalysis(ctx, tenantID, local.ID)
	if err != nil || got.Capabilities.Source != (projectanalysis.Capability{Reason: projectanalysis.UnavailableNotRetained}) || got.SourceManifest.ArtifactDigest() != expect.HeadDigest {
		t.Fatalf("retired analysis = %+v, %v", got, err)
	}
	if page, err := store.ListSourceRelocationCandidates(ctx, tenantID, "", 10); err != nil || len(page.Candidates) != 0 {
		t.Fatalf("the backfill still lists the retired analysis: %+v, %v", page, err)
	}
	var auditTenant string
	var hashVersion int
	if err := pool.QueryRow(ctx, `SELECT tenant_id, hash_version FROM audit_log WHERE tenant_id=$1 AND action=$2 AND target=$3`,
		tenantID.String(), ports.ProjectSourceRetireLostAuditAction, local.ID).Scan(&auditTenant, &hashVersion); err != nil {
		t.Fatalf("read the retirement audit row: %v", err)
	}
	if hashVersion != 2 {
		t.Fatalf("retirement audit hash_version = %d, want the tenant chain", hashVersion)
	}
}
