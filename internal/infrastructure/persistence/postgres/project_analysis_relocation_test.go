package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestProjectSourceRelocationListsLocalCapturesAndSwitchesUnderCAS (#1559 section 3): the backfill sees
// exactly the tenant's analyses whose head or base source sits in the local backend, and the backend
// switch commits with its audit entry only while the analysis is still what was copied.
func TestProjectSourceRelocationListsLocalCapturesAndSwitchesUnderCAS(t *testing.T) {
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
	tenantID, otherTenant := shared.ID("tenant-relocate-"+run), shared.ID("tenant-relocate-other-"+run)
	projectID, otherProject := shared.ID("project-relocate-"+run), shared.ID("project-relocate-other-"+run)
	for _, row := range []struct{ tenant, project shared.ID }{{tenantID, projectID}, {otherTenant, otherProject}} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'source-relocation-test')`, row.tenant.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO projects (id, tenant_id, name, key, source_binding) VALUES ($1,$2,'source-relocation-test',$3,'{}'::jsonb)`, row.project.String(), row.tenant.String(), "relocate-"+uuid.NewString()); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		cleanup := context.Background()
		for _, statement := range []string{`DELETE FROM project_analyses WHERE tenant_id IN ($1,$2)`, `DELETE FROM projects WHERE tenant_id IN ($1,$2)`, `DELETE FROM tenants WHERE id IN ($1,$2)`} {
			if _, err := pool.Exec(cleanup, statement, tenantID.String(), otherTenant.String()); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})

	files := []projectanalysis.SourceFile{{Path: "main.go", Available: true, Digest: "ab", Bytes: 2}}
	available := projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}}
	withDigest := func(manifest projectanalysis.SourceManifest) projectanalysis.SourceManifest {
		manifest.SetArtifactDigest()
		return manifest
	}
	id := func(name string) string { return name + "-" + run }
	insertRaw := func(tenant, project shared.ID, name string, payload []byte) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO project_analyses (id, tenant_id, project_id, created_at, payload) VALUES ($1,$2,$3,$4,$5)`, id(name), tenant.String(), project.String(), time.Unix(1, 0).UTC(), payload); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(tenant, project shared.ID, name string, mutate func(*projectanalysis.Analysis)) {
		t.Helper()
		analysis := projectanalysis.Analysis{ID: id(name), TenantID: tenant.String(), ProjectID: project.String(), CreatedAt: time.Unix(1, 0).UTC()}
		mutate(&analysis)
		payload, err := json.Marshal(analysis)
		if err != nil {
			t.Fatal(err)
		}
		insertRaw(tenant, project, name, payload)
	}
	insert(tenantID, projectID, "a-head", func(a *projectanalysis.Analysis) {
		a.SourceManifest, a.Capabilities = withDigest(projectanalysis.SourceManifest{Files: files}), available
		a.Comparison.BaseManifest = projectanalysis.SourceManifest{Files: files}
	})
	insert(tenantID, projectID, "b-unavailable", func(a *projectanalysis.Analysis) {
		// Source unavailable: nothing reads its head or base, so there is nothing to move.
		a.SourceManifest = withDigest(projectanalysis.SourceManifest{})
		a.Comparison.BaseManifest = projectanalysis.SourceManifest{Files: files}
	})
	insert(tenantID, projectID, "c-object", func(a *projectanalysis.Analysis) {
		a.SourceManifest, a.SourceBackend, a.Capabilities = withDigest(projectanalysis.SourceManifest{Files: files}), projectanalysis.SourceBackendObject, available
	})
	insert(tenantID, projectID, "d-none", func(*projectanalysis.Analysis) {})
	insert(tenantID, projectID, "e-truncated", func(a *projectanalysis.Analysis) {
		a.SourceManifest, a.SourceBackend, a.Capabilities = projectanalysis.SourceManifest{Truncated: true}, projectanalysis.SourceBackendLocal, available
	})
	insertRaw(tenantID, projectID, "f-undecodable", []byte(`{"id":"`+id("f-undecodable")+`","capabilities":{"source":{"available":true}},"source_manifest":{"digest":"sha256:x","files":"not-a-list"}}`))
	insert(otherTenant, otherProject, "g-other-tenant", func(a *projectanalysis.Analysis) {
		a.SourceManifest, a.Capabilities = withDigest(projectanalysis.SourceManifest{Files: files}), available
	})
	// A field this binary does not know, as a newer API may write before the backfill binary is upgraded.
	var head map[string]any
	if err := pool.QueryRow(ctx, `SELECT payload FROM project_analyses WHERE id=$1`, id("a-head")).Scan(&head); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE project_analyses SET payload = payload || '{"future_field":{"kept":true}}'::jsonb WHERE id=$1`, id("a-head")); err != nil {
		t.Fatal(err)
	}

	store := NewProjectAnalysisStore(pool)
	var candidates []projectanalysis.Analysis
	pages, cursor := 0, ""
	for {
		page, err := store.ListSourceRelocationCandidates(ctx, tenantID, cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		candidates = append(candidates, page.Candidates...)
		if page.Scanned < 2 {
			break
		}
		cursor = page.LastScanned
	}
	got := []string{}
	for _, candidate := range candidates {
		got = append(got, candidate.ID)
	}
	if len(got) != 3 || got[0] != id("a-head") || got[1] != id("e-truncated") || got[2] != id("f-undecodable") || pages != 4 {
		t.Fatalf("candidates = %v over %d pages", got, pages)
	}
	if candidates[2].ProjectID != "" || candidates[0].ProjectID != projectID.String() || len(candidates[0].Comparison.BaseManifest.Files) != 1 {
		t.Fatalf("projection: undecodable=%+v head base=%+v", candidates[2], candidates[0].Comparison.BaseManifest)
	}

	headAnalysis := candidates[0]
	expect := ports.ExpectRelocation(headAnalysis, projectanalysis.SourceBackendObject)
	audit := ports.AuditEntry{Actor: "operator", Action: ports.ProjectSourceRelocateAuditAction, Target: headAnalysis.ID, At: time.Now().UTC()}
	if err := store.RelocateSource(ctx, otherTenant, projectID, headAnalysis.ID, expect, audit); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("relocation from another tenant = %v, want not found", err)
	}
	for name, stale := range map[string]func(*ports.SourceRelocationExpectation){
		"head": func(e *ports.SourceRelocationExpectation) { e.HeadDigest = "sha256:stale" },
		"base": func(e *ports.SourceRelocationExpectation) { e.BaseDigest = "sha256:stale" },
	} {
		changed := expect
		stale(&changed)
		if err := store.RelocateSource(ctx, tenantID, projectID, headAnalysis.ID, changed, audit); !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("relocation with a stale %s digest = %v, want conflict", name, err)
		}
	}
	if err := store.RelocateSource(ctx, tenantID, projectID, headAnalysis.ID, expect, audit); err != nil {
		t.Fatal(err)
	}
	if err := store.RelocateSource(ctx, tenantID, projectID, headAnalysis.ID, expect, audit); !errors.Is(err, ports.ErrSourceAlreadyRelocated) {
		t.Fatalf("second relocation = %v, want already relocated", err)
	}
	var after map[string]any
	if err := pool.QueryRow(ctx, `SELECT payload FROM project_analyses WHERE id=$1`, headAnalysis.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after["source_backend"] != projectanalysis.SourceBackendObject || after["future_field"] == nil {
		t.Fatalf("relocated payload: backend=%v future_field=%v", after["source_backend"], after["future_field"])
	}
	delete(after, "source_backend")
	delete(after, "future_field")
	delete(head, "source_backend")
	beforeJSON, _ := json.Marshal(head)
	afterJSON, _ := json.Marshal(after)
	if string(beforeJSON) != string(afterJSON) {
		t.Fatalf("relocation changed more than source_backend:\nbefore %s\nafter  %s", beforeJSON, afterJSON)
	}
	var audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2`, ports.ProjectSourceRelocateAuditAction, headAnalysis.ID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("relocation audits = %d, want exactly one for the switch that committed", audits)
	}
	if page, err := store.ListSourceRelocationCandidates(ctx, tenantID, "", 10); err != nil || len(page.Candidates) != 2 || page.Candidates[0].ID != id("e-truncated") {
		t.Fatalf("candidates after the switch = %+v, %v", page, err)
	}
	if err := store.RelocateSource(ctx, tenantID, projectID, headAnalysis.ID, ports.SourceRelocationExpectation{FromBackend: "local", ToBackend: "local"}, audit); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("relocation to the same backend = %v", err)
	}
}
