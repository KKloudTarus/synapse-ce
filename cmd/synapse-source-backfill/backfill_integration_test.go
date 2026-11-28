package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcerelocation"
)

// TestBackfillMovesALocalCaptureEndToEnd: against PostgreSQL and real stores, a local capture is copied
// to the object store, the analysis switches to it, the object copy serves the source without the local
// one, and a second run finds nothing to do.
func TestBackfillMovesALocalCaptureEndToEnd(t *testing.T) {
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
	run := uuid.NewString()
	tenantID, projectID, analysisID := shared.ID("tenant-backfill-"+run), shared.ID("project-backfill-"+run), "analysis-backfill-"+run
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'source-backfill-test')`, tenantID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, tenant_id, name, key, source_binding) VALUES ($1,$2,'source-backfill-test',$3,'{}'::jsonb)`, projectID.String(), tenantID.String(), "backfill-"+run); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup := context.Background()
		for _, statement := range []string{`DELETE FROM project_analyses WHERE tenant_id=$1`, `DELETE FROM projects WHERE tenant_id=$1`, `DELETE FROM tenants WHERE id=$1`} {
			if _, err := pool.Exec(cleanup, statement, tenantID.String()); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})

	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	local := sourceartifact.New(t.TempDir(), 0, 0, 0)
	capture, err := local.Capture(ctx, tenantID, projectID, analysisID, tree)
	if err != nil {
		t.Fatal(err)
	}
	base, err := local.CaptureBase(ctx, tenantID, projectID, analysisID, map[string][]byte{"main.go": []byte("package old\n")})
	if err != nil {
		t.Fatal(err)
	}
	analysis := projectanalysis.Analysis{ID: analysisID, TenantID: tenantID.String(), ProjectID: projectID.String(), CreatedAt: time.Now().UTC(), SourceManifest: capture.Manifest,
		Capabilities: projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}}}
	analysis.Comparison.BaseManifest = base
	payload, err := json.Marshal(analysis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO project_analyses (id, tenant_id, project_id, created_at, payload) VALUES ($1,$2,$3,$4,$5)`, analysisID, tenantID.String(), projectID.String(), analysis.CreatedAt, payload); err != nil {
		t.Fatal(err)
	}

	filesystem, err := blob.NewFilesystem(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = filesystem.Close() })
	objects, err := sourceartifact.NewObjects(filesystem, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	relocator, err := sourceartifact.NewRelocator(local, objects, 0)
	if err != nil {
		t.Fatal(err)
	}
	analyses := postgres.NewProjectAnalysisStore(pool)
	svc, err := sourcerelocation.NewService(analyses, relocator, idgen.SystemClock{}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var dry bytes.Buffer
	if err := runTenants(ctx, svc, options{dryRun: true, batchSize: 10}, []shared.ID{tenantID}, &dry); !errors.Is(err, errIncomplete) || !strings.Contains(dry.String(), `"outcome":"pending"`) {
		t.Fatalf("dry run = %v\n%s", err, dry.String())
	}
	opts := options{actor: "operator", batchSize: 10}
	var first bytes.Buffer
	if err := runTenants(ctx, svc, opts, []shared.ID{tenantID}, &first); err != nil || !strings.Contains(first.String(), `"outcome":"relocated"`) || !strings.Contains(first.String(), `"summary"`) {
		t.Fatalf("first run = %v\n%s", err, first.String())
	}
	moved, err := analyses.Get(ctx, tenantID, projectID, shared.ID(analysisID))
	if err != nil || moved.SourceBackend != projectanalysis.SourceBackendObject {
		t.Fatalf("analysis backend = %q, %v", moved.SourceBackend, err)
	}
	// The object copy serves head and base on its own.
	if err := local.DeleteAnalysis(ctx, tenantID, projectID, analysisID); err != nil {
		t.Fatal(err)
	}
	if got, _, err := objects.Load(ctx, tenantID, projectID, analysisID, "main.go"); err != nil || string(got) != "package main\n" {
		t.Fatalf("object head = %q, %v", got, err)
	}
	if got, _, err := objects.LoadBase(ctx, tenantID, projectID, analysisID, "main.go"); err != nil || string(got) != "package old\n" {
		t.Fatalf("object base = %q, %v", got, err)
	}
	var again bytes.Buffer
	if err := runTenants(ctx, svc, opts, []shared.ID{tenantID}, &again); err != nil || strings.Contains(again.String(), `"item"`) {
		t.Fatalf("second run = %v\n%s", err, again.String())
	}
}

// TestBackfillReportsIncompleteRuns: an analysis left on the local backend makes the run incomplete.
func TestBackfillReportsIncompleteRuns(t *testing.T) {
	svc, err := sourcerelocation.NewService(stuckStore{}, failingCopier{}, idgen.SystemClock{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runTenants(context.Background(), svc, options{actor: "operator", batchSize: 10}, []shared.ID{"tenant"}, &out); !errors.Is(err, errIncomplete) || !strings.Contains(out.String(), `"reason":"local_missing"`) {
		t.Fatalf("err=%v\n%s", err, out.String())
	}
}

// TestFilesystemObjectsNeedTheAPIsDirectory: without a blob endpoint the copy must land in the directory
// the API reads, so the command refuses to guess it.
func TestFilesystemObjectsNeedTheAPIsDirectory(t *testing.T) {
	t.Setenv("SYNAPSE_ENGAGEMENT_SOURCE_DIR", "")
	if _, _, err := sourceObjects(context.Background(), config.Config{EngagementSourceDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "SYNAPSE_ENGAGEMENT_SOURCE_DIR") {
		t.Fatalf("err = %v", err)
	}
	dir := t.TempDir()
	t.Setenv("SYNAPSE_ENGAGEMENT_SOURCE_DIR", dir)
	_, closeStore, err := sourceObjects(context.Background(), config.Config{EngagementSourceDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	closeStore()
}
