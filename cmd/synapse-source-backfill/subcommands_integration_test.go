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
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcerelocation"
)

// cutoverFixture is one tenant with local captures in PostgreSQL and real local and object stores.
type cutoverFixture struct {
	pool      *pgxpool.Pool
	tenantID  shared.ID
	projectID shared.ID
	local     *sourceartifact.Store
	raw       *blob.Filesystem
	objects   *sourceartifact.Objects
	analyses  *postgres.ProjectAnalysisStore
}

func newCutoverFixture(t *testing.T) cutoverFixture {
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
	run := uuid.NewString()
	f := cutoverFixture{pool: pool, tenantID: shared.ID("tenant-cutover-" + run), projectID: shared.ID("project-cutover-" + run)}
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'source-cutover-test')`, f.tenantID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, tenant_id, name, key, source_binding) VALUES ($1,$2,'source-cutover-test',$3,'{}'::jsonb)`, f.projectID.String(), f.tenantID.String(), "cutover-"+run); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup := context.Background()
		for _, statement := range []string{`DELETE FROM project_analyses WHERE tenant_id=$1`, `DELETE FROM projects WHERE tenant_id=$1`, `DELETE FROM tenants WHERE id=$1`} {
			if _, err := pool.Exec(cleanup, statement, f.tenantID.String()); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	f.local = sourceartifact.New(t.TempDir(), 0, 0, 0)
	if f.raw, err = blob.NewFilesystem(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.raw.Close() })
	if f.objects, err = sourceartifact.NewObjects(f.raw, "project-source", 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	f.analyses = postgres.NewProjectAnalysisStore(pool)
	return f
}

// id makes an analysis ID unique to this run, so audit rows of earlier runs never match it.
func (f cutoverFixture) id(name string) string { return name + "-" + f.tenantID.String() }

// insertLocal captures a head and base locally and records an analysis that references them.
func (f cutoverFixture) insertLocal(t *testing.T, analysisID string) projectanalysis.Analysis {
	t.Helper()
	ctx := context.Background()
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "main.go"), []byte("package main // "+analysisID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	capture, err := f.local.Capture(ctx, f.tenantID, f.projectID, analysisID, tree)
	if err != nil {
		t.Fatal(err)
	}
	base, err := f.local.CaptureBase(ctx, f.tenantID, f.projectID, analysisID, map[string][]byte{"main.go": []byte("package old\n")})
	if err != nil {
		t.Fatal(err)
	}
	analysis := projectanalysis.Analysis{ID: analysisID, TenantID: f.tenantID.String(), ProjectID: f.projectID.String(), CreatedAt: time.Now().UTC(), SourceManifest: capture.Manifest,
		Capabilities: projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}, Highlighting: projectanalysis.Capability{Available: true}}}
	analysis.Comparison.BaseManifest = base
	analysis.Comparison.Reason = projectanalysis.UnavailableFirstAnalysis
	payload, err := json.Marshal(analysis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO project_analyses (id, tenant_id, project_id, created_at, payload) VALUES ($1,$2,$3,$4,$5)`, analysisID, f.tenantID.String(), f.projectID.String(), analysis.CreatedAt, payload); err != nil {
		t.Fatal(err)
	}
	return analysis
}

func (f cutoverFixture) backfill(t *testing.T, dryRun bool) (string, error) {
	t.Helper()
	relocator, err := sourceartifact.NewRelocator(f.local, f.objects, 0)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := sourcerelocation.NewService(f.analyses, relocator, idgen.SystemClock{}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = runTenants(context.Background(), svc, options{actor: "operator", dryRun: dryRun, batchSize: 10}, []shared.ID{f.tenantID}, &out)
	return out.String(), err
}

func (f cutoverFixture) verify(t *testing.T) (string, error) {
	t.Helper()
	reader, err := sourceartifact.NewObjectVerifier(f.objects, 4)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sourcerelocation.NewVerifier(f.analyses, reader, idgen.SystemClock{}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = verifyTenants(context.Background(), verifier, verifyOptions{batchSize: 10}, []shared.ID{f.tenantID}, &out)
	return out.String(), err
}

// TestVerifyObjectsReadsBackRestoredSourceEndToEnd: after a backfill, verify-objects reads every
// object-backed analysis of the tenant back through the API's reader and passes; a blob lost from the
// restored bucket, or one that differs, fails the run with exit status 2 and names the analysis, and a
// local-backend analysis is not read.
func TestVerifyObjectsReadsBackRestoredSourceEndToEnd(t *testing.T) {
	f := newCutoverFixture(t)
	ctx := context.Background()
	intact := f.insertLocal(t, f.id("analysis-a"))
	damaged := f.insertLocal(t, f.id("analysis-b"))
	if out, err := f.verify(t); err != nil || strings.Contains(out, `"item"`) {
		t.Fatalf("verify before the backfill = %v\n%s", err, out)
	}
	if out, err := f.backfill(t, false); err != nil {
		t.Fatalf("backfill = %v\n%s", err, out)
	}
	out, err := f.verify(t)
	if err != nil || strings.Count(out, `"outcome":"verified"`) != 2 || !strings.Contains(out, `"checked":2`) {
		t.Fatalf("verify after the backfill = %v\n%s", err, out)
	}
	// The verification reads the object copy alone.
	if err := f.local.DeleteAnalysis(ctx, f.tenantID, f.projectID, intact.ID); err != nil {
		t.Fatal(err)
	}
	if out, err := f.verify(t); err != nil {
		t.Fatalf("verify without the local copy = %v\n%s", err, out)
	}

	// Lose one blob of the damaged analysis from the restored bucket.
	keys := blobKeys(t, f, damaged)
	if len(keys) != 2 {
		t.Fatalf("blob keys = %v", keys)
	}
	if err := f.raw.DeleteObject(ctx, keys[0]); err != nil {
		t.Fatal(err)
	}
	out, err = f.verify(t)
	if !errors.Is(err, errVerificationFailed) || !strings.Contains(out, `"analysis_id":"`+damaged.ID+`"`) || !strings.Contains(out, `"reason":"missing"`) || strings.Count(out, `"outcome":"verified"`) != 1 {
		t.Fatalf("verify with a lost blob = %v\n%s", err, out)
	}
	// Replace the other blob with different bytes under the same key.
	if err := f.raw.DeleteObject(ctx, keys[1]); err != nil {
		t.Fatal(err)
	}
	if err := f.raw.PutObject(ctx, keys[1], strings.NewReader("not gzip"), int64(len("not gzip"))); err != nil {
		t.Fatal(err)
	}
	out, err = f.verify(t)
	if !errors.Is(err, errVerificationFailed) || !strings.Contains(out, `"missing":1`) || !strings.Contains(out, `"mismatched":1`) {
		t.Fatalf("verify with a lost and a different blob = %v\n%s", err, out)
	}
}

// blobKeys returns the head and base blob keys of one analysis in the filesystem object store. Its head
// blob digest is unique to it, so its key gives the analysis prefix.
func blobKeys(t *testing.T, f cutoverFixture, analysis projectanalysis.Analysis) []string {
	t.Helper()
	objects, err := f.raw.ListObjects(context.Background(), "project-source/")
	if err != nil {
		t.Fatal(err)
	}
	headBlob := "/blobs/" + analysis.SourceManifest.Files[0].Digest + ".gz"
	for _, object := range objects {
		if strings.HasSuffix(object.Key, headBlob) {
			prefix := strings.TrimSuffix(object.Key, headBlob)
			return []string{object.Key, prefix + "/base/blobs/" + analysis.Comparison.BaseManifest.Files[0].Digest + ".gz"}
		}
	}
	t.Fatalf("no head blob for %s", analysis.ID)
	return nil
}

// TestRetireLostLetsTheBackfillFinishEndToEnd: an analysis whose local capture is gone keeps the
// backfill from exiting 0. retire-lost refuses an intact capture, reports without changing anything until
// -apply, then marks the source not retained with an audit entry that keeps the reason, leaves the
// manifests and backend as they were, and the backfill's dry run and real pass exit 0.
func TestRetireLostLetsTheBackfillFinishEndToEnd(t *testing.T) {
	f := newCutoverFixture(t)
	ctx := context.Background()
	f.insertLocal(t, f.id("analysis-intact"))
	lost := f.insertLocal(t, f.id("analysis-lost"))
	if err := f.local.DeleteAnalysis(ctx, f.tenantID, f.projectID, lost.ID); err != nil {
		t.Fatal(err)
	}
	checker, err := sourceartifact.NewLocalChecker(f.local, 2)
	if err != nil {
		t.Fatal(err)
	}
	retirer, err := sourcerelocation.NewRetirer(f.analyses, checker, idgen.SystemClock{})
	if err != nil {
		t.Fatal(err)
	}
	var refused bytes.Buffer
	if err := retire(ctx, retirer, retireOptions{tenant: f.tenantID, analysis: f.id("analysis-intact"), actor: "ops", reason: "x", apply: true}, &refused); !errors.Is(err, sourcerelocation.ErrRetireRefused) || !strings.Contains(refused.String(), `"reason":"intact"`) {
		t.Fatalf("retire an intact capture = %v\n%s", err, refused.String())
	}
	if out, err := f.backfill(t, false); !errors.Is(err, errIncomplete) || !strings.Contains(out, `"reason":"local_missing"`) {
		t.Fatalf("backfill with a lost capture = %v\n%s", err, out)
	}
	if out, err := f.backfill(t, true); !errors.Is(err, errIncomplete) {
		t.Fatalf("dry run with a lost capture = %v\n%s", err, out)
	}

	opts := retireOptions{tenant: f.tenantID, analysis: lost.ID, actor: "ops", reason: "capture volume lost in incident 42"}
	var out bytes.Buffer
	if err := retire(ctx, retirer, opts, &out); err != nil || !strings.Contains(out.String(), `"outcome":"would_retire"`) {
		t.Fatalf("dry run = %v\n%s", err, out.String())
	}
	if got := auditCount(t, f, lost.ID); got != 0 {
		t.Fatalf("a dry run wrote %d audit entries", got)
	}
	before, err := f.analyses.GetSourceAnalysis(ctx, f.tenantID, lost.ID)
	if err != nil || !before.Capabilities.Source.Available {
		t.Fatalf("a dry run changed the analysis: %+v, %v", before.Capabilities, err)
	}

	opts.apply = true
	out.Reset()
	if err := retire(ctx, retirer, opts, &out); err != nil || !strings.Contains(out.String(), `"outcome":"retired"`) {
		t.Fatalf("apply = %v\n%s", err, out.String())
	}
	after, err := f.analyses.Get(ctx, f.tenantID, f.projectID, shared.ID(lost.ID))
	if err != nil {
		t.Fatal(err)
	}
	want := projectanalysis.Capability{Reason: projectanalysis.UnavailableNotRetained}
	if after.Capabilities.Source != want || after.Capabilities.Highlighting != want ||
		after.SourceManifest.ArtifactDigest() != lost.SourceManifest.ArtifactDigest() ||
		after.Comparison.BaseManifest.ArtifactDigest() != lost.Comparison.BaseManifest.ArtifactDigest() ||
		after.SourceBackendOrLocal() != projectanalysis.SourceBackendLocal || after.Comparison.Reason != projectanalysis.UnavailableFirstAnalysis {
		t.Fatalf("retired analysis = %+v / %+v / backend %q", after.Capabilities, after.Comparison.Reason, after.SourceBackend)
	}
	var metadata []byte
	if err := postgres.WithTenant(ctx, f.pool, f.tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT metadata FROM audit_log WHERE action=$1 AND target=$2`, ports.ProjectSourceRetireLostAuditAction, lost.ID).Scan(&metadata)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(metadata), "capture volume lost in incident 42") || !strings.Contains(string(metadata), `"local_check": "local_missing"`) && !strings.Contains(string(metadata), `"local_check":"local_missing"`) {
		t.Fatalf("audit metadata = %s", metadata)
	}

	// The backfill no longer lists the retired analysis, and the intact one moves.
	if out, err := f.backfill(t, false); err != nil || strings.Contains(out, lost.ID) {
		t.Fatalf("backfill after the retirement = %v\n%s", err, out)
	}
	if out, err := f.backfill(t, true); err != nil || strings.Contains(out, `"item"`) {
		t.Fatalf("dry run after the retirement = %v\n%s", err, out)
	}
	// A rerun reports the earlier retirement and writes no second entry.
	out.Reset()
	if err := retire(ctx, retirer, opts, &out); err != nil || !strings.Contains(out.String(), `"reason":"already_unavailable"`) || auditCount(t, f, lost.ID) != 1 {
		t.Fatalf("rerun = %v\n%s", err, out.String())
	}
}

// TestRetireStoreHoldsTheExpectationUnderTenantIsolation: the retirement commits only for the tenant that
// owns the analysis and only while the analysis is the capture that was checked.
func TestRetireStoreHoldsTheExpectationUnderTenantIsolation(t *testing.T) {
	f := newCutoverFixture(t)
	ctx := context.Background()
	analysis := f.insertLocal(t, f.id("analysis-cas"))
	expect := ports.ExpectRetirement(analysis)
	audit := ports.AuditEntry{Actor: "ops", Action: ports.ProjectSourceRetireLostAuditAction, Target: analysis.ID, At: time.Now().UTC(), Metadata: map[string]string{"reason": "test"}}
	if _, err := f.analyses.GetSourceAnalysis(ctx, "tenant-other", analysis.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant read the analysis: %v", err)
	}
	if err := f.analyses.RetireLostSource(ctx, "tenant-other", analysis.ID, expect, audit); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant retired the analysis: %v", err)
	}
	stale := expect
	stale.HeadDigest = "sha256:stale"
	if err := f.analyses.RetireLostSource(ctx, f.tenantID, analysis.ID, stale, audit); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale expectation err = %v", err)
	}
	wrongAudit := audit
	wrongAudit.Action = ports.ProjectSourceRelocateAuditAction
	if err := f.analyses.RetireLostSource(ctx, f.tenantID, analysis.ID, expect, wrongAudit); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("wrong audit action err = %v", err)
	}
	if err := f.analyses.RetireLostSource(ctx, f.tenantID, analysis.ID, expect, audit); err != nil {
		t.Fatal(err)
	}
	if err := f.analyses.RetireLostSource(ctx, f.tenantID, analysis.ID, expect, audit); !errors.Is(err, ports.ErrSourceAlreadyRetired) {
		t.Fatalf("second retirement err = %v", err)
	}
	if got := auditCount(t, f, analysis.ID); got != 1 {
		t.Fatalf("audit entries = %d", got)
	}
}

func auditCount(t *testing.T, f cutoverFixture, analysisID string) int {
	t.Helper()
	var count int
	ctx := context.Background()
	if err := postgres.WithTenant(ctx, f.pool, f.tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2`, ports.ProjectSourceRetireLostAuditAction, analysisID).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	return count
}
