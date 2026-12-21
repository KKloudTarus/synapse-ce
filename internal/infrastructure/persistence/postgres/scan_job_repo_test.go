package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestGetJobClassifiesStoredDataErrors(t *testing.T) {
	ctx, pool := setupTestDB(t)
	store := NewScanJobStore(pool)
	const id = "imported-license-job"
	if _, err := store.GetJob(ctx, id); !errors.Is(err, shared.ErrNotFound) || errors.Is(err, ports.ErrInvalidScanJobRecord) {
		t.Fatalf("missing job: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scan_jobs (id,engagement_id,target,kind,status,stage,started_at)
		VALUES ($1,'assessment','catalog','imported-sbom','running','queued',now())`, id); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.GetJob(cancelled, id); !errors.Is(err, context.Canceled) || errors.Is(err, ports.ErrInvalidScanJobRecord) {
		t.Fatalf("interrupted read: %v", err)
	}
	if _, err := store.GetJob(ctx, id); err != nil {
		t.Fatalf("read after interruption: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE scan_jobs SET debug_events='[{"started_at":"invalid-stored-time"}]' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	_, err := store.GetJob(ctx, id)
	var parseErr *time.ParseError
	var internal interface{ InternalOnly() }
	if !errors.Is(err, ports.ErrInvalidScanJobRecord) || !errors.As(err, &parseErr) || !errors.As(err, &internal) ||
		strings.Contains(err.Error(), "invalid-stored-time") {
		t.Fatalf("expected a private stored-record error retaining the timestamp cause, got %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE scan_jobs SET engine_outcomes='[{}]' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	_, err = store.GetJob(ctx, id)
	if !errors.Is(err, ports.ErrInvalidScanJobRecord) || !errors.Is(err, shared.ErrValidation) || !errors.As(err, &internal) {
		t.Fatalf("expected a private stored-record error retaining the validation cause, got %v", err)
	}
}

func TestStaleScanSweepIsolatesInvalidStoredJobAfterDeadLetter(t *testing.T) {
	fixture := newIdentityFixture(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 13, 8, 0, 0, 0, time.UTC)
	ensureTestTenantAndEngagement(t, ctx, fixture.admin, "tenant-a", "old", "", "")
	ensureTestTenantAndEngagement(t, ctx, fixture.admin, "tenant-b", "next", "", "")
	if _, err := fixture.admin.Exec(ctx, `INSERT INTO scan_jobs(id,engagement_id,target,kind,status,stage,started_at,debug_events) VALUES
		('broken','old','catalog','imported-sbom','running','queued',$1,'[{"started_at":"invalid-stored-time"}]'),
		('healthy','next','catalog','imported-sbom','running','queued',$2,'[]')`, now.Add(-2*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.admin.Exec(ctx, `INSERT INTO jobs(id,tenant_id,kind,status,payload)
		VALUES ('delivery','tenant-a','sca','failed','{"job":{"id":"broken"}}')`); err != nil {
		t.Fatal(err)
	}

	pool := fixture.runtime
	jobs := NewScanJobStore(pool)
	service := scauc.NewService(NewEngagementRepository(pool), nil, nil, nil, jobs, nil, nil, &notificationTestIDs{}, ports.Provenance{},
		&notificationTestClock{at: now}, NewAuditLog(pool), shared.SeverityHigh, 0, nil, nil, nil, nil, nil, nil, nil)
	service.SetRunLock(memory.NewRunLock())
	for _, want := range []int{1, 0} {
		reclaimed, err := service.SweepStaleScans(ctx, time.Minute)
		if reclaimed != want || !errors.Is(err, ports.ErrInvalidScanJobRecord) || strings.Contains(err.Error(), "invalid-stored-time") {
			t.Fatalf("sweep = %d, %v, want %d reclaimed and a private record error", reclaimed, err, want)
		}
	}
	if got, err := jobs.GetJob(ctx, "healthy"); err != nil || got.Status != ports.ScanFailed || got.Stage != "swept" {
		t.Fatalf("healthy candidate = %+v, %v, want swept", got, err)
	}
	var unchanged bool
	if err := fixture.admin.QueryRow(ctx, `SELECT status='running' AND finished_at IS NULL AND debug_events='[{"started_at":"invalid-stored-time"}]'
		FROM scan_jobs WHERE id='broken'`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("invalid row preserved = %t, %v", unchanged, err)
	}
}

func TestStaleScanSweepAdvancesPastUnreadablePage(t *testing.T) {
	fixture := newIdentityFixture(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 13, 8, 0, 0, 0, time.UTC)
	ensureTestTenantAndEngagement(t, ctx, fixture.admin, "tenant-a", "old", "", "")
	ensureTestTenantAndEngagement(t, ctx, fixture.admin, "tenant-b", "next", "", "")
	// All jobs tie on start time, with the last job in a different tenant.
	if _, err := fixture.admin.Exec(ctx, `INSERT INTO scan_jobs(id,engagement_id,target,kind,status,stage,started_at,debug_events)
		SELECT 'broken-'||n,'old','catalog','ci-import','running','queued',$1::timestamptz,'[{"started_at":"invalid-stored-time"}]'::jsonb
		FROM generate_series(1,100) AS n
		UNION ALL SELECT 'healthy','next','catalog','imported-sbom','running','queued',$1,'[]'::jsonb`, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	pool := fixture.runtime
	jobs := NewScanJobStore(pool)
	service := scauc.NewService(NewEngagementRepository(pool), nil, nil, nil, jobs, nil, nil, &notificationTestIDs{}, ports.Provenance{},
		&notificationTestClock{at: now}, NewAuditLog(pool), shared.SeverityHigh, 0, nil, nil, nil, nil, nil, nil, nil)
	service.SetRunLock(memory.NewRunLock())
	if n, err := service.SweepStaleScans(ctx, time.Minute); n != 0 || !errors.Is(err, ports.ErrInvalidScanJobRecord) {
		t.Fatalf("first page reclaimed %d, %v, want only unreadable rows", n, err)
	}
	if n, err := service.SweepStaleScans(ctx, time.Minute); n != 1 || err != nil {
		t.Fatalf("second page reclaimed %d, %v, want the healthy job alone", n, err)
	}
	if got, err := jobs.GetJob(ctx, "healthy"); err != nil || got.Status != ports.ScanFailed || got.Stage != "swept" {
		t.Fatalf("healthy candidate = %+v, %v, want swept", got, err)
	}
	if n, err := service.SweepStaleScans(ctx, time.Minute); n != 0 || !errors.Is(err, ports.ErrInvalidScanJobRecord) {
		t.Fatalf("wrapped page reclaimed %d, %v, want the preserved unreadable rows", n, err)
	}
}

func TestStaleScanPagesRespectCutoffsAndConcurrentReaders(t *testing.T) {
	fixture := newIdentityFixture(t)
	ctx := t.Context()
	now := time.Date(2026, 10, 13, 8, 0, 0, 0, time.UTC)
	ensureTestTenantAndEngagement(t, ctx, fixture.admin, "tenant-a", "old", "", "")
	if _, err := fixture.admin.Exec(ctx, `INSERT INTO scan_jobs(id,engagement_id,target,kind,status,stage,started_at)
		SELECT 'job-'||n,'old','catalog','ci-import','running','queued',$1::timestamptz + n * interval '1 hour'
		FROM generate_series(1,3) AS n`, now); err != nil {
		t.Fatal(err)
	}
	jobs := NewScanJobStore(fixture.runtime)
	one := func(hours time.Duration) string {
		page, err := jobs.ListStaleRunning(ctx, now.Add(hours*time.Hour), 1)
		if err != nil || len(page) != 1 {
			t.Errorf("cutoff +%dh: got %d jobs, %v", hours, len(page), err)
			return ""
		}
		return page[0].Job.ID
	}
	if got := one(3); got != "job-1" {
		t.Fatalf("oldest job = %q", got)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := jobs.ListStaleRunning(cancelled, now.Add(3*time.Hour), 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted page: %v", err)
	}
	if got, wrapped := one(4), one(4); got != "job-2" || wrapped != "job-1" {
		t.Fatalf("old cutoff should finish before newly stale jobs join the next pass, got %q then %q", got, wrapped)
	}
	if got := one(2); got != "job-1" {
		t.Fatalf("narrower cutoff must restart at the oldest eligible job, got %q", got)
	}
	other := make(chan string, 1)
	go func() { other <- one(3) }()
	a, b := one(3), <-other
	if !(a == "job-1" && b == "job-2" || a == "job-2" && b == "job-1") {
		t.Fatalf("concurrent pages = %q and %q, want one job each without overlap", a, b)
	}
}

func TestScanJobStorePersistsDebugEvents(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	// t.Cleanup is LIFO. Close must be registered before fixture cleanup so a second suite run sees
	// the same database state as the first one did.
	t.Cleanup(pool.Close)

	store := NewScanJobStore(pool)
	job := ports.ScanJob{
		ID:           "scan-job-debug-" + randHex(t),
		EngagementID: "eng-debug",
		Target:       "local-target",
		Kind:         ports.TargetLocal,
		Status:       ports.ScanRunning,
		Stage:        "scanning vulnerabilities",
		Progress:     55,
		StartedAt:    time.Now().UTC(),
		DebugEvents: []ports.ScanDebugEvent{{
			Stage:     "scanning vulnerabilities",
			Step:      "osv",
			Status:    ports.ScanDebugSucceeded,
			Tool:      "osv",
			Counts:    map[string]int{"raw_findings": 2},
			StartedAt: time.Now().UTC(),
		}},
	}
	if err := store.Save(ctx, job); err != nil {
		t.Fatalf("Save: %v", err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), "DELETE FROM scan_jobs WHERE id=$1", job.ID); err != nil {
			t.Errorf("cleanup scan job %s: %v", job.ID, err)
		}
	})

	got, err := store.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	if len(got.DebugEvents) != 1 || got.DebugEvents[0].Step != "osv" || got.DebugEvents[0].Counts["raw_findings"] != 2 {
		t.Fatalf("debug events not round-tripped: %+v", got.DebugEvents)
	}
}

func TestLatestHostScansQueueState(t *testing.T) {
	ctx, pool := setupTestDB(t)
	store := NewScanJobStore(pool)
	const tenant = shared.ID("fleet")
	ctx = shared.WithTenant(ctx, tenant)
	if _, err := pool.Exec(ctx, `
		INSERT INTO tenants (id,name) VALUES ('fleet','Fleet'), ('other','Other');
		INSERT INTO fleet_assets (id,tenant_id,kind,"key",name) VALUES
			('one','fleet','host','one','one'), ('two','fleet','host','two','two'), ('three','other','host','three','three');
		INSERT INTO engagements (id,tenant_id,name,host_asset_id) VALUES
			('a','fleet','a','one'), ('b','fleet','b','two'), ('c','other','c','three');
		INSERT INTO scan_jobs (id,engagement_id,target,kind,status,stage,started_at) VALUES
			('old','a','one','imported-sbom','succeeded','done',now()-interval '1 day'),
			('new','a','one','imported-sbom','running','queued',now()),
			('inline','b','two','imported-sbom','running','matching',now()),
			('foreign','c','three','imported-sbom','running','queued',now());
		INSERT INTO jobs (id,tenant_id,kind,payload) VALUES
			('wrong-tenant','other','sca','{"job":{"id":"inline"}}'),
			('wrong-kind','fleet','other','{"job":{"id":"inline"}}'),
			('legacy','fleet','sca','malformed'),
			('invalid-utf8','fleet','sca',decode('ff','hex')),
			('nul-byte','fleet','sca',decode('00','hex')),
			('unreadable','fleet','sca',convert_to('{"job":{"id":"inline"},"note":"\u0000"}','UTF8')),
			('delivery','fleet','sca',convert_to('{"tenant_id":"fleet","engagement_id":"a","actor":"opérateur","job":{"id":"new","engagement_id":"a"}}','UTF8'));
		UPDATE jobs SET available_at=now()+interval '1 day' WHERE id<>'delivery';`); err != nil {
		t.Fatal(err)
	}
	check := func(status ports.ScanStatus, stage, want string) {
		t.Helper()
		all, err := store.LatestHostScans(ctx, tenant, []shared.ID{"a", "b", "c"})
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != 2 || all["b"] == nil || all["b"].QueueState != "unavailable" || all["c"] != nil {
			t.Fatalf("unexpected host scans: %+v", all)
		}
		if got := all["a"]; got == nil || got.ID != "new" || got.Status != status || got.Stage != stage || got.QueueState != want {
			t.Fatalf("latest scan = %+v, want %s/%s/%q", got, status, stage, want)
		}
	}
	check(ports.ScanRunning, "queued", "queued")
	q := NewJobQueue(pool, nil)
	claim, err := q.Claim(ctx, time.Hour, "sca")
	if err != nil || claim == nil || claim.ID != "delivery" {
		t.Fatalf("claim delivery: %+v, %v", claim, err)
	}
	check(ports.ScanRunning, "queued", "claimed")
	if _, err := pool.Exec(ctx, `UPDATE scan_jobs SET stage='matching' WHERE id='new'`); err != nil {
		t.Fatal(err)
	}
	if err := q.Retry(ctx, claim.ID, claim.Fence, 0); err != nil {
		t.Fatal(err)
	}
	check(ports.ScanRunning, "matching", "retry")
	claim, err = q.Claim(ctx, time.Hour, "sca")
	if err != nil || claim == nil || claim.ID != "delivery" {
		t.Fatalf("reclaim delivery: %+v, %v", claim, err)
	}
	check(ports.ScanRunning, "matching", "reclaimed")
	if _, err := pool.Exec(ctx, `UPDATE jobs SET claimed_until=now()-interval '1 minute' WHERE id='delivery'`); err != nil {
		t.Fatal(err)
	}
	check(ports.ScanRunning, "matching", "retry")
	if err := q.Fail(ctx, claim.ID, claim.Fence, time.Minute); err != nil {
		t.Fatal(err)
	}
	check(ports.ScanRunning, "matching", "retry")
	// A dead letter can reach its final state before the scan does.
	if _, err := pool.Exec(ctx, `UPDATE jobs SET status='failed' WHERE id='delivery'`); err != nil {
		t.Fatal(err)
	}
	check(ports.ScanRunning, "matching", "unavailable")
	for _, status := range []ports.ScanStatus{ports.ScanFailed, ports.ScanSucceeded} {
		if _, err := pool.Exec(ctx, `UPDATE scan_jobs SET status=$1, stage='done', finished_at=now() WHERE id='new'`, status); err != nil {
			t.Fatal(err)
		}
		check(status, "done", "")
	}
}

func TestScanJobStoreLatestProjectAnalysisExcludesBoundedSourceJobs(t *testing.T) {
	ctx, pool := setupTestDB(t)
	tenant, engagementID := shared.ID("purpose-tenant"), shared.ID("purpose-engagement")
	ensureTestTenantAndEngagement(t, ctx, pool, tenant, engagementID, "", "")
	ctx = shared.WithTenant(ctx, tenant)
	store := NewScanJobStore(pool)
	started := time.Now().UTC().Truncate(time.Microsecond)
	full := ports.ScanJob{ID: "purpose-full-" + randHex(t), EngagementID: engagementID.String(), Target: "repo", Kind: ports.TargetLocal, Status: ports.ScanSucceeded, Stage: "done", StartedAt: started}
	source := ports.ScanJob{ID: "purpose-source-" + randHex(t), EngagementID: engagementID.String(), Target: "repo/a", Kind: ports.TargetLocal, Purpose: ports.ScanPurposeProjectSource, Status: ports.ScanSucceeded, Stage: "done", StartedAt: started.Add(time.Second)}
	for _, job := range []ports.ScanJob{full, source} {
		if err := store.CreateRunning(ctx, job); err != nil {
			t.Fatalf("create %s: %v", job.ID, err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), "DELETE FROM scan_jobs WHERE id=$1", job.ID)
		})
	}
	got, err := store.LatestProjectAnalysisForEngagement(ctx, engagementID)
	if err != nil || got.ID != full.ID || got.Purpose != "" {
		t.Fatalf("latest project analysis = %+v, %v", got, err)
	}
	all, err := store.LatestProjectAnalysisForEngagements(ctx, []shared.ID{engagementID})
	if err != nil || all[engagementID].ID != full.ID {
		t.Fatalf("latest project analyses = %+v, %v", all, err)
	}
	if _, err := store.LatestProjectAnalysisForEngagement(shared.WithTenant(context.Background(), "other-tenant"), engagementID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant project analysis read = %v, want not found", err)
	}
	source.Purpose = ""
	if err := store.Save(ctx, source); err == nil {
		t.Fatal("scan job purpose rewrite unexpectedly succeeded")
	}
}

func TestScanJobStoreProjectAnalysisReadersUsePartialIndexWithGenericPlan(t *testing.T) {
	ctx, pool := setupTestDB(t)
	tenant, engagementID := shared.ID("purpose-index-tenant"), shared.ID("purpose-index-engagement")
	ensureTestTenantAndEngagement(t, ctx, pool, tenant, engagementID, "", "")
	job := ports.ScanJob{ID: "purpose-index-job-" + randHex(t), EngagementID: engagementID.String(), Target: "repo", Kind: ports.TargetLocal, Status: ports.ScanSucceeded, Stage: "done", StartedAt: time.Now().UTC()}
	if err := NewScanJobStore(pool).CreateRunning(shared.WithTenant(ctx, tenant), job); err != nil {
		t.Fatalf("create full analysis job: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM scan_jobs WHERE id=$1", job.ID)
	})
	if err := WithTenant(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode=force_generic_plan"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SET LOCAL enable_seqscan=off"); err != nil {
			return err
		}
		assertPlanUses := func(query string) error {
			rows, err := tx.Query(ctx, query)
			if err != nil {
				return err
			}
			defer rows.Close()
			var lines []string
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					return err
				}
				lines = append(lines, line)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			if !strings.Contains(strings.Join(lines, "\n"), "idx_scan_jobs_project_analysis_latest") {
				return fmt.Errorf("generic plan does not use project-analysis index: %s", strings.Join(lines, "\n"))
			}
			return nil
		}
		if _, err := tx.Exec(ctx, `PREPARE scan_job_project_analysis_one(text,text) AS
			SELECT j.id FROM scan_jobs j JOIN engagements owner ON owner.id=j.engagement_id
			WHERE j.engagement_id=$1 AND owner.tenant_id=$2 AND j.purpose <> 'project_source'
			ORDER BY j.started_at DESC, j.id DESC LIMIT 1`); err != nil {
			return err
		}
		if err := assertPlanUses(`EXPLAIN (COSTS OFF) EXECUTE scan_job_project_analysis_one('purpose-index-engagement','purpose-index-tenant')`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `PREPARE scan_job_project_analysis_many(text[],text) AS
			SELECT j.id FROM unnest($1::text[]) AS e(engagement_id)
			JOIN LATERAL (
				SELECT j.id FROM scan_jobs j JOIN engagements owner ON owner.id=j.engagement_id
				WHERE j.engagement_id=e.engagement_id AND owner.tenant_id=$2 AND j.purpose <> 'project_source'
				ORDER BY j.started_at DESC, j.id DESC LIMIT 1
			) j ON true`); err != nil {
			return err
		}
		return assertPlanUses(`EXPLAIN (COSTS OFF) EXECUTE scan_job_project_analysis_many(ARRAY['purpose-index-engagement'],'purpose-index-tenant')`)
	}); err != nil {
		t.Fatal(err)
	}
}
