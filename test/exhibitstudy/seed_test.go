package exhibitstudy

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
)

const studyFindings = 500

func adminPool(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	pool, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// TestSeed migrates the study database, grants the runtime role, and gives every engagement in
// ENGAGEMENT (comma separated) 500 confirmed manual findings with one retest verdict each.
func TestSeed(t *testing.T) {
	env := studyEnv(t, "seed")
	ctx := context.Background()
	if err := postgres.MigrateLocked(ctx, env["ADMIN_DSN"]); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := postgres.GrantRuntimePrivileges(ctx, env["ADMIN_DSN"], env["APP_DSN"]); err != nil {
		t.Fatalf("grant runtime privileges: %v", err)
	}
	admin := adminPool(t, ctx, env["ADMIN_DSN"])
	if _, err := admin.Exec(ctx, `INSERT INTO tenants (id,name) VALUES ($1,$1) ON CONFLICT (id) DO NOTHING`, studyTenant.String()); err != nil {
		t.Fatal(err)
	}
	tctx := tenantCtx()
	app := appPool(t, tctx, env["APP_DSN"], nil)
	findings := postgres.NewFindingRepository(app)
	retests := postgres.NewRetestRepository(app)
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, raw := range strings.Split(env["ENGAGEMENT"], ",") {
		engID := shared.ID(strings.TrimSpace(raw))
		if _, err := admin.Exec(ctx, `INSERT INTO engagements (id,tenant_id,name,client) VALUES ($1,$2,$1,'Study client') ON CONFLICT (id) DO NOTHING`,
			engID.String(), studyTenant.String()); err != nil {
			t.Fatal(err)
		}
		batch := make([]finding.Finding, 0, studyFindings)
		sev := []shared.Severity{shared.SeverityCritical, shared.SeverityHigh, shared.SeverityMedium, shared.SeverityLow}
		for i := 0; i < studyFindings; i++ {
			id := shared.ID(fmt.Sprintf("%s-f%03d", engID, i))
			batch = append(batch, finding.Finding{
				ID: id, EngagementID: engID, Kind: finding.KindManual, Status: finding.StatusConfirmed,
				Title:       fmt.Sprintf("Study finding %03d: input reflected without encoding", i),
				Description: "The parameter is reflected into the response body without output encoding.",
				Severity:    sev[i%len(sev)], DedupKey: id.String(),
				Audit: shared.Audit{CreatedAt: now, UpdatedAt: now},
			})
		}
		if err := findings.Upsert(tctx, batch); err != nil {
			t.Fatalf("upsert findings for %s: %v", engID, err)
		}
		for i, f := range batch {
			outcome := finding.RetestRemediated
			if i%3 == 0 {
				outcome = finding.RetestStillVulnerable
			}
			rt, err := finding.NewRetest(shared.ID(fmt.Sprintf("%s-r", f.ID)), engID, f.ID, outcome, "verified during retest", "tester", now)
			if err != nil {
				t.Fatal(err)
			}
			if err := retests.Add(tctx, rt); err != nil {
				t.Fatalf("add retest: %v", err)
			}
		}
	}
}

type ledgerRow struct {
	Engagement     string `json:"engagement"`
	Items          int    `json:"items"`
	Artifacts      int    `json:"artifacts"`
	SealedTypes    int    `json:"artifacts_with_sealed_type"`
	PayloadBytes   int64  `json:"payload_bytes"`
	ArtifactBytes  int64  `json:"artifact_payload_bytes"`
	PublishableFnd int    `json:"findings"`
}

// TestLedger reports, per engagement, how many artifact links carry a sealed content type and how
// many payload bytes the ledger stores, so the storage cost of sealing is measured, not assumed.
func TestLedger(t *testing.T) {
	env := studyEnv(t, "ledger")
	ctx := context.Background()
	admin := adminPool(t, ctx, env["ADMIN_DSN"])
	var rows []ledgerRow
	for _, raw := range strings.Split(env["ENGAGEMENT"], ",") {
		id := strings.TrimSpace(raw)
		var r ledgerRow
		r.Engagement = id
		if err := admin.QueryRow(ctx, `SELECT count(*),
			count(*) FILTER (WHERE storage_ref <> ''),
			count(*) FILTER (WHERE position(convert_to('"content_type"','UTF8') in content) > 0),
			COALESCE(sum(octet_length(content)),0),
			COALESCE(sum(octet_length(content)) FILTER (WHERE storage_ref <> ''),0)
			FROM evidence WHERE engagement_id=$1`, id).Scan(&r.Items, &r.Artifacts, &r.SealedTypes, &r.PayloadBytes, &r.ArtifactBytes); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM findings WHERE engagement_id=$1`, id).Scan(&r.PublishableFnd); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	writeResult(t, env["OUT"], rows)
}

// TestCleanup removes every object and version in the study bucket and then the bucket, so a
// run leaves nothing behind in the shared object store.
func TestCleanup(t *testing.T) {
	env := studyEnv(t, "cleanup")
	ctx := context.Background()
	client, err := minio.New(env["S3"], &minio.Options{Creds: credentials.NewStaticV4(env["S3_KEY"], env["S3_SECRET"], "")})
	if err != nil {
		t.Fatal(err)
	}
	exists, err := client.BucketExists(ctx, env["BUCKET"])
	if err != nil {
		t.Fatal(err)
	}
	if !exists {
		return
	}
	objects := client.ListObjects(ctx, env["BUCKET"], minio.ListObjectsOptions{Recursive: true, WithVersions: true})
	for rerr := range client.RemoveObjects(ctx, env["BUCKET"], objects, minio.RemoveObjectsOptions{}) {
		t.Fatalf("remove %s: %v", rerr.ObjectName, rerr.Err)
	}
	if err := client.RemoveBucket(ctx, env["BUCKET"]); err != nil {
		t.Fatalf("remove bucket: %v", err)
	}
}
