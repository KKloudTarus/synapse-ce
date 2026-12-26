//go:build linux

package exhibitstudy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"syscall"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/report"
)

// chainInsight is the evidence half of the production insight provider: it verifies the chain
// and hands the report the verified exhibit snapshot, as the SCA service does. It leaves out work
// that does not depend on the ledger type: the scan-result read and DAST phase rows, head signing,
// the retained-head check and timestamp anchoring, and the API, auth and audit layers. The absolute
// saving is unbiased; percentages are upper bounds for a real authenticated export.
type chainInsight struct{ ev *evidence.Service }

func (c chainInsight) ReportInsight(ctx context.Context, id shared.ID) (ports.ReportInsight, error) {
	verdict, snapshot, err := c.ev.VerifyForReport(ctx, id)
	if err != nil {
		return ports.ReportInsight{}, err
	}
	return ports.ReportInsight{EvidenceIntact: verdict.Intact, EvidenceCount: verdict.Verified, EvidenceHead: verdict.Head, VerifiedExhibits: snapshot}, nil
}

type exportResult struct {
	Label        string         `json:"label"`
	Engagement   string         `json:"engagement"`
	Format       string         `json:"format"`
	Type         string         `json:"type"`
	WallMillis   float64        `json:"wall_ms"`
	UserMillis   float64        `json:"cpu_user_ms"`
	SysMillis    float64        `json:"cpu_sys_ms"`
	MaxRSSKiB    int64          `json:"process_max_rss_kib"`
	Statements   int64          `json:"sql_statements"`
	Batched      int64          `json:"sql_batched_statements"`
	S3Requests   map[string]int `json:"s3_requests"`
	S3BytesIn    int64          `json:"s3_bytes_in"`
	S3BytesOut   int64          `json:"s3_bytes_out"`
	OutputBytes  int            `json:"output_bytes"`
	OutputSHA256 string         `json:"output_sha256"`
}

func rusage(t *testing.T) syscall.Rusage {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return ru
}

func tvMillis(tv syscall.Timeval) float64 { return float64(tv.Sec)*1000 + float64(tv.Usec)/1000 }

// TestExport renders one report for ENGAGEMENT in FORMAT and TYPE through the production report
// service, PostgreSQL stores and object store. It renders once to warm the connection, the
// bucket location cache and the renderers, then measures exactly one more render: wall time and
// process CPU around Render, statements sent on the one runtime connection, and object store
// requests and bytes. Peak RSS is the process high-water mark.
func TestExport(t *testing.T) {
	env := studyEnv(t, "export")
	ctx := tenantCtx()
	engID := shared.ID(env["ENGAGEMENT"])
	stmts := &statementCounter{}
	pool := appPool(t, ctx, env["APP_DSN"], stmts)
	blobs, s3 := openBlobs(t, ctx, env)
	ev, err := evidence.NewService(postgres.NewEvidenceStore(pool), blobs, nopAudit{}, wallClock{}, randomIDs{prefix: "ev-"})
	if err != nil {
		t.Fatal(err)
	}
	svc := reportuc.NewService(postgres.NewEngagementRepository(pool), postgres.NewFindingRepository(pool), postgres.NewRetestRepository(pool),
		ev, report.NewRenderer(), chainInsight{ev: ev}, wallClock{}, "exhibit-study")
	svc.RegisterFormat(reportuc.FormatHTML, report.NewHTMLRenderer())
	svc.RegisterFormat(reportuc.FormatDOCX, report.NewDOCXRenderer())
	opts := reportuc.Options{Format: env["FORMAT"], Type: env["TYPE"]}
	if _, _, _, err := svc.Render(ctx, studyTenant, engID, opts); err != nil {
		t.Fatalf("warmup render: %v", err)
	}
	stmts.reset()
	s3.reset()
	before := rusage(t)
	start := time.Now()
	data, _, _, err := svc.Render(ctx, studyTenant, engID, opts)
	wall := time.Since(start)
	after := rusage(t)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	reqs, in, out := s3.snapshot()
	sum := sha256.Sum256(data)
	writeResult(t, env["OUT"], exportResult{
		Label: env["LABEL"], Engagement: engID.String(), Format: opts.Format, Type: opts.Type,
		WallMillis: float64(wall.Microseconds()) / 1000,
		UserMillis: tvMillis(after.Utime) - tvMillis(before.Utime),
		SysMillis:  tvMillis(after.Stime) - tvMillis(before.Stime),
		MaxRSSKiB:  after.Maxrss,
		Statements: stmts.queries.Load(), Batched: stmts.batched.Load(),
		S3Requests: reqs, S3BytesIn: in, S3BytesOut: out,
		OutputBytes: len(data), OutputSHA256: hex.EncodeToString(sum[:]),
	})
}
