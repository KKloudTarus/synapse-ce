package exhibitstudy

import (
	"fmt"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
)

const studyImages = 50

type captureResult struct {
	Label        string             `json:"label"`
	Engagement   string             `json:"engagement"`
	Texts        int                `json:"texts"`
	Images       int                `json:"images"`
	TotalMillis  float64            `json:"total_ms"`
	CaptureMs    float64            `json:"capture_ms"`
	MedianMicros float64            `json:"median_capture_us"`
	Statements   int64              `json:"sql_statements"`
	Batched      int64              `json:"sql_batched_statements"`
	S3Requests   map[string]int     `json:"s3_requests"`
	S3BytesOut   int64              `json:"s3_bytes_out"`
	S3BytesIn    int64              `json:"s3_bytes_in"`
	PerKindMs    map[string]float64 `json:"per_kind_total_ms"`
}

// TestCapture captures TEXTS small HTTP transcripts and then 50 distinct PNG screenshots into
// ENGAGEMENT through the evidence vault, the way the capture route does, and records the cost.
func TestCapture(t *testing.T) {
	env := studyEnv(t, "capture")
	ctx := tenantCtx()
	texts, err := strconv.Atoi(env["TEXTS"])
	if err != nil {
		t.Fatalf("TEXTS: %v", err)
	}
	engID := shared.ID(env["ENGAGEMENT"])
	stmts := &statementCounter{}
	pool := appPool(t, ctx, env["APP_DSN"], stmts)
	blobs, s3 := openBlobs(t, ctx, env)
	svc, err := evidence.NewService(postgres.NewEvidenceStore(pool), blobs, nopAudit{}, wallClock{}, randomIDs{prefix: "ev-"})
	if err != nil {
		t.Fatal(err)
	}
	stmts.reset()
	s3.reset()
	var durations []time.Duration
	perKind := map[string]time.Duration{}
	start := time.Now()
	capture := func(kind, name string, body []byte) {
		t0 := time.Now()
		if _, err := svc.CaptureArtifact(ctx, engID, "reviewer", kind, name, body, ""); err != nil {
			t.Fatalf("capture %s: %v", name, err)
		}
		d := time.Since(t0)
		durations = append(durations, d)
		perKind[kind] += d
	}
	for i := 0; i < texts; i++ {
		capture("http", fmt.Sprintf("request-%03d.txt", i), studyText(i))
	}
	for i := 0; i < studyImages; i++ {
		capture("screenshot", fmt.Sprintf("shot-%03d.png", i), studyPNG(i))
	}
	total := time.Since(start)
	var spent time.Duration
	for _, d := range durations {
		spent += d
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	reqs, in, out := s3.snapshot()
	res := captureResult{
		Label: env["LABEL"], Engagement: engID.String(), Texts: texts, Images: studyImages,
		TotalMillis:  float64(total.Microseconds()) / 1000,
		CaptureMs:    float64(spent.Microseconds()) / 1000,
		MedianMicros: float64(durations[len(durations)/2].Nanoseconds()) / 1000,
		Statements:   stmts.queries.Load(), Batched: stmts.batched.Load(),
		S3Requests: reqs, S3BytesIn: in, S3BytesOut: out, PerKindMs: map[string]float64{},
	}
	for k, v := range perKind {
		res.PerKindMs[k] = float64(v.Microseconds()) / 1000
	}
	writeResult(t, env["OUT"], res)
}
