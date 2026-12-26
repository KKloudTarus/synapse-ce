// Package exhibitstudy times report exhibit selection on a real PostgreSQL database and an
// S3-compatible object store. Every test here is opt-in: it runs only when
// SYNAPSE_EXHIBIT_STUDY_MODE names it, and study.py drives the phases one process at a time so
// each export is measured in its own process with fixed CPU and memory limits.
//
//	SYNAPSE_EXHIBIT_STUDY_MODE       seed | capture | ledger | export | cleanup
//	SYNAPSE_EXHIBIT_STUDY_ADMIN_DSN  owner DSN, used to migrate, grant and inspect
//	SYNAPSE_EXHIBIT_STUDY_APP_DSN    NOBYPASSRLS runtime DSN the measured code connects with
//	SYNAPSE_EXHIBIT_STUDY_S3         host:port of the object store
//	SYNAPSE_EXHIBIT_STUDY_S3_KEY     access key; the secret is read from SYNAPSE_EXHIBIT_STUDY_S3_SECRET
//	SYNAPSE_EXHIBIT_STUDY_BUCKET     dedicated bucket for the study
//	SYNAPSE_EXHIBIT_STUDY_OUT        JSON file the test writes its measurements to
//
// common_test.go and capture_test.go compile against releases older than the sealed content
// type, so study.py can build the capture phase from an earlier revision for the legacy ledger.
package exhibitstudy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const studyTenant shared.ID = "exhibit-study"

func studyEnv(t *testing.T, mode string) map[string]string {
	t.Helper()
	if os.Getenv("SYNAPSE_EXHIBIT_STUDY_MODE") != mode {
		t.Skipf("set SYNAPSE_EXHIBIT_STUDY_MODE=%s to run this phase", mode)
	}
	out := map[string]string{}
	for _, k := range []string{"ADMIN_DSN", "APP_DSN", "S3", "S3_KEY", "S3_SECRET", "BUCKET", "OUT", "ENGAGEMENT", "TEXTS", "FORMAT", "TYPE", "LABEL"} {
		out[k] = os.Getenv("SYNAPSE_EXHIBIT_STUDY_" + k)
	}
	return out
}

func writeResult(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if path == "" {
		t.Log(string(data))
		return
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// statementCounter counts every statement a pool sends: simple queries and Exec calls, and each
// statement inside a pipelined batch.
type statementCounter struct {
	queries atomic.Int64
	batched atomic.Int64
}

func (c *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.queries.Add(1)
	return ctx
}
func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (*statementCounter) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (c *statementCounter) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {
	c.batched.Add(1)
}
func (*statementCounter) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

func (c *statementCounter) reset() { c.queries.Store(0); c.batched.Store(0) }

// appPool opens the runtime pool the measured code uses, with one connection unless the DSN
// sets pool_max_conns, and the same session setting the production pool sets.
func appPool(t *testing.T, ctx context.Context, dsn string, tracer *statementCounter) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	cfg.MinConns = 1
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["app.siem_capture_enabled"] = "on"
	if tracer != nil {
		cfg.ConnConfig.Tracer = tracer
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// s3Counter fronts the object store with a reverse proxy that counts requests by method and the
// bytes each direction moves. SigV4 signs the Host header the client sent, and the proxy keeps
// it, so the store accepts the forwarded requests.
type s3Counter struct {
	mu       sync.Mutex
	byMethod map[string]int
	bytesIn  int64 // response bodies read from the store
	bytesOut int64 // request bodies sent to the store
}

type countingBody struct {
	io.ReadCloser
	n *int64
	c *s3Counter
}

func (b countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.c.mu.Lock()
	*b.n += int64(n)
	b.c.mu.Unlock()
	return n, err
}

func (c *s3Counter) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byMethod, c.bytesIn, c.bytesOut = map[string]int{}, 0, 0
}

func (c *s3Counter) snapshot() (map[string]int, int64, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.byMethod))
	for k, v := range c.byMethod {
		out[k] = v
	}
	return out, c.bytesIn, c.bytesOut
}

func startS3Counter(t *testing.T, target string) (*s3Counter, string) {
	t.Helper()
	u, err := url.Parse("http://" + target)
	if err != nil {
		t.Fatal(err)
	}
	c := &s3Counter{byMethod: map[string]int{}}
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.ModifyResponse = func(resp *http.Response) error {
		resp.Body = countingBody{ReadCloser: resp.Body, n: &c.bytesIn, c: c}
		return nil
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		kind := r.Method
		if r.URL.RawQuery != "" && r.Method == http.MethodGet {
			kind = "GET?" + queryKeys(r.URL.RawQuery)
		}
		c.byMethod[kind]++
		c.mu.Unlock()
		if r.Body != nil {
			r.Body = countingBody{ReadCloser: r.Body, n: &c.bytesOut, c: c}
		}
		proxy.ServeHTTP(w, r)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return c, ln.Addr().String()
}

// queryKeys names a request by its sorted query keys, so a listing or location lookup always
// gets the same label instead of whichever key map iteration yields first.
func queryKeys(raw string) string {
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) == 0 {
		return "query"
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, "&")
}

func openBlobs(t *testing.T, ctx context.Context, env map[string]string) (*blob.MinIO, *s3Counter) {
	t.Helper()
	counter, addr := startS3Counter(t, env["S3"])
	store, err := blob.NewMinIO(ctx, blob.Config{Endpoint: addr, AccessKey: env["S3_KEY"], SecretKey: env["S3_SECRET"], Bucket: env["BUCKET"]})
	if err != nil {
		t.Fatal(err)
	}
	return store, counter
}

type nopAudit struct{}

func (nopAudit) Record(context.Context, ports.AuditEntry) error { return nil }

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now().UTC() }

type randomIDs struct{ prefix string }

func (r randomIDs) NewID() shared.ID {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return shared.ID(r.prefix + hex.EncodeToString(b[:]))
}

// studyPNG returns a distinct 96x96 RGBA PNG for index i. The pattern depends on i, so every
// capture has its own digest, and the noise keeps the file near the size of a small screenshot.
func studyPNG(i int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, 96, 96))
	seed := uint32(i*2654435761 + 1)
	for y := 0; y < 96; y++ {
		for x := 0; x < 96; x++ {
			seed ^= seed << 13
			seed ^= seed >> 17
			seed ^= seed << 5
			img.Set(x, y, color.RGBA{R: uint8(seed), G: uint8(seed >> 8), B: uint8(i), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func studyText(i int) []byte {
	return []byte(fmt.Sprintf("GET /item/%d HTTP/1.1\r\nHost: example.test\r\n\r\n", i))
}

func tenantCtx() context.Context {
	return shared.WithTenant(context.Background(), studyTenant)
}

func TestQueryKeys(t *testing.T) {
	for raw, want := range map[string]string{
		"location=":                              "location",
		"list-type=2&prefix=ev%2F&delimiter=%2F": "delimiter&list-type&prefix",
		"prefix=ev%2F&delimiter=%2F&list-type=2": "delimiter&list-type&prefix",
		"%zz":                                    "query",
	} {
		if got := queryKeys(raw); got != want {
			t.Errorf("queryKeys(%q) = %q, want %q", raw, got, want)
		}
	}
}
