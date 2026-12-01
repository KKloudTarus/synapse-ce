package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

func TestMinIOCheckReadyUsesBucketProbe(t *testing.T) {
	headStatus := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/evidence/" {
			t.Errorf("unexpected readiness request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`))
		case http.MethodHead:
			w.WriteHeader(headStatus)
		default:
			t.Errorf("unexpected readiness request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{
		Creds: credentials.NewStaticV4("access", "secret", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &MinIO{client: client, bucket: "evidence"}
	if err := store.CheckReady(context.Background()); err != nil {
		t.Fatalf("reachable bucket should be ready: %v", err)
	}

	headStatus = http.StatusNotFound
	if err := store.CheckReady(context.Background()); err == nil {
		t.Fatal("missing bucket must not be ready")
	}

	server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := store.CheckReady(ctx); err == nil {
		t.Fatal("unreachable object store must not be ready")
	}
}

func TestReadOnlyMinIOStatsLegacyObjectByStreamingBytes(t *testing.T) {
	data := []byte("legacy object without checksum metadata")
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/evidence/":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`))
		case r.Method == http.MethodHead && r.URL.Path == "/evidence/":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/evidence/"+want:
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			_, _ = w.Write(data)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	store, err := NewReadOnlyMinIO(context.Background(), Config{
		Endpoint: strings.TrimPrefix(server.URL, "http://"), AccessKey: "access", SecretKey: "secret", Bucket: "evidence",
	})
	if err != nil {
		t.Fatalf("new read-only store: %v", err)
	}
	metadata, err := store.Stat(context.Background(), want)
	if err != nil {
		t.Fatalf("stat legacy object: %v", err)
	}
	if metadata.SHA256 != want {
		t.Fatalf("stat digest = %s, want %s", metadata.SHA256, want)
	}
	if err := store.Verify(context.Background(), want, want); err != nil {
		t.Fatalf("verify legacy object: %v", err)
	}
}

func TestReadOnlyMinIORejectsKeyWhoseBytesDoNotMatch(t *testing.T) {
	key := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/evidence/":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`))
		case r.Method == http.MethodHead && r.URL.Path == "/evidence/":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/evidence/"+key:
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			_, _ = w.Write([]byte("corrupted object bytes"))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	store, err := NewReadOnlyMinIO(context.Background(), Config{
		Endpoint: strings.TrimPrefix(server.URL, "http://"), AccessKey: "access", SecretKey: "secret", Bucket: "evidence",
	})
	if err != nil {
		t.Fatalf("new read-only store: %v", err)
	}
	if err := store.Verify(context.Background(), key, key); err == nil {
		t.Fatal("verification must not trust the content-address key")
	}
}

func TestReadOnlyMinIODoesNotExposePut(t *testing.T) {
	var _ interface {
		Stat(context.Context, string) (ObjectMetadata, error)
		Verify(context.Context, string, string) error
	} = (*ReadOnlyMinIO)(nil)
	if _, exposesPut := any((*ReadOnlyMinIO)(nil)).(interface {
		Put(context.Context, string, []byte) error
	}); exposesPut {
		t.Fatal("read-only MinIO must not expose Put")
	}
}

func TestNewClientAcceptsInstanceProfileCredentials(t *testing.T) {
	client, err := newClient(Config{Endpoint: "s3.us-east-1.amazonaws.com", Bucket: "evidence", UseSSL: true})
	if err != nil {
		t.Fatal(err)
	}
	if client == nil {
		t.Fatal("instance-profile client is required")
	}
}

func TestNewClientRejectsPartialStaticCredentials(t *testing.T) {
	for _, cfg := range []Config{
		{Endpoint: "s3.us-east-1.amazonaws.com", Bucket: "evidence", AccessKey: "access"},
		{Endpoint: "s3.us-east-1.amazonaws.com", Bucket: "evidence", SecretKey: "secret"},
	} {
		if _, err := newClient(cfg); err == nil {
			t.Fatal("partial static credentials must fail closed")
		}
	}
}

// TestMinIOCreateObjectAndListAgainstAServer exercises create-if-absent and listing on a real
// S3-compatible server when SYNAPSE_TEST_MINIO_ENDPOINT is set (make docker-up starts versitygw on :9000).
func TestMinIOCreateObjectAndListAgainstAServer(t *testing.T) {
	endpoint := os.Getenv("SYNAPSE_TEST_MINIO_ENDPOINT")
	if endpoint == "" {
		t.Skip("set SYNAPSE_TEST_MINIO_ENDPOINT to run against MinIO")
	}
	ctx := context.Background()
	store, err := NewMinIO(ctx, Config{Endpoint: endpoint, Bucket: "blob-create-test",
		AccessKey: os.Getenv("SYNAPSE_TEST_MINIO_ACCESS_KEY"), SecretKey: os.Getenv("SYNAPSE_TEST_MINIO_SECRET_KEY")})
	if err != nil {
		t.Fatal(err)
	}
	prefix := "create-" + time.Now().Format("150405.000000000") + "/"
	if err := store.CreateObject(ctx, prefix+"a", strings.NewReader("one"), 3); err != nil {
		t.Fatalf("first create: %v", err)
	}
	if err := store.CreateObject(ctx, prefix+"a", strings.NewReader("two"), 3); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("second create = %v, want ErrConflict", err)
	}
	if err := store.PutObject(ctx, prefix+"b/c", strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	listed, err := store.ListObjects(ctx, prefix)
	if err != nil || len(listed) != 2 || listed[0].Key != prefix+"a" || listed[1].Key != prefix+"b/c" || listed[0].Size != 3 {
		t.Fatalf("listed = %+v, %v", listed, err)
	}
	reader, err := store.OpenObject(ctx, prefix+"a")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(reader)
	_ = reader.Close()
	if string(data) != "one" {
		t.Fatalf("the first writer's bytes were replaced: %q", data)
	}
	var walked []string
	if err := store.WalkObjects(ctx, prefix, prefix+"a", func(object ports.ObjectInfo) error {
		walked = append(walked, object.Key)
		return nil
	}); err != nil || len(walked) != 1 || walked[0] != prefix+"b/c" {
		t.Fatalf("walk after the first key = %v, %v", walked, err)
	}
	stop := errors.New("stop")
	if err := store.WalkObjects(ctx, prefix, "", func(ports.ObjectInfo) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("walk stopped by fn = %v", err)
	}
	if err := store.DeleteObjects(ctx, []string{prefix + "a", prefix + "b/c", prefix + "never-written"}); err != nil {
		t.Fatalf("batch delete = %v", err)
	}
	if left, err := store.ListObjects(ctx, prefix); err != nil || len(left) != 0 {
		t.Fatalf("after batch delete = %+v, %v", left, err)
	}
}
