package sourceartifact

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type backend struct {
	name  string
	store ports.ProjectSourceArtifactStore
}

func backends(t *testing.T) []backend {
	t.Helper()
	memory, err := NewObjects(blob.NewMemory(), "project-source", 1<<10, 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	fsObjects, err := blob.NewFilesystem(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsObjects.Close() })
	onDisk, err := NewObjects(fsObjects, "project-source", 1<<10, 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	out := []backend{
		{"local", New(t.TempDir(), 1<<10, 100, 1<<20)},
		{"objects-memory", memory},
		{"objects-filesystem", onDisk},
	}
	// A real S3-compatible store when one is configured (make docker-up starts MinIO on :9000).
	if endpoint := os.Getenv("SYNAPSE_TEST_MINIO_ENDPOINT"); endpoint != "" {
		bucket := "source-artifact-test"
		remote, err := blob.NewMinIO(context.Background(), blob.Config{Endpoint: endpoint, Bucket: bucket,
			AccessKey: os.Getenv("SYNAPSE_TEST_MINIO_ACCESS_KEY"), SecretKey: os.Getenv("SYNAPSE_TEST_MINIO_SECRET_KEY")})
		if err != nil {
			t.Fatalf("minio: %v", err)
		}
		prefix := "project-source-" + strings.ReplaceAll(t.Name(), "/", "-") + "-" + time.Now().Format("150405.000000")
		store, err := NewObjects(remote, prefix, 1<<10, 100, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, backend{"objects-minio", store})
	}
	return out
}

// TestSourceStoresShareOneContract (#1559 section 3): the object-backed store retains, serves, refuses
// and deletes exactly as the local store does, so moving a capture between them changes nothing a reader
// can observe.
func TestSourceStoresShareOneContract(t *testing.T) {
	ctx := context.Background()
	tree := writeTree(t, map[string]string{
		"src/main.go":    "package main\n\nfunc main() {}\n",
		"src/big.txt":    strings.Repeat("x", 2<<10),
		"bin/tool.bin":   "\x00\x01\x02",
		".git/HEAD":      "ref: refs/heads/main\n",
		"docs/readme.md": "# readme\n",
	})
	for _, b := range backends(t) {
		t.Run(b.name, func(t *testing.T) {
			capture, err := b.store.Capture(ctx, "tenant", "project", "analysis-1", tree)
			if err != nil {
				t.Fatalf("capture: %v", err)
			}
			if !capture.Capabilities.Source.Available || capture.Manifest.Digest == "" {
				t.Fatalf("capture = %+v", capture)
			}
			data, file, err := b.store.Load(ctx, "tenant", "project", "analysis-1", "src/main.go")
			if err != nil || string(data) != "package main\n\nfunc main() {}\n" || file.Lines != 3 {
				t.Fatalf("load main.go = %q %+v %v", data, file, err)
			}
			if _, _, err := b.store.Load(ctx, "tenant", "project", "analysis-1", "src/big.txt"); !errors.Is(err, projectanalysis.ErrSourceLimit) {
				t.Fatalf("oversized file = %v, want ErrSourceLimit", err)
			}
			if _, _, err := b.store.Load(ctx, "tenant", "project", "analysis-1", "bin/tool.bin"); !errors.Is(err, projectanalysis.ErrSourceUnsupported) {
				t.Fatalf("binary file = %v, want ErrSourceUnsupported", err)
			}
			if _, _, err := b.store.Load(ctx, "tenant", "project", "analysis-1", ".git/HEAD"); !errors.Is(err, ErrNotRetained) {
				t.Fatalf(".git = %v, want not retained", err)
			}
			if _, _, err := b.store.Load(ctx, "tenant", "project", "analysis-1", "../etc/passwd"); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("traversal = %v, want ErrValidation", err)
			}
			if _, _, err := b.store.Load(ctx, "other-tenant", "project", "analysis-1", "src/main.go"); !errors.Is(err, ErrNotRetained) {
				t.Fatalf("another tenant read the capture: %v", err)
			}
			if again, err := b.store.Capture(ctx, "tenant", "project", "analysis-1", tree); !errors.Is(err, shared.ErrConflict) || again.Capabilities.Source.Reason != projectanalysis.UnavailableAlreadyRetained {
				t.Fatalf("second capture = %+v, %v", again, err)
			}
			base, err := b.store.CaptureBase(ctx, "tenant", "project", "analysis-1", map[string][]byte{"src/main.go": []byte("package main\n")})
			if err != nil || len(base.Files) != 1 {
				t.Fatalf("base = %+v, %v", base, err)
			}
			if data, _, err := b.store.LoadBase(ctx, "tenant", "project", "analysis-1", "src/main.go"); err != nil || string(data) != "package main\n" {
				t.Fatalf("load base = %q %v", data, err)
			}
			if err := b.store.DeleteAnalysis(ctx, "tenant", "project", "analysis-1"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.store.Load(ctx, "tenant", "project", "analysis-1", "src/main.go"); !errors.Is(err, ErrNotRetained) {
				t.Fatalf("load after delete = %v", err)
			}
			if _, err := b.store.Capture(ctx, "tenant", "project", "analysis-2", tree); err != nil {
				t.Fatal(err)
			}
			if err := b.store.DeleteProject(ctx, "tenant", "project"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.store.Load(ctx, "tenant", "project", "analysis-2", "src/main.go"); !errors.Is(err, ErrNotRetained) {
				t.Fatalf("load after project delete = %v", err)
			}
		})
	}
}

// TestObjectsDetectTamperingAndExpireOldCaptures: a blob whose bytes changed is an integrity failure, and
// expiry removes captures by age only.
func TestObjectsDetectTamperingAndExpireOldCaptures(t *testing.T) {
	ctx := context.Background()
	objects := blob.NewMemory()
	store, err := NewObjects(objects, "project-source", 1<<10, 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	tree := writeTree(t, map[string]string{"a.go": "package a\n"})
	capture, err := store.Capture(ctx, "tenant", "project", "old", tree)
	if err != nil {
		t.Fatal(err)
	}
	blobKey := store.analysisKey("tenant", "project", "old", "") + "blobs/" + capture.Manifest.Files[0].Digest + ".gz"
	forged, err := gzipBytes([]byte("package b\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := objects.Put(ctx, blobKey, forged); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Load(ctx, "tenant", "project", "old", "a.go"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered blob = %v, want integrity failure", err)
	}
	if _, err := store.Capture(ctx, "tenant", "project", "new", tree); err != nil {
		t.Fatal(err)
	}
	listed, err := objects.ListObjects(ctx, store.analysisKey("tenant", "project", "old", ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range listed {
		objects.SetModified(object.Key, time.Now().Add(-48*time.Hour))
	}
	if err := store.CleanupExpired(ctx, time.Now().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Load(ctx, "tenant", "project", "old", "a.go"); !errors.Is(err, ErrNotRetained) {
		t.Fatalf("old capture after expiry = %v", err)
	}
	if _, _, err := store.Load(ctx, "tenant", "project", "new", "a.go"); err != nil {
		t.Fatalf("new capture after expiry = %v", err)
	}
}

// TestNewObjectsRequiresListingAndAValidPrefix: deleting a capture needs listing; a prefix cannot escape.
func TestNewObjectsRequiresListingAndAValidPrefix(t *testing.T) {
	if _, err := NewObjects(nil, "project-source", 0, 0, 0); err == nil {
		t.Fatal("a nil object store must be refused")
	}
	for _, prefix := range []string{"", "../x", ".hidden", "a/../b"} {
		if _, err := NewObjects(blob.NewMemory(), prefix, 0, 0, 0); err == nil {
			t.Fatalf("prefix %q accepted", prefix)
		}
	}
}

// TestObjectsConcurrentPublishersHaveExactlyOneWinner: racing publications of one analysis leave one
// manifest, and every blob it lists is still readable after the losers clean up.
func TestObjectsConcurrentPublishersHaveExactlyOneWinner(t *testing.T) {
	ctx := context.Background()
	store, err := NewObjects(blob.NewMemory(), "project-source", 1<<10, 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	common := "package shared\n"
	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		tree := writeTree(t, map[string]string{"shared.go": common, "own.go": strings.Repeat("// line\n", i+1)})
		go func() {
			_, err := store.Capture(ctx, "tenant", "project", "analysis", tree)
			errs <- err
		}()
	}
	wins := 0
	for i := 0; i < n; i++ {
		if err := <-errs; err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("%d publications won, want exactly one", wins)
	}
	for _, path := range []string{"shared.go", "own.go"} {
		if _, _, err := store.Load(ctx, "tenant", "project", "analysis", path); err != nil {
			t.Fatalf("winning capture lost %s: %v", path, err)
		}
	}
}
