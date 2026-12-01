package sourceartifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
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
	// A real S3-compatible store when one is configured (make docker-up starts versitygw on :9000).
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

// TestDiscardPublishedRemovesOnlyItsOwnCapture: the compensation of a failed attachment deletes the
// capture only while its manifest is the one this publication wrote.
func TestDiscardPublishedRemovesOnlyItsOwnCapture(t *testing.T) {
	ctx := context.Background()
	tree := writeTree(t, map[string]string{"a.go": "package a\n"})
	for _, b := range backends(t) {
		t.Run(b.name, func(t *testing.T) {
			publisher := b.store.(ports.ProjectSourceArtifactPublisher)
			capture, err := b.store.Capture(ctx, "tenant", "project", "analysis", tree)
			if err != nil {
				t.Fatal(err)
			}
			if err := publisher.DiscardPublished(ctx, "tenant", "project", "analysis", "sha256:someone-else"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.store.Load(ctx, "tenant", "project", "analysis", "a.go"); err != nil {
				t.Fatalf("a mismatched discard removed the capture: %v", err)
			}
			if err := publisher.DiscardPublished(ctx, "tenant", "project", "analysis", capture.Manifest.Digest); err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.store.Load(ctx, "tenant", "project", "analysis", "a.go"); !errors.Is(err, ErrNotRetained) {
				t.Fatalf("own discard kept the capture: %v", err)
			}
		})
	}
}

// failingCreate fails creating keys that end in failSuffix, as a publication interrupted mid-way.
type failingCreate struct {
	*blob.Memory
	failSuffix string
	onFail     func()
}

func (f failingCreate) CreateObject(ctx context.Context, key string, src io.Reader, size int64) error {
	if strings.HasSuffix(key, f.failSuffix) {
		if f.onFail != nil {
			f.onFail()
		}
		return errors.New("connection reset")
	}
	return f.Memory.CreateObject(ctx, key, src, size)
}

// TestAFailedPublicationDeletesNoBlob: an interrupted publication leaves the blobs it created, because a
// concurrent publication of the same analysis may list them; the one that completes reads them back.
func TestAFailedPublicationDeletesNoBlob(t *testing.T) {
	ctx := context.Background()
	memory := blob.NewMemory()
	tree := writeTree(t, map[string]string{"a.go": "package shared\n", "b.go": "package b\n"})
	digestB := sha256Hex([]byte("package b\n"))
	winner, err := NewObjects(memory, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The winner publishes completely while the interrupted publication is between its blobs: it finds
	// a.go already created by the other, creates b.go, and claims the manifest.
	var winnerErr error
	interrupted, err := NewObjects(failingCreate{Memory: memory, failSuffix: digestB + ".gz", onFail: func() {
		_, winnerErr = winner.Capture(ctx, "tenant", "project", "analysis", tree)
	}}, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interrupted.Capture(ctx, "tenant", "project", "analysis", tree); err == nil {
		t.Fatal("the interrupted publication succeeded")
	}
	if winnerErr != nil {
		t.Fatal(winnerErr)
	}
	for _, path := range []string{"a.go", "b.go"} {
		if _, _, err := winner.Load(ctx, "tenant", "project", "analysis", path); err != nil {
			t.Fatalf("%s after an interrupted concurrent publication: %v", path, err)
		}
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type failingList struct{ *blob.Memory }

func (failingList) ListObjects(context.Context, string) ([]ports.ObjectInfo, error) {
	return nil, errors.New("list unavailable")
}

// TestAFailedBackgroundSweepIsReported: nothing waits for the write path's retention sweep, so its
// failure reaches the handler instead of vanishing, and the write that started it still succeeds.
func TestAFailedBackgroundSweepIsReported(t *testing.T) {
	objects, err := NewObjects(failingList{blob.NewMemory()}, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	objects.SetRetention(time.Hour)
	failures := make(chan error, 1)
	objects.SetSweepErrorHandler(func(err error) { failures <- err })
	if _, err := objects.Capture(context.Background(), "tenant", "project", "analysis", writeTree(t, map[string]string{"a.go": "package a\n"})); err != nil {
		t.Fatalf("a failed sweep failed the write: %v", err)
	}
	select {
	case err := <-failures:
		if err == nil || !strings.Contains(err.Error(), "list unavailable") {
			t.Fatalf("sweep error = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the failed sweep was never reported")
	}
}

// interruptedWalk streams like an S3 listing but fails once it has handed out limit objects in one walk,
// as a sweep that runs out of time does.
type interruptedWalk struct {
	*blob.Memory
	limit   int
	visited *[]string
}

func (w interruptedWalk) WalkObjects(ctx context.Context, prefix, startAfter string, fn func(ports.ObjectInfo) error) error {
	objects, err := w.ListObjects(ctx, prefix)
	if err != nil {
		return err
	}
	handed := 0
	for _, object := range objects {
		if object.Key <= startAfter {
			continue
		}
		if handed == w.limit {
			return context.DeadlineExceeded
		}
		handed++
		*w.visited = append(*w.visited, object.Key)
		if err := fn(object); err != nil {
			return err
		}
	}
	return nil
}

// TestASweepCutShortResumesAfterTheLastSettledCapture: a store too large for one sweep is covered across
// several, each settling whole captures and never revisiting one an earlier sweep settled.
func TestASweepCutShortResumesAfterTheLastSettledCapture(t *testing.T) {
	ctx := context.Background()
	memory := blob.NewMemory()
	var visited []string
	objects, err := NewObjects(interruptedWalk{Memory: memory, limit: 4, visited: &visited}, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tree := writeTree(t, map[string]string{"a.go": "package a\n"})
	ids := []string{"a1", "a2", "a3", "a4"}
	for _, id := range ids {
		if _, err := objects.Capture(ctx, "tenant", "project", id, tree); err != nil {
			t.Fatal(err)
		}
	}
	all, err := memory.ListObjects(ctx, "project-source/")
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range all {
		memory.SetModified(object.Key, time.Now().Add(-48*time.Hour))
	}
	// Fresh captures stay; a sweep that restarted from the beginning would walk them again every time.
	fresh := []string{"f1", "f2", "f3", "f4"}
	for _, id := range fresh {
		if _, err := objects.Capture(ctx, "tenant", "project", id, tree); err != nil {
			t.Fatal(err)
		}
	}
	visited = nil
	before := time.Now().Add(-24 * time.Hour)
	sweeps := 0
	for {
		sweeps++
		err := objects.CleanupExpired(ctx, before)
		if err == nil {
			break
		}
		if !errors.Is(err, context.DeadlineExceeded) || sweeps > 10 {
			t.Fatalf("sweep %d = %v", sweeps, err)
		}
	}
	// Each capture is two objects, so four per walk settles one capture and starts the next.
	if sweeps < 5 {
		t.Fatalf("sweeps = %d; the store fit in one walk, so this test exercises nothing", sweeps)
	}
	for _, id := range ids {
		if _, _, err := objects.Load(ctx, "tenant", "project", id, "a.go"); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
			t.Fatalf("%s survived the sweeps: %v", id, err)
		}
	}
	for _, id := range fresh {
		if _, _, err := objects.Load(ctx, "tenant", "project", id, "a.go"); err != nil {
			t.Fatalf("fresh capture %s was swept: %v", id, err)
		}
	}
	seen := map[string]int{}
	for _, key := range visited {
		seen[key]++
	}
	for key, count := range seen {
		if count > 2 {
			t.Fatalf("%s visited %d times; a settled capture was walked again", key, count)
		}
	}
	if objects.sweepCursor != "" {
		t.Fatalf("cursor after a complete pass = %q, want a fresh start", objects.sweepCursor)
	}
}

// failingDeleteOnce refuses the first delete, as an object store that times out once does.
type failingDeleteOnce struct {
	*blob.Memory
	failed *bool
}

func (f failingDeleteOnce) DeleteObject(ctx context.Context, key string) error {
	if !*f.failed {
		*f.failed = true
		return errors.New("delete unavailable")
	}
	return f.Memory.DeleteObject(ctx, key)
}

// TestASweepWhoseDeleteFailsRetriesThatCapture: the cursor moves past a capture only once it is settled,
// so a capture whose delete failed is swept again next time.
func TestASweepWhoseDeleteFailsRetriesThatCapture(t *testing.T) {
	ctx := context.Background()
	memory := blob.NewMemory()
	failed := false
	objects, err := NewObjects(failingDeleteOnce{Memory: memory, failed: &failed}, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objects.Capture(ctx, "tenant", "project", "old", writeTree(t, map[string]string{"a.go": "package a\n"})); err != nil {
		t.Fatal(err)
	}
	all, err := memory.ListObjects(ctx, "project-source/")
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range all {
		memory.SetModified(object.Key, time.Now().Add(-48*time.Hour))
	}
	before := time.Now().Add(-24 * time.Hour)
	if err := objects.CleanupExpired(ctx, before); err == nil {
		t.Fatal("a sweep whose delete failed reported success")
	}
	if err := objects.CleanupExpired(ctx, before); err != nil {
		t.Fatal(err)
	}
	if _, _, err := objects.Load(ctx, "tenant", "project", "old", "a.go"); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
		t.Fatalf("the capture whose delete failed was skipped by the next sweep: %v", err)
	}
}

// TestTheListingWalkStartsAfterTheCursor: a store without a native walk is walked from one listing, and
// the walk still resumes strictly after the cursor.
func TestTheListingWalkStartsAfterTheCursor(t *testing.T) {
	ctx := context.Background()
	memory := blob.NewMemory()
	objects, err := NewObjects(memory, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"k/c", "k/a", "k/b"} {
		if err := memory.CreateObject(ctx, key, strings.NewReader("x"), 1); err != nil {
			t.Fatal(err)
		}
	}
	var walked []string
	if err := objects.walk(ctx, "k/", "k/a", func(object ports.ObjectInfo) error {
		walked = append(walked, object.Key)
		return nil
	}); err != nil || strings.Join(walked, ",") != "k/b,k/c" {
		t.Fatalf("walk after k/a = %v, %v", walked, err)
	}
}

// refusingDelete refuses every delete under one prefix, as an object lock or a deny policy does.
type refusingDelete struct {
	*blob.Memory
	refused string
}

func (r refusingDelete) DeleteObject(ctx context.Context, key string) error {
	if strings.HasPrefix(key, r.refused) {
		return errors.New("access denied")
	}
	return r.Memory.DeleteObject(ctx, key)
}

// TestACaptureThatCannotBeDeletedDoesNotStopTheSweep: the sweep reports the stuck capture and still
// expires every other one in the same pass.
func TestACaptureThatCannotBeDeletedDoesNotStopTheSweep(t *testing.T) {
	ctx := context.Background()
	memory := blob.NewMemory()
	probe, err := NewObjects(memory, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The stuck capture must come first in key order, or a sweep that stopped at it would still look fine.
	ids := []string{"b0", "b1", "b2", "b3", "b4", "b5"}
	sort.Slice(ids, func(i, j int) bool {
		return probe.analysisKey("tenant", "project", ids[i], "") < probe.analysisKey("tenant", "project", ids[j], "")
	})
	stuck := probe.analysisKey("tenant", "project", ids[0], "")
	objects, err := NewObjects(refusingDelete{Memory: memory, refused: stuck}, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tree := writeTree(t, map[string]string{"a.go": "package a\n"})
	for _, id := range ids {
		if _, err := objects.Capture(ctx, "tenant", "project", id, tree); err != nil {
			t.Fatal(err)
		}
	}
	all, err := memory.ListObjects(ctx, "project-source/")
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range all {
		memory.SetModified(object.Key, time.Now().Add(-48*time.Hour))
	}
	if err := objects.CleanupExpired(ctx, time.Now().Add(-24*time.Hour)); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("sweep = %v, want the stuck capture reported", err)
	}
	for _, id := range ids[1:] {
		if _, _, err := objects.Load(ctx, "tenant", "project", id, "a.go"); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
			t.Fatalf("%s survived a sweep that was stuck on another capture: %v", id, err)
		}
	}
}
