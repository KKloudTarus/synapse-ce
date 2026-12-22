package projectarchive

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/file"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func zipArchive(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("module example.com/upload\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// workerChain wires what a worker runs: this acquirer in front of the floor in front of the real
// archive acquirer, with the worker's own upload directory as the only archive root.
func workerChain(t *testing.T, objects ports.ObjectStore, dir string) ports.Acquirer {
	t.Helper()
	floor, err := acquire.NewTargetFloor(nil, []string{dir}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := NewAcquirer(acquire.GuardPaths(acquire.New(), floor), objects, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

// saveOnAPI stores an upload the way the API does and then removes the API's file, so the path the
// binding records exists on no host the worker can see.
func saveOnAPI(t *testing.T, objects ports.ObjectStore, tenantID, projectID shared.ID) string {
	t.Helper()
	store, err := NewStore(file.NewProjectArchiveStore(t.TempDir(), 0), objects)
	if err != nil {
		t.Fatal(err)
	}
	path, err := store.Save(context.Background(), tenantID, projectID, "source.zip", bytes.NewReader(zipArchive(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	return path
}

// objectBackends returns the in-memory store and, when SYNAPSE_TEST_MINIO_ENDPOINT is set (make
// docker-up starts an S3-compatible store on :9000), the real S3 adapter the API and worker use.
func objectBackends(t *testing.T) map[string]ports.ObjectStore {
	t.Helper()
	out := map[string]ports.ObjectStore{"memory": blob.NewMemory()}
	if endpoint := os.Getenv("SYNAPSE_TEST_MINIO_ENDPOINT"); endpoint != "" {
		remote, err := blob.NewMinIO(context.Background(), blob.Config{Endpoint: endpoint, Bucket: "project-archive-test",
			AccessKey: os.Getenv("SYNAPSE_TEST_MINIO_ACCESS_KEY"), SecretKey: os.Getenv("SYNAPSE_TEST_MINIO_SECRET_KEY")})
		if err != nil {
			t.Fatalf("minio: %v", err)
		}
		out["minio"] = remote
	}
	return out
}

func TestWorkerWithoutSharedDirectoryAnalysesUploadedArchive(t *testing.T) {
	for name, objects := range objectBackends(t) {
		t.Run(name, func(t *testing.T) {
			tenantID := shared.ID("tenant-" + strings.ReplaceAll(t.Name(), "/", "-") + "-" + time.Now().Format("150405.000000"))
			recorded := saveOnAPI(t, objects, tenantID, "p-1")
			t.Cleanup(func() { _ = objects.DeleteObject(context.Background(), Key(tenantID, "p-1", ".zip")) })
			// A fresh worker host has not created its upload directory yet.
			workerDir := filepath.Join(t.TempDir(), "project-uploads")

			ctx := shared.WithTenant(context.Background(), tenantID)
			ws, err := workerChain(t, objects, workerDir).Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetArchive, Value: recorded})
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			got, err := os.ReadFile(filepath.Join(ws.Dir, "go.mod"))
			if err != nil || !strings.Contains(string(got), "example.com/upload") {
				t.Fatalf("workspace go.mod = %q, err = %v", got, err)
			}
			if err := ws.Cleanup(); err != nil {
				t.Fatalf("cleanup: %v", err)
			}
			left, err := os.ReadDir(workerDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(left) != 0 {
				t.Fatalf("fetched archive left in the worker's upload directory: %v", left)
			}
			// Another tenant naming the same Project cannot read the copy.
			_, err = workerChain(t, objects, workerDir).Acquire(shared.WithTenant(context.Background(), tenantID+"-other"), ports.AcquireRequest{Kind: ports.TargetArchive, Value: recorded})
			if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "neither on this host nor in object storage") {
				t.Fatalf("other tenant: err = %v, want not found", err)
			}
		})
	}
}

func TestWorkerRefusesAnotherTenantsArchive(t *testing.T) {
	objects := blob.NewMemory()
	recorded := saveOnAPI(t, objects, "tenant-a", "p-1")
	ctx := shared.WithTenant(context.Background(), "tenant-b")
	_, err := workerChain(t, objects, t.TempDir()).Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetArchive, Value: recorded})
	if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "neither on this host nor in object storage") {
		t.Fatalf("err = %v, want the other tenant's archive not found", err)
	}
}

func TestWorkerNeedsATenantToFetch(t *testing.T) {
	objects := blob.NewMemory()
	recorded := saveOnAPI(t, objects, "tenant-a", "p-1")
	_, err := workerChain(t, objects, t.TempDir()).Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetArchive, Value: recorded})
	if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "tenant context") {
		t.Fatalf("err = %v, want a missing tenant refused", err)
	}
}

func TestWorkerWithoutObjectStorageNamesTheSettings(t *testing.T) {
	recorded := filepath.Join(t.TempDir(), "p-1.zip")
	ctx := shared.WithTenant(context.Background(), "tenant-a")
	_, err := workerChain(t, nil, t.TempDir()).Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetArchive, Value: recorded})
	if !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("err = %v, want a validation error", err)
	}
	for _, setting := range []string{"SYNAPSE_PROJECT_UPLOAD_DIR", "SYNAPSE_BLOB_ENDPOINT"} {
		if !strings.Contains(err.Error(), setting) {
			t.Fatalf("err = %v, want it to name %s", err, setting)
		}
	}
}

// A shared directory keeps working exactly as before: the file on disk is used and object storage
// is never read.
func TestSharedDirectoryIsReadInPlace(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "p-1.zip")
	if err := os.WriteFile(local, zipArchive(t), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(context.Background(), "tenant-a")
	ws, err := workerChain(t, failingObjects{}, dir).Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetArchive, Value: local})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	_ = ws.Cleanup()
}

func TestOtherRequestsPassThroughUnchanged(t *testing.T) {
	next := &recordingAcquirer{}
	a, err := NewAcquirer(next, failingObjects{}, t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(context.Background(), "tenant-a")
	for _, req := range []ports.AcquireRequest{
		{Kind: ports.TargetGit, Value: "https://example.com/r.git"},
		{Kind: ports.TargetArchive, Value: "/missing/notes.txt"},
		{Kind: ports.TargetArchive, Value: "/missing/../etc/.zip"},
		{Kind: ports.TargetArchive, Value: "relative/p-1.zip"},
	} {
		if _, err := a.Acquire(ctx, req); err != nil {
			t.Fatalf("%+v: %v", req, err)
		}
		if last := next.requests[len(next.requests)-1]; last.Value != req.Value {
			t.Fatalf("request rewritten: %q -> %q", req.Value, last.Value)
		}
	}
}

func TestOversizedObjectIsRefused(t *testing.T) {
	objects := blob.NewMemory()
	payload := zipArchive(t)
	if err := objects.PutObject(context.Background(), Key("tenant-a", "p-1", ".zip"), bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	a, err := NewAcquirer(&recordingAcquirer{}, objects, dir, int64(len(payload)-1))
	if err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(context.Background(), "tenant-a")
	_, err = a.Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetArchive, Value: "/elsewhere/p-1.zip"})
	if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want the oversized object refused", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("partial fetch left behind: %v", left)
	}
}

func TestSaveRemovesTheLocalFileWhenTheCopyFails(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(file.NewProjectArchiveStore(dir, 0), failingObjects{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(context.Background(), "tenant-a", "p-1", "source.zip", bytes.NewReader(zipArchive(t))); err == nil {
		t.Fatal("save succeeded with a failing object store")
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("local archive kept after a failed copy: %v", left)
	}
}

func TestDeleteRemovesTheLocalFileAndTheCopy(t *testing.T) {
	objects := blob.NewMemory()
	dir := t.TempDir()
	store, err := NewStore(file.NewProjectArchiveStore(dir, 0), objects)
	if err != nil {
		t.Fatal(err)
	}
	path, err := store.Save(context.Background(), "tenant-a", "p-1", "source.zip", bytes.NewReader(zipArchive(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(context.Background(), "tenant-a", "p-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("local archive still exists: %v", err)
	}
	if _, err := objects.OpenObject(context.Background(), Key("tenant-a", "p-1", ".zip")); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("object copy still exists: %v", err)
	}
}

func TestKeyHidesBothIDs(t *testing.T) {
	key := Key("tenant/../a", "p-1", ".tar.gz")
	if strings.Contains(key, "tenant") || strings.Contains(key, "p-1") || strings.Count(key, "/") != 3 || !strings.HasSuffix(key, ".tar.gz") {
		t.Fatalf("key = %q", key)
	}
	if Key("tenant-a", "p-1", ".zip") == Key("tenant-b", "p-1", ".zip") {
		t.Fatal("two tenants share one key")
	}
}

type recordingAcquirer struct{ requests []ports.AcquireRequest }

func (r *recordingAcquirer) Acquire(_ context.Context, req ports.AcquireRequest) (*ports.Workspace, error) {
	r.requests = append(r.requests, req)
	return &ports.Workspace{}, nil
}

type failingObjects struct{}

func (failingObjects) PutObject(context.Context, string, io.Reader, int64) error {
	return errors.New("object storage unavailable")
}

func (failingObjects) OpenObject(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("object storage unavailable")
}

func (failingObjects) DeleteObject(context.Context, string) error {
	return errors.New("object storage unavailable")
}
