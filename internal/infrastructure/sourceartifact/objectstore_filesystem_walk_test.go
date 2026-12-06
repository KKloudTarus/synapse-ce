package sourceartifact

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// limitedFilesystemWalk is the filesystem store with its own streaming walk, cut short once it has
// handed out limit objects, as a sweep that runs out of time is.
type limitedFilesystemWalk struct {
	*blob.Filesystem
	limit   int
	visited *[]string
}

func (w limitedFilesystemWalk) WalkObjects(ctx context.Context, prefix, startAfter string, fn func(ports.ObjectInfo) error) error {
	handed := 0
	return w.Filesystem.WalkObjects(ctx, prefix, startAfter, func(object ports.ObjectInfo) error {
		if handed == w.limit {
			return context.DeadlineExceeded
		}
		handed++
		*w.visited = append(*w.visited, object.Key)
		return fn(object)
	})
}

// captureOnDisk captures ids into objects and, when old, ages every object of them on disk.
func captureOnDisk(t *testing.T, objects *Objects, store *blob.Filesystem, root string, ids []string, old bool) {
	t.Helper()
	ctx := context.Background()
	tree := writeTree(t, map[string]string{"a.go": "package a\n"})
	aged := time.Now().Add(-48 * time.Hour)
	for _, id := range ids {
		if _, err := objects.Capture(ctx, "tenant", "project", id, tree); err != nil {
			t.Fatal(err)
		}
		if !old {
			continue
		}
		listed, err := store.ListObjects(ctx, objects.analysisKey("tenant", "project", id, ""))
		if err != nil || len(listed) == 0 {
			t.Fatalf("objects of capture %s: %d, %v", id, len(listed), err)
		}
		for _, object := range listed {
			if err := os.Chtimes(filepath.Join(root, filepath.FromSlash(object.Key)), aged, aged); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func requireSwept(t *testing.T, objects *Objects, gone, kept []string) {
	t.Helper()
	for _, id := range gone {
		if _, _, err := objects.Load(context.Background(), "tenant", "project", id, "a.go"); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
			t.Fatalf("expired capture %s survived: %v", id, err)
		}
	}
	for _, id := range kept {
		if _, _, err := objects.Load(context.Background(), "tenant", "project", id, "a.go"); err != nil {
			t.Fatalf("fresh capture %s was swept: %v", id, err)
		}
	}
}

// The sweep deletes each expired capture as soon as the walk moves past it, so on the filesystem store
// the native walk reads directories whose earlier siblings were just emptied.
func TestASweepOverTheFilesystemStoreDeletesAsItWalks(t *testing.T) {
	root := t.TempDir()
	store, err := blob.NewFilesystem(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	objects, err := NewObjects(store, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	expired := []string{"a1", "a10", "a2"}
	fresh := []string{"a11", "a3"}
	captureOnDisk(t, objects, store, root, expired, true)
	captureOnDisk(t, objects, store, root, fresh, false)

	if err := objects.CleanupExpired(context.Background(), time.Now().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	requireSwept(t, objects, expired, fresh)
}

// A sweep cut short resumes from its cursor through the filesystem walk's startAfter, and never walks a
// capture an earlier sweep settled.
func TestASweepOverTheFilesystemStoreResumesAfterTheLastSettledCapture(t *testing.T) {
	root := t.TempDir()
	store, err := blob.NewFilesystem(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var visited []string
	objects, err := NewObjects(limitedFilesystemWalk{Filesystem: store, limit: 4, visited: &visited}, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	expired := []string{"a1", "a10", "a2", "a3"}
	fresh := []string{"f1", "f10", "f2", "f3"}
	captureOnDisk(t, objects, store, root, expired, true)
	captureOnDisk(t, objects, store, root, fresh, false)
	visited = nil

	sweeps := 0
	for {
		sweeps++
		err := objects.CleanupExpired(context.Background(), time.Now().Add(-24*time.Hour))
		if err == nil {
			break
		}
		if !errors.Is(err, context.DeadlineExceeded) || sweeps > 12 {
			t.Fatalf("sweep %d = %v", sweeps, err)
		}
	}
	if sweeps < 5 {
		t.Fatalf("sweeps = %d; the store fit in one walk, so this test exercises nothing", sweeps)
	}
	requireSwept(t, objects, expired, fresh)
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

// The sweep deletes an expired capture object by object. Its directories go with its last object, so
// later sweeps do not read them, and a store that is swept empty holds no directory but its root.
func TestASweepOverTheFilesystemStoreLeavesNoEmptyDirectories(t *testing.T) {
	root := t.TempDir()
	store, err := blob.NewFilesystem(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	objects, err := NewObjects(store, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	expired := []string{"a1", "a2", "a3"}
	fresh := []string{"a4"}
	captureOnDisk(t, objects, store, root, expired, true)
	captureOnDisk(t, objects, store, root, fresh, false)

	if err := objects.CleanupExpired(context.Background(), time.Now().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	requireSwept(t, objects, expired, fresh)
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || !entry.IsDir() || path == root {
			return walkErr
		}
		if entries, readErr := os.ReadDir(path); readErr != nil || len(entries) == 0 {
			t.Errorf("empty directory left behind: %s (%v)", path, readErr)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Sweeping the one capture that is left empties the store down to its root.
	if err := objects.DeleteAnalysis(context.Background(), "tenant", "project", "a4"); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("root holds %d entries after the last capture was deleted, err = %v; want none", len(entries), err)
	}
}
