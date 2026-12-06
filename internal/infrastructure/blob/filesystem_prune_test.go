package blob

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func newPruneStore(t *testing.T) (*Filesystem, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := NewFilesystem(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, dir
}

func putBytes(t *testing.T, store *Filesystem, key string) {
	t.Helper()
	if err := store.PutObject(context.Background(), key, strings.NewReader("x"), 1); err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
}

func dirPresent(root, rel string) bool {
	info, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	return err == nil && info.IsDir()
}

// Deleting the last object of a directory removes it and each parent it leaves empty, up to the root, so
// the directories of a capture the retention sweep deletes do not stay behind to be read by every sweep.
func TestFilesystemDeleteObjectPrunesEmptyParents(t *testing.T) {
	store, root := newPruneStore(t)
	putBytes(t, store, "v2/t-1/p-1/a-1/manifest.json")
	putBytes(t, store, "v2/t-1/p-1/a-1/blobs/x")
	if err := store.DeleteObject(context.Background(), "v2/t-1/p-1/a-1/blobs/x"); err != nil {
		t.Fatal(err)
	}
	if dirPresent(root, "v2/t-1/p-1/a-1/blobs") {
		t.Error("blobs/ is empty but was kept")
	}
	if !dirPresent(root, "v2/t-1/p-1/a-1") {
		t.Fatal("a-1/ still holds manifest.json but was removed")
	}
	if err := store.DeleteObject(context.Background(), "v2/t-1/p-1/a-1/manifest.json"); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"v2/t-1/p-1/a-1", "v2/t-1/p-1", "v2/t-1", "v2"} {
		if dirPresent(root, dir) {
			t.Errorf("%s/ is empty but was kept", dir)
		}
	}
	if !dirPresent(root, ".") {
		t.Fatal("the root was removed")
	}
}

func TestFilesystemDeleteObjectKeepsParentsThatStillHoldSomething(t *testing.T) {
	store, root := newPruneStore(t)
	putBytes(t, store, "a/b/x")
	putBytes(t, store, "a/c/y")
	if err := store.DeleteObject(context.Background(), "a/b/x"); err != nil {
		t.Fatal(err)
	}
	if dirPresent(root, "a/b") {
		t.Error("a/b/ is empty but was kept")
	}
	if !dirPresent(root, "a") || !dirPresent(root, "a/c") {
		t.Fatal("a/ and a/c/ still hold y but one was removed")
	}
	reader, err := store.OpenObject(context.Background(), "a/c/y")
	if err != nil {
		t.Fatalf("the sibling object is gone: %v", err)
	}
	_ = reader.Close()
}

// A staging file is hidden, but it is a file: a directory holding the staging file of an upload that is
// under way is not empty, so a delete next to it cannot pull the directory out from under the upload.
func TestFilesystemDeleteObjectKeepsADirectoryWithAStagingFile(t *testing.T) {
	store, root := newPruneStore(t)
	putBytes(t, store, "a/x")
	if err := os.WriteFile(filepath.Join(root, "a", ".upload-1"), []byte("staged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteObject(context.Background(), "a/x"); err != nil {
		t.Fatal(err)
	}
	if !dirPresent(root, "a") {
		t.Fatal("a/ holds a staging file but was removed")
	}
}

func TestFilesystemDeleteObjectNeverRemovesTheRoot(t *testing.T) {
	store, root := newPruneStore(t)
	putBytes(t, store, "x")
	if err := store.DeleteObject(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if !dirPresent(root, ".") {
		t.Fatal("the root was removed")
	}
	// The store still works afterwards, and deleting what is not there changes nothing.
	putBytes(t, store, "y/z")
	if err := store.DeleteObject(context.Background(), "never/written"); err != nil {
		t.Fatalf("deleting a missing key: %v", err)
	}
	if !dirPresent(root, "y") {
		t.Fatal("deleting a missing key removed an unrelated directory")
	}
}

// After a capture is deleted, a walk no longer reads its directories.
func TestFilesystemWalkReadsNoDirectoryOfADeletedObject(t *testing.T) {
	store, _ := newPruneStore(t)
	putBytes(t, store, "a/b/x")
	putBytes(t, store, "c/d/y")
	if err := store.DeleteObject(context.Background(), "a/b/x"); err != nil {
		t.Fatal(err)
	}
	recorder := &readDirRecorder{FS: store.root.FS()}
	var keys []string
	err := walkObjects(context.Background(), recorder, ".", "", "", func(object ports.ObjectInfo) error {
		keys = append(keys, object.Key)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".", "c", "c/d"}; !slices.Equal(recorder.read, want) || !slices.Equal(keys, []string{"c/d/y"}) {
		t.Fatalf("read %v and returned %v; want directories %v and only c/d/y", recorder.read, keys, want)
	}
}

// Uploads and deletes in one directory race: a delete that empties it removes it, and an upload that has
// just made it must make it again instead of failing. Every call here must succeed.
func TestFilesystemPutAndDeleteInOneDirectoryNeverFail(t *testing.T) {
	store, _ := newPruneStore(t)
	const workers, rounds = 8, 150
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range rounds {
				key := fmt.Sprintf("d/e/f/k-%d-%d", w, i)
				if err := store.PutObject(context.Background(), key, strings.NewReader("x"), 1); err != nil {
					t.Errorf("put %s: %v", key, err)
					return
				}
				if err := store.DeleteObject(context.Background(), key); err != nil {
					t.Errorf("delete %s: %v", key, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// pruningFS deletes an object through the store just before a listing reads the directory that holds it,
// as a delete in another goroutine or process can: the delete prunes the directory it empties, so the
// listing finds it gone after it has read the parent.
type pruningFS struct {
	fs.FS
	store  *Filesystem
	delete map[string]string // directory read -> key deleted first
}

func (p pruningFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if key, ok := p.delete[name]; ok {
		if err := p.store.DeleteObject(context.Background(), key); err != nil {
			return nil, err
		}
	}
	return fs.ReadDir(p.FS, name)
}

// A listing that a concurrent delete overtakes passes over the directory the delete pruned, as WalkObjects
// does: a deletePrefix listing a project while the retention sweep deletes one of its captures must not
// fail because the sweep removed a directory the listing was about to read.
func TestFilesystemListObjectsPassesOverADirectoryAConcurrentDeletePrunes(t *testing.T) {
	store, _ := newPruneStore(t)
	for _, key := range []string{"a/b/c/x", "a/d/y"} {
		putBytes(t, store, key)
	}
	fsys := pruningFS{FS: store.root.FS(), store: store, delete: map[string]string{"a/b": "a/b/c/x"}}
	listed, err := listObjects(context.Background(), fsys, ".", "")
	if err != nil {
		t.Fatalf("a listing overtaken by a delete failed: %v", err)
	}
	if len(listed) != 1 || listed[0].Key != "a/d/y" {
		t.Fatalf("listed %v, want only a/d/y", listed)
	}
}

// Remove unlinks a symlink whatever its target holds, so pruning stops at one: a delete through a
// symlinked directory removes the real directories it empties and keeps the link and what its target
// still holds.
func TestFilesystemDeleteObjectKeepsASymlinkedDirectory(t *testing.T) {
	store, root := newPruneStore(t)
	if err := os.Mkdir(filepath.Join(root, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("x", filepath.Join(root, "a")); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	putBytes(t, store, "x/kept")
	putBytes(t, store, "a/b/c")
	if err := store.DeleteObject(context.Background(), "a/b/c"); err != nil {
		t.Fatal(err)
	}
	if dirPresent(root, "x/b") {
		t.Error("x/b/ is empty but was kept")
	}
	if info, err := os.Lstat(filepath.Join(root, "a")); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the symlink a/ was removed (%v)", err)
	}
	reader, err := store.OpenObject(context.Background(), "a/kept")
	if err != nil {
		t.Fatalf("a/kept through the symlink: %v", err)
	}
	_ = reader.Close()
}
