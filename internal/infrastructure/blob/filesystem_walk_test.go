package blob

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// walkFixtureKeys put names that sort differently by path segment and by byte side by side: "a-b" and
// "a.txt" come before "a/x" as S3 lists them, and "p-1/" before "p-10".
var walkFixtureKeys = []string{
	"a-b", "a.txt", "a/x", "a/b/c", "a/b/e/d", "a/b-c", "a/b.d", "a/b0", "a0", "ab", "b/z",
	"t-1/p-1/a-1/manifest.json", "t-1/p-1/a-1/blobs/x1", "t-1/p-1/a-10/manifest.json",
	"t-1/p-1/a-2/manifest.json", "t-1/p-10/a-1/manifest.json", "t-1/p-2/a-1/manifest.json",
}

func newWalkFixture(t *testing.T) (*Filesystem, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := NewFilesystem(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for i, key := range walkFixtureKeys {
		body := strings.Repeat("x", i+1)
		if err := store.PutObject(context.Background(), key, strings.NewReader(body), int64(len(body))); err != nil {
			t.Fatalf("put %s: %v", key, err)
		}
	}
	// Staging files and hidden directories are never objects.
	for _, name := range []string{"a/.upload-1", ".hidden/x", "t-1/.upload-2"} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("staged"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return store, dir
}

func walkAll(t *testing.T, store *Filesystem, prefix, startAfter string) ([]ports.ObjectInfo, error) {
	t.Helper()
	var out []ports.ObjectInfo
	err := store.WalkObjects(context.Background(), prefix, startAfter, func(object ports.ObjectInfo) error {
		out = append(out, object)
		return nil
	})
	return out, err
}

// The walk returns what ListObjects returns, after startAfter, in the same byte-wise order.
func TestFilesystemWalkObjectsMatchesListObjects(t *testing.T) {
	store, _ := newWalkFixture(t)
	prefixes := []string{"", "a", "a/", "a/b", "a/b/", "a-", "t-1/", "t-1/p-1", "t-1/p-1/a-1", "t-1/p-1/a-1/", "zz/", "a/x/"}
	startAfters := []string{"", "a", "a-b", "a.txt", "a/", "a/b", "a/b/", "a/b/c", "a/b0", "t-1/p-1/a-1/manifest.json", "t-1/p-1/a-2", "t-1/p-1/a-1" + "0", "zzz"}
	for _, prefix := range prefixes {
		listed, err := store.ListObjects(context.Background(), prefix)
		if err != nil {
			t.Fatalf("ListObjects(%q): %v", prefix, err)
		}
		for _, startAfter := range startAfters {
			var want []ports.ObjectInfo
			for _, object := range listed {
				if object.Key > startAfter {
					want = append(want, object)
				}
			}
			got, err := walkAll(t, store, prefix, startAfter)
			if err != nil {
				t.Fatalf("WalkObjects(%q, %q): %v", prefix, startAfter, err)
			}
			if !slices.Equal(got, want) {
				t.Errorf("WalkObjects(%q, %q) = %v, want %v", prefix, startAfter, keysOf(got), keysOf(want))
			}
		}
	}
	all, _ := walkAll(t, store, "", "")
	if want := slices.Sorted(slices.Values(walkFixtureKeys)); !slices.Equal(keysOf(all), want) {
		t.Fatalf("full walk = %v, want every fixture key in byte order %v", keysOf(all), want)
	}
}

func keysOf(objects []ports.ObjectInfo) []string {
	out := make([]string, len(objects))
	for i, object := range objects {
		out[i] = object.Key
	}
	return out
}

func TestFilesystemWalkObjectsRejectsAnUnsafePrefix(t *testing.T) {
	store, _ := newWalkFixture(t)
	for _, prefix := range []string{"../a/", "a/../../b/", ".hidden/"} {
		if _, err := store.ListObjects(context.Background(), prefix); err == nil {
			t.Fatalf("ListObjects(%q) accepted it; the test assumes it refuses", prefix)
		}
		if _, err := walkAll(t, store, prefix, ""); err == nil {
			t.Errorf("WalkObjects(%q) = nil error, want the refusal ListObjects gives", prefix)
		}
	}
}

// readDirRecorder records which directories a walk reads.
type readDirRecorder struct {
	fs.FS
	mu   sync.Mutex
	read []string
}

func (r *readDirRecorder) ReadDir(name string) ([]fs.DirEntry, error) {
	r.mu.Lock()
	r.read = append(r.read, name)
	r.mu.Unlock()
	return fs.ReadDir(r.FS, name)
}

// A subtree whose keys all sort at or before startAfter, or none of which can start with prefix, is never
// read: a sweep resuming from its cursor does not list what it already settled.
func TestFilesystemWalkObjectsReadsOnlyTheSubtreesItNeeds(t *testing.T) {
	store, _ := newWalkFixture(t)
	cases := []struct {
		dir, prefix, startAfter string
		want                    []string
	}{
		{dir: ".", startAfter: "t-1/p-10/a-1/manifest.json", want: []string{".", "t-1", "t-1/p-10", "t-1/p-10/a-1", "t-1/p-2", "t-1/p-2/a-1"}},
		{dir: "t-1", prefix: "t-1/p-1", want: []string{"t-1", "t-1/p-1", "t-1/p-1/a-1", "t-1/p-1/a-1/blobs", "t-1/p-1/a-10", "t-1/p-1/a-2", "t-1/p-10", "t-1/p-10/a-1"}},
		{dir: "t-1/p-1", prefix: "t-1/p-1/", startAfter: "t-1/p-1/a-1" + "0", want: []string{"t-1/p-1", "t-1/p-1/a-10", "t-1/p-1/a-2"}},
	}
	for _, tc := range cases {
		recorder := &readDirRecorder{FS: store.root.FS()}
		err := walkObjects(context.Background(), recorder, tc.dir, tc.prefix, tc.startAfter, func(ports.ObjectInfo) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(recorder.read, tc.want) {
			t.Errorf("prefix %q after %q read %v, want %v", tc.prefix, tc.startAfter, recorder.read, tc.want)
		}
	}
}

func TestFilesystemWalkObjectsStopsOnTheCallbackError(t *testing.T) {
	store, _ := newWalkFixture(t)
	stop := errors.New("stop here")
	calls := 0
	err := store.WalkObjects(context.Background(), "", "", func(ports.ObjectInfo) error {
		calls++
		if calls == 2 {
			return stop
		}
		return nil
	})
	if err != stop || calls != 2 {
		t.Fatalf("err = %v after %d calls, want the callback's own error after 2", err, calls)
	}
}

func TestFilesystemWalkObjectsStopsWhenCanceled(t *testing.T) {
	store, _ := newWalkFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	err := store.WalkObjects(ctx, "", "", func(ports.ObjectInfo) error {
		calls++
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("err = %v after %d calls, want canceled after 1", err, calls)
	}
}

// A cancel during the last object's callback leaves the walk unfinished: the caller must not record a
// completed pass, so the walk returns the cancellation as MinIO does.
func TestFilesystemWalkObjectsReportsACancelDuringTheLastCallback(t *testing.T) {
	store, _ := newWalkFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	last := slices.Max(walkFixtureKeys)
	var seen []string
	err := store.WalkObjects(ctx, "", "", func(object ports.ObjectInfo) error {
		seen = append(seen, object.Key)
		if object.Key == last {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || len(seen) != len(walkFixtureKeys) {
		t.Fatalf("err = %v after %d of %d objects, want canceled after all", err, len(seen), len(walkFixtureKeys))
	}
}

// A retention sweep deletes the captures it settled while it walks, and other writers can remove a
// directory the walk has not reached: a vanished directory is passed over, not an error.
func TestFilesystemWalkObjectsPassesOverARemovedDirectory(t *testing.T) {
	store, dir := newWalkFixture(t)
	var keys []string
	err := store.WalkObjects(context.Background(), "", "", func(object ports.ObjectInfo) error {
		keys = append(keys, object.Key)
		if object.Key == "a-b" {
			return os.RemoveAll(filepath.Join(dir, "t-1"))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk over a removed directory: %v", err)
	}
	for _, key := range keys {
		if strings.HasPrefix(key, "t-1/") {
			t.Fatalf("walk returned %s from the removed directory", key)
		}
	}
	if !slices.Contains(keys, "b/z") {
		t.Fatalf("keys = %v, want the rest of the tree", keys)
	}
}
