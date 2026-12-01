package blob

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The object store sweep relies on ports.ObjectWalker behaving the same whichever store is configured.
// These cases run against every implementation: the filesystem store always, and MinIO when
// SYNAPSE_TEST_MINIO_ENDPOINT is set (make docker-up starts it on :9000). Each walk is checked against
// an oracle (the fixture keys, filtered and sorted byte-wise), not against another implementation.

// contractKeys mix names that sort differently by path segment and by byte, and are valid keys on every
// store: none is both an object and a directory.
var contractKeys = []string{
	"a-b", "a.txt", "a/x", "a/b/c", "a/b/e/d", "a/b-c", "a/b.d", "a/b0", "a0", "ab", "b/z",
	"t-1/p-1/a-1/manifest.json", "t-1/p-1/a-1/blobs/x1", "t-1/p-1/a-10/manifest.json",
	"t-1/p-1/a-2/manifest.json", "t-1/p-10/a-1/manifest.json", "t-1/p-2/a-1/manifest.json",
}

type walkerUnderTest struct {
	name   string
	walker ports.ObjectWalker
	root   string // every fixture key lives under it; MinIO buckets outlive a run
}

func walkersUnderTest(t *testing.T) []walkerUnderTest {
	t.Helper()
	ctx := context.Background()
	fsStore, err := NewFilesystem(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsStore.Close() })
	out := []walkerUnderTest{{name: "filesystem", walker: fsStore, root: "contract/"}}
	putContractFixture(t, fsStore, out[0].root)

	if endpoint := os.Getenv("SYNAPSE_TEST_MINIO_ENDPOINT"); endpoint != "" {
		remote, err := NewMinIO(ctx, Config{Endpoint: endpoint, Bucket: "blob-walk-contract",
			AccessKey: os.Getenv("SYNAPSE_TEST_MINIO_ACCESS_KEY"), SecretKey: os.Getenv("SYNAPSE_TEST_MINIO_SECRET_KEY")})
		if err != nil {
			t.Fatalf("minio: %v", err)
		}
		root := "contract-" + strings.ReplaceAll(t.Name(), "/", "-") + "-" + time.Now().Format("150405.000000000") + "/"
		putContractFixture(t, remote, root)
		t.Cleanup(func() {
			keys := make([]string, len(contractKeys))
			for i, key := range contractKeys {
				keys[i] = root + key
			}
			_ = remote.DeleteObjects(context.Background(), keys)
		})
		out = append(out, walkerUnderTest{name: "minio", walker: remote, root: root})
	} else {
		t.Log("minio: SYNAPSE_TEST_MINIO_ENDPOINT is unset, so only the filesystem walker runs")
	}
	return out
}

func putContractFixture(t *testing.T, store ports.ObjectStore, root string) {
	t.Helper()
	for _, key := range contractKeys {
		body := contractBody(key)
		if err := store.PutObject(context.Background(), root+key, strings.NewReader(body), int64(len(body))); err != nil {
			t.Fatalf("put %s: %v", root+key, err)
		}
	}
}

// contractBody gives every object a distinct size, so a walk that pairs a key with another object's
// info is caught.
func contractBody(key string) string { return strings.Repeat("x", len(key)+1) }

// oracle is what a walk must return: the fixture keys under prefix that sort after startAfter, byte-wise.
func oracle(root, prefix, startAfter string) []string {
	var out []string
	for _, key := range contractKeys {
		if full := root + key; strings.HasPrefix(full, prefix) && full > startAfter {
			out = append(out, full)
		}
	}
	slices.Sort(out)
	return out
}

func TestObjectWalkerContractOrderPrefixAndCursor(t *testing.T) {
	prefixes := []string{"", "a", "a/", "a/b", "a/b/", "a-", "t-1/", "t-1/p-1", "t-1/p-1/a-1", "t-1/p-1/a-1/", "zz/", "a/x/"}
	cursors := []string{"", "a", "a-b", "a.txt", "a/", "a/b", "a/b/", "a/b/c", "a/b0", "t-1/p-1/a-1/manifest.json", "t-1/p-1/a-2", "t-1/p-1/a-1" + "0", "zzz"}
	for _, w := range walkersUnderTest(t) {
		t.Run(w.name, func(t *testing.T) {
			for _, p := range prefixes {
				for _, c := range cursors {
					prefix, startAfter := w.root+p, ""
					if c != "" {
						startAfter = w.root + c
					}
					var got []string
					err := w.walker.WalkObjects(context.Background(), prefix, startAfter, func(object ports.ObjectInfo) error {
						got = append(got, object.Key)
						if want := int64(len(contractBody(strings.TrimPrefix(object.Key, w.root)))); object.Size != want {
							t.Errorf("%s: size %d, want %d", object.Key, object.Size, want)
						}
						if object.Modified.IsZero() || object.Modified.Location() != time.UTC {
							t.Errorf("%s: modified %v, want a UTC time", object.Key, object.Modified)
						}
						return nil
					})
					if err != nil {
						t.Fatalf("walk(%q, %q): %v", p, c, err)
					}
					if want := oracle(w.root, prefix, startAfter); !slices.Equal(got, want) {
						t.Errorf("walk(%q, %q) = %v, want %v", p, c, got, want)
					}
				}
			}
		})
	}
}

// The callback's own error stops the walk and comes back as it was.
func TestObjectWalkerContractCallbackError(t *testing.T) {
	for _, w := range walkersUnderTest(t) {
		t.Run(w.name, func(t *testing.T) {
			stop := errors.New("stop here")
			calls := 0
			err := w.walker.WalkObjects(context.Background(), w.root, "", func(ports.ObjectInfo) error {
				calls++
				if calls == 3 {
					return stop
				}
				return nil
			})
			if err != stop || calls != 3 {
				t.Fatalf("err = %v after %d calls, want the callback's own error after 3", err, calls)
			}
		})
	}
}

// A walk that is canceled reports it, whether the cancel comes before the walk, during a callback, or
// during the last callback, and no callback runs after the cancel. A sweep that sees nil records a
// complete pass and resets its cursor.
func TestObjectWalkerContractCancellation(t *testing.T) {
	last := oracle("", "", "")[len(contractKeys)-1]
	cases := []struct {
		name     string
		cancelAt string // the key whose callback cancels; "" cancels before the walk
		wantSeen int
	}{
		{name: "before the walk", wantSeen: 0},
		{name: "during a callback", cancelAt: "a/b-c", wantSeen: slices.Index(oracle("", "", ""), "a/b-c") + 1},
		{name: "during the last callback", cancelAt: last, wantSeen: len(contractKeys)},
	}
	for _, w := range walkersUnderTest(t) {
		for _, tc := range cases {
			t.Run(w.name+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if tc.cancelAt == "" {
					cancel()
				}
				seen, afterCancel := 0, 0
				canceled := tc.cancelAt == ""
				err := w.walker.WalkObjects(ctx, w.root, "", func(object ports.ObjectInfo) error {
					if canceled {
						afterCancel++
					}
					seen++
					if object.Key == w.root+tc.cancelAt {
						cancel()
						canceled = true
					}
					return nil
				})
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("err = %v, want canceled", err)
				}
				if afterCancel != 0 || seen != tc.wantSeen {
					t.Fatalf("saw %d objects, %d after the cancel; want %d and none", seen, afterCancel, tc.wantSeen)
				}
			})
		}
	}
}

// A prefix nothing matches walks nothing and is not an error.
func TestObjectWalkerContractEmptyPrefix(t *testing.T) {
	for _, w := range walkersUnderTest(t) {
		t.Run(w.name, func(t *testing.T) {
			calls := 0
			err := w.walker.WalkObjects(context.Background(), w.root+"nothing-here/", "", func(ports.ObjectInfo) error { calls++; return nil })
			if err != nil || calls != 0 {
				t.Fatalf("err = %v after %d calls, want nil and none", err, calls)
			}
		})
	}
}
