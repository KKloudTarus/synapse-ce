package blob

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// listingServer answers the bucket location probe and serves keys as one ListObjectsV2 page.
func listingServer(t *testing.T, bucket string, keys []string) *httptest.Server {
	t.Helper()
	var page strings.Builder
	fmt.Fprintf(&page, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>%s</Name><KeyCount>%d</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>`, bucket, len(keys))
	for _, key := range keys {
		fmt.Fprintf(&page, `<Contents><Key>%s</Key><LastModified>2026-12-01T00:00:00.000Z</LastModified><ETag>"e"</ETag><Size>1</Size><StorageClass>STANDARD</StorageClass></Contents>`, key)
	}
	page.WriteString(`</ListBucketResult>`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/"+bucket+"/" && query.Has("location"):
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`))
		case r.Method == http.MethodGet && r.URL.Path == "/"+bucket+"/" && query.Get("list-type") == "2":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(page.String()))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// A walk canceled from its callback makes no further callback, as ports.ObjectWalker callers expect.
// minio-go's listing goroutine can already be offering the next object when the context is canceled,
// and its select then picks either the send or the cancel, so one run proves little: the case runs 64
// times. Without the check before each callback, at least one run fails all but certainly.
func TestMinIOWalkMakesNoCallbackAfterItsContextIsCanceled(t *testing.T) {
	keys := make([]string, 10)
	for i := range keys {
		keys[i] = fmt.Sprintf("k%02d", i)
	}
	server := listingServer(t, "objects", keys)
	client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{
		Creds: credentials.NewStaticV4("access", "secret", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &MinIO{client: client, bucket: "objects"}
	for run := range 64 {
		ctx, cancel := context.WithCancel(context.Background())
		seen, afterCancel, canceled := 0, 0, false
		err := store.WalkObjects(ctx, "", "", func(object ports.ObjectInfo) error {
			if canceled {
				afterCancel++
			}
			seen++
			if object.Key == keys[2] {
				cancel()
				canceled = true
			}
			return nil
		})
		cancel()
		if !errors.Is(err, context.Canceled) || seen != 3 || afterCancel != 0 {
			t.Fatalf("run %d: err = %v, saw %d objects, %d after the cancel; want canceled, 3 and none", run, err, seen, afterCancel)
		}
	}
}

// A walk that ends early, by a cancel or by its callback's error, leaves no minio-go listing goroutine
// behind: the listing goroutine blocks on its final send until someone reads the channel.
func TestMinIOWalkLeavesNoListingGoroutineWhenItEndsEarly(t *testing.T) {
	keys := make([]string, 10)
	for i := range keys {
		keys[i] = fmt.Sprintf("k%02d", i)
	}
	server := listingServer(t, "objects", keys)
	client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{
		Creds: credentials.NewStaticV4("access", "secret", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &MinIO{client: client, bucket: "objects"}
	stop := errors.New("stop")
	for _, tc := range []struct {
		name string
		end  func(cancel context.CancelFunc) error
	}{
		{"cancel", func(cancel context.CancelFunc) error { cancel(); return nil }},
		{"callback error", func(context.CancelFunc) error { return stop }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := runtime.NumGoroutine()
			for range 50 {
				ctx, cancel := context.WithCancel(context.Background())
				_ = store.WalkObjects(ctx, "", "", func(object ports.ObjectInfo) error {
					if object.Key == keys[2] {
						return tc.end(cancel)
					}
					return nil
				})
				cancel()
			}
			// Idle HTTP connections and their reader goroutines settle within a moment; a leak grows
			// with the 50 walks.
			deadline := time.Now().Add(2 * time.Second)
			for runtime.NumGoroutine()-before > 5 && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if grown := runtime.NumGoroutine() - before; grown > 5 {
				t.Fatalf("%d goroutines remain after 50 walks that ended early", grown)
			}
		})
	}
}
