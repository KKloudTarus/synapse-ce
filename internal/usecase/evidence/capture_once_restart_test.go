package evidence

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// flakyBlobs wraps lockedBlobs with a fixed number of failing reads and writes, so a replay can
// meet an unavailable blob store and then a recovered one.
type flakyBlobs struct {
	*lockedBlobs
	getFails int
	putFails int
}

func (b *flakyBlobs) Get(ctx context.Context, key string) ([]byte, error) {
	b.mu.Lock()
	fail := b.getFails > 0
	if fail {
		b.getFails--
	}
	b.mu.Unlock()
	if fail {
		return nil, errors.New("blob store unavailable")
	}
	return b.lockedBlobs.Get(ctx, key)
}

func (b *flakyBlobs) Put(ctx context.Context, key string, data []byte) error {
	b.mu.Lock()
	fail := b.putFails > 0
	if fail {
		b.putFails--
	}
	b.mu.Unlock()
	if fail {
		return errors.New("blob store unavailable")
	}
	return b.lockedBlobs.Put(ctx, key, data)
}

// TestCaptureArtifactOnceReplayAfterRestartChecksTheStoredObject reopens the service with the same
// ledger and audit log but a different blob store, as a restart on development blob storage
// does. A replay is acknowledged only once the artifact can be read again.
func TestCaptureArtifactOnceReplayAfterRestartChecksTheStoredObject(t *testing.T) {
	data := []byte("captured bytes")
	cases := []struct {
		name string
		// seed fills the restarted blob store before the replay.
		seed     func(b *lockedBlobs, sha string)
		getFails int
		putFails int
		// wantFirst is the class of the first replay's error: "" for success.
		wantFirst string
	}{
		{name: "missing object is restored from the retried bytes"},
		{name: "object still present", seed: func(b *lockedBlobs, sha string) { b.m[sha] = append([]byte(nil), data...) }},
		{name: "unreadable store is retryable", getFails: 1, wantFirst: "retry"},
		{name: "failed restore is retryable", putFails: 1, wantFirst: "retry"},
		{name: "corrupt object is not a retry", seed: func(b *lockedBlobs, sha string) { b.m[sha] = []byte("other bytes") }, wantFirst: "corrupt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newCaptureRig(t)
			ctx := context.Background()
			first, replayed, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.png", data, "login page")
			if err != nil || replayed {
				t.Fatalf("first capture: replayed=%v err=%v", replayed, err)
			}

			restarted := &flakyBlobs{lockedBlobs: newLockedBlobs(), getFails: c.getFails, putFails: c.putFails}
			if c.seed != nil {
				c.seed(restarted.lockedBlobs, first.StorageRef)
			}
			svc, err := NewService(r.store, restarted, r.audit, r.clock, &randomTestIDs{})
			if err != nil {
				t.Fatal(err)
			}
			r.clock.advance(time.Hour)

			_, replayed, err = svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.png", data, "login page")
			switch c.wantFirst {
			case "retry":
				if !errors.Is(err, ErrCaptureRetry) || errors.Is(err, evdom.ErrChainBroken) {
					t.Fatalf("replay: err = %v, want ErrCaptureRetry", err)
				}
			case "corrupt":
				if !errors.Is(err, evdom.ErrChainBroken) || errors.Is(err, ErrCaptureRetry) {
					t.Fatalf("replay: err = %v, want ErrChainBroken and no retry hint", err)
				}
				if got := restarted.m[first.StorageRef]; !bytes.Equal(got, []byte("other bytes")) {
					t.Fatalf("corrupt object was overwritten with %q", got)
				}
				if n := r.audit.count("evidence.captured"); n != 1 {
					t.Fatalf("capture audited %d times, want 1", n)
				}
				return
			default:
				if err != nil || !replayed {
					t.Fatalf("replay: replayed=%v err=%v", replayed, err)
				}
			}
			if c.wantFirst == "retry" {
				// The store recovered: the same request now settles the replay.
				_, replayed, err = svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.png", data, "login page")
				if err != nil || !replayed {
					t.Fatalf("replay after recovery: replayed=%v err=%v", replayed, err)
				}
			}

			got, err := svc.ArtifactForEngagement(ctx, "eng-1", first.StorageRef)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("artifact after replay: %q %v, want the captured bytes", got, err)
			}
			if n := len(r.links(t, "eng-1")); n != 1 {
				t.Fatalf("ledger has %d links, want 1", n)
			}
			if n := r.audit.count("evidence.captured"); n != 1 {
				t.Fatalf("capture audited %d times, want 1", n)
			}
		})
	}
}

// A replay that conflicts with the committed capture must not touch the blob store, so the
// stored-object check runs only after the request is known to be the same capture.
func TestCaptureArtifactOnceConflictingReplayDoesNotRestore(t *testing.T) {
	r := newCaptureRig(t)
	ctx := context.Background()
	if _, _, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.png", []byte("bytes"), ""); err != nil {
		t.Fatal(err)
	}
	restarted := newLockedBlobs()
	svc, err := NewService(r.store, restarted, r.audit, r.clock, &randomTestIDs{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.png", []byte("different"), "")
	if !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("conflicting replay: err = %v, want ErrConflict", err)
	}
	if restarted.puts != 0 || restarted.count() != 0 {
		t.Fatalf("conflicting replay wrote %d objects", restarted.count())
	}
}
