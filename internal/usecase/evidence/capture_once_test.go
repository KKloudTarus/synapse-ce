package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// --- fakes for keyed capture ---

type lockedBlobs struct {
	mu   sync.Mutex
	m    map[string][]byte
	puts int
}

func newLockedBlobs() *lockedBlobs { return &lockedBlobs{m: map[string][]byte{}} }
func (b *lockedBlobs) Put(_ context.Context, key string, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.puts++
	b.m[key] = append([]byte(nil), data...)
	return nil
}
func (b *lockedBlobs) Get(_ context.Context, key string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.m[key]
	if !ok {
		return nil, shared.ErrNotFound
	}
	return d, nil
}
func (b *lockedBlobs) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.m)
}

type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// interruptingStore commits or refuses one append to simulate a lost response or a crash.
type interruptingStore struct {
	*concurrentEvidenceStore
	mu         sync.Mutex
	failBefore int // appends refused before commit
	loseAck    int // appends committed whose acknowledgement is lost
	headDelay  time.Duration
}

// Head can be slowed to widen the window between the reserved-id lookup and the append.
func (s *interruptingStore) Head(ctx context.Context, id shared.ID) (string, error) {
	if s.headDelay > 0 {
		time.Sleep(s.headDelay)
	}
	return s.concurrentEvidenceStore.Head(ctx, id)
}

func (s *interruptingStore) Append(ctx context.Context, items []evdom.Evidence) error {
	s.mu.Lock()
	before, lose := s.failBefore > 0, s.loseAck > 0
	if before {
		s.failBefore--
	} else if lose {
		s.loseAck--
	}
	s.mu.Unlock()
	if before {
		return errors.New("connection reset before commit")
	}
	if err := s.concurrentEvidenceStore.Append(ctx, items); err != nil {
		return err
	}
	if lose {
		return errors.New("connection reset after commit")
	}
	return nil
}

// onceAudit dedupes by idempotency_key on the exact payload, like the durable audit logs.
type onceAudit struct {
	mu      sync.Mutex
	entries []ports.AuditEntry
	fail    int
}

func (a *onceAudit) Record(_ context.Context, e ports.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	return nil
}
func (a *onceAudit) RecordOnce(_ context.Context, e ports.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail > 0 {
		a.fail--
		return errors.New("audit write lost")
	}
	for _, existing := range a.entries {
		if existing.Metadata["idempotency_key"] != e.Metadata["idempotency_key"] {
			continue
		}
		if existing.Actor != e.Actor || existing.Action != e.Action || !existing.At.Equal(e.At) || len(existing.Metadata) != len(e.Metadata) {
			return shared.ErrConflict
		}
		for k, v := range e.Metadata {
			if existing.Metadata[k] != v {
				return shared.ErrConflict
			}
		}
		return nil
	}
	a.entries = append(a.entries, e)
	return nil
}
func (a *onceAudit) count(action string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, e := range a.entries {
		if e.Action == action {
			n++
		}
	}
	return n
}

type captureRig struct {
	svc   *Service
	store *interruptingStore
	blobs *lockedBlobs
	audit *onceAudit
	clock *stepClock
}

func newCaptureRig(t *testing.T) captureRig {
	t.Helper()
	store := &interruptingStore{concurrentEvidenceStore: newConcurrentEvidenceStore()}
	blobs := newLockedBlobs()
	audit := &onceAudit{}
	clock := &stepClock{t: time.Unix(1_700_000_000, 0).UTC()}
	svc, err := NewService(store, blobs, audit, clock, &randomTestIDs{})
	if err != nil {
		t.Fatal(err)
	}
	return captureRig{svc: svc, store: store, blobs: blobs, audit: audit, clock: clock}
}

func (r captureRig) links(t *testing.T, eng shared.ID) []evdom.Evidence {
	t.Helper()
	items, err := r.store.ListByEngagement(context.Background(), eng)
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func capturedAt(t *testing.T, e evdom.Evidence) string {
	t.Helper()
	var p artifactPayload
	if err := json.Unmarshal(e.Content, &p); err != nil {
		t.Fatal(err)
	}
	return p.CapturedAt
}

func TestValidateCaptureKey(t *testing.T) {
	cases := []struct {
		key string
		ok  bool
	}{
		{"550e8400-e29b-41d4-a716-446655440000", true},
		{"a", true},
		{strings.Repeat("k", MaxCaptureKeyLength), true},
		{"", false},
		{strings.Repeat("k", MaxCaptureKeyLength+1), false},
		{"has space", false},
		{"tab\tkey", false},
		{"non-ascii-é", false},
	}
	for _, c := range cases {
		err := ValidateCaptureKey(c.key)
		if c.ok && err != nil {
			t.Errorf("%q: unexpected error %v", c.key, err)
		}
		if !c.ok && !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%q: want ErrValidation, got %v", c.key, err)
		}
	}
}

func TestCaptureArtifactOnceReplaysTheFirstCapture(t *testing.T) {
	r := newCaptureRig(t)
	ctx := context.Background()
	first, replayed, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.png", []byte("bytes"), "login page")
	if err != nil || replayed {
		t.Fatalf("first capture: replayed=%v err=%v", replayed, err)
	}
	r.clock.advance(time.Hour)
	again, replayed, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.png", []byte("bytes"), "login page")
	if err != nil || !replayed {
		t.Fatalf("retry: replayed=%v err=%v", replayed, err)
	}
	if again.ID != first.ID || again.StorageRef != first.StorageRef || again.Hash != first.Hash {
		t.Fatalf("retry returned %s/%s, want %s/%s", again.ID, again.StorageRef, first.ID, first.StorageRef)
	}
	if got, want := capturedAt(t, again), capturedAt(t, first); got != want {
		t.Fatalf("retry changed the capture time: %s, want %s", got, want)
	}
	if n := len(r.links(t, "eng-1")); n != 1 {
		t.Fatalf("ledger has %d links, want 1", n)
	}
	if n := r.audit.count("evidence.captured"); n != 1 {
		t.Fatalf("capture audited %d times, want 1", n)
	}
	if rep, err := r.svc.Verify(ctx, "eng-1"); err != nil || !rep.Intact {
		t.Fatalf("chain not intact after replay: %+v %v", rep, err)
	}
}

func TestCaptureArtifactOnceRejectsConflictingReuse(t *testing.T) {
	cases := []struct {
		name, kind, filename, note string
		data                       []byte
	}{
		{"bytes", "screenshot", "a.png", "n", []byte("other bytes")},
		{"kind", "http", "a.png", "n", []byte("bytes")},
		{"filename", "screenshot", "b.png", "n", []byte("bytes")},
		{"note", "screenshot", "a.png", "changed", []byte("bytes")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newCaptureRig(t)
			ctx := context.Background()
			first, _, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.png", []byte("bytes"), "n")
			if err != nil {
				t.Fatal(err)
			}
			blobsBefore := r.blobs.count()
			_, _, err = r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", c.kind, c.filename, c.data, c.note)
			if !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("want ErrConflict, got %v", err)
			}
			links := r.links(t, "eng-1")
			if len(links) != 1 || links[0].Hash != first.Hash {
				t.Fatalf("conflict altered the ledger: %+v", links)
			}
			if r.blobs.count() != blobsBefore {
				t.Fatalf("conflicting reuse stored bytes: %d blobs, want %d", r.blobs.count(), blobsBefore)
			}
			if n := r.audit.count("evidence.captured"); n != 1 {
				t.Fatalf("capture audited %d times, want 1", n)
			}
		})
	}
}

func TestCaptureArtifactOnceScopesKeys(t *testing.T) {
	cases := []struct {
		name     string
		eng      shared.ID
		actor    string
		key      string
		wantSame bool
		wantEngN int
	}{
		{"same scope replays", "eng-1", "alice", "key-1", true, 1},
		{"other submitter", "eng-1", "bob", "key-1", false, 2},
		{"other key, same bytes", "eng-1", "alice", "key-2", false, 2},
		{"other engagement", "eng-2", "alice", "key-1", false, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newCaptureRig(t)
			ctx := context.Background()
			first, _, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("same"), "")
			if err != nil {
				t.Fatal(err)
			}
			got, replayed, err := r.svc.CaptureArtifactOnce(ctx, c.eng, c.actor, c.key, "artifact", "f.bin", []byte("same"), "")
			if err != nil {
				t.Fatal(err)
			}
			if (got.ID == first.ID) != c.wantSame || replayed != c.wantSame {
				t.Fatalf("same=%v replayed=%v, want %v", got.ID == first.ID, replayed, c.wantSame)
			}
			if n := len(r.links(t, c.eng)); n != c.wantEngN {
				t.Fatalf("%s has %d links, want %d", c.eng, n, c.wantEngN)
			}
		})
	}
}

func TestCaptureArtifactUnkeyedStillRecordsEachSubmission(t *testing.T) {
	r := newCaptureRig(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := r.svc.CaptureArtifact(ctx, "eng-1", "alice", "artifact", "f.bin", []byte("same"), ""); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(r.links(t, "eng-1")); n != 2 {
		t.Fatalf("unkeyed captures produced %d links, want 2", n)
	}
}

func TestCaptureArtifactOnceRecoversInterruptedAttempts(t *testing.T) {
	cases := []struct {
		name        string
		failBefore  int
		loseAck     int
		auditFails  int
		wantReplay  bool
		wantAuditN  int
		wantLinkCnt int
	}{
		{"commit acknowledgement lost", 0, 1, 0, true, 1, 1},
		{"interrupted before commit", 1, 0, 0, false, 1, 1},
		{"audit write lost after append", 0, 0, 1, true, 1, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newCaptureRig(t)
			r.store.failBefore, r.store.loseAck, r.audit.fail = c.failBefore, c.loseAck, c.auditFails
			ctx := context.Background()
			_, _, firstErr := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
			if (c.failBefore > 0 || c.loseAck > 0) && firstErr == nil {
				t.Fatal("an interrupted attempt was reported as successful")
			}
			got, replayed, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
			if err != nil {
				t.Fatalf("retry: %v", err)
			}
			if replayed != c.wantReplay {
				t.Fatalf("replayed=%v, want %v", replayed, c.wantReplay)
			}
			links := r.links(t, "eng-1")
			if len(links) != c.wantLinkCnt || links[0].ID != got.ID {
				t.Fatalf("ledger %+v, want one link %s", links, got.ID)
			}
			if n := r.audit.count("evidence.captured"); n != c.wantAuditN {
				t.Fatalf("capture audited %d times, want %d", n, c.wantAuditN)
			}
		})
	}
}

func TestCaptureArtifactOnceWithoutIdempotentAuditRecordsOnce(t *testing.T) {
	store := newConcurrentEvidenceStore()
	audit := &capAudit{}
	svc, err := NewService(store, newLockedBlobs(), audit, fixedClock{t: time.Unix(1000, 0).UTC()}, &randomTestIDs{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, _, err := svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), ""); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, e := range audit.entries {
		if e.Action == "evidence.captured" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("capture audited %d times, want 1", n)
	}
}

func TestCaptureArtifactOnceConcurrentRequestsCommitOnce(t *testing.T) {
	r := newCaptureRig(t)
	r.store.headDelay = 2 * time.Millisecond
	ctx := context.Background()
	const workers = 8
	var wg sync.WaitGroup
	ids := make([]shared.ID, workers)
	created := make([]bool, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ev, replayed, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
			ids[i], created[i], errs[i] = ev.ID, !replayed, err
		}(i)
	}
	wg.Wait()
	winners := 0
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("worker %d got %s, want %s", i, ids[i], ids[0])
		}
		if created[i] {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("%d workers created the capture, want 1", winners)
	}
	if n := len(r.links(t, "eng-1")); n != 1 {
		t.Fatalf("ledger has %d links, want 1", n)
	}
	if n := r.audit.count("evidence.captured"); n != 1 {
		t.Fatalf("capture audited %d times, want 1", n)
	}
}
