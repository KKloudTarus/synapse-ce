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
			if firstErr == nil {
				t.Fatal("an interrupted attempt was reported as successful")
			}
			if c.auditFails > 0 && !errors.Is(firstErr, ErrCaptureRetry) {
				t.Fatalf("audit loss: err = %v, want ErrCaptureRetry", firstErr)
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

// A plain audit log cannot complete a lost event on retry, so a keyed capture is refused before
// any bytes are stored or any link is sealed.
func TestCaptureArtifactOnceRefusesWithoutIdempotentAudit(t *testing.T) {
	store := newConcurrentEvidenceStore()
	blobs := newLockedBlobs()
	svc, err := NewService(store, blobs, &capAudit{}, fixedClock{t: time.Unix(1000, 0).UTC()}, &randomTestIDs{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), ""); err == nil {
		t.Fatal("keyed capture without an idempotent audit log succeeded")
	}
	if blobs.count() != 0 {
		t.Fatalf("refused capture stored %d blobs", blobs.count())
	}
	if items, _ := store.ListByEngagement(ctx, "eng-1"); len(items) != 0 {
		t.Fatalf("refused capture sealed %d links", len(items))
	}
}

// Success is reported only once the audit event exists. Two lost audit writes give two
// retryable failures over one committed link; the third request replays it and records the
// event exactly once.
func TestCaptureArtifactOnceReportsSuccessOnlyAfterAudit(t *testing.T) {
	r := newCaptureRig(t)
	r.audit.fail = 2
	ctx := context.Background()
	for attempt := 1; attempt <= 2; attempt++ {
		_, _, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
		if !errors.Is(err, ErrCaptureRetry) {
			t.Fatalf("attempt %d: err = %v, want ErrCaptureRetry", attempt, err)
		}
		if n := r.audit.count("evidence.captured"); n != 0 {
			t.Fatalf("attempt %d: %d audit events, want 0", attempt, n)
		}
		if n := len(r.links(t, "eng-1")); n != 1 {
			t.Fatalf("attempt %d: %d links, want 1", attempt, n)
		}
	}
	got, replayed, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
	if err != nil || !replayed {
		t.Fatalf("third attempt: replayed=%v err=%v, want a replay", replayed, err)
	}
	links := r.links(t, "eng-1")
	if len(links) != 1 || links[0].ID != got.ID {
		t.Fatalf("ledger %+v, want one link %s", links, got.ID)
	}
	if n := r.audit.count("evidence.captured"); n != 1 {
		t.Fatalf("capture audited %d times, want 1", n)
	}
}

// gatedBlobs blocks the first Put until released, holding a request inside its reservation.
type gatedBlobs struct {
	*lockedBlobs
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *gatedBlobs) Put(ctx context.Context, key string, data []byte) error {
	first := false
	b.once.Do(func() { first = true })
	if first {
		close(b.entered)
		<-b.release
	}
	return b.lockedBlobs.Put(ctx, key, data)
}

// A different payload racing for the same new key stores nothing: it cannot reserve the key
// while the first request writes, and its retry is a conflict against the committed link.
func TestCaptureArtifactOnceConflictingConcurrentRequestStoresNothing(t *testing.T) {
	store := &interruptingStore{concurrentEvidenceStore: newConcurrentEvidenceStore()}
	blobs := &gatedBlobs{lockedBlobs: newLockedBlobs(), entered: make(chan struct{}), release: make(chan struct{})}
	audit := &onceAudit{}
	svc, err := NewService(store, blobs, audit, &stepClock{t: time.Unix(1_700_000_000, 0).UTC()}, &randomTestIDs{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	firstErr := make(chan error, 1)
	go func() {
		_, _, err := svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("first"), "")
		firstErr <- err
	}()
	<-blobs.entered
	_, _, err = svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("second"), "")
	if !errors.Is(err, ErrCaptureRetry) {
		t.Fatalf("racing request: err = %v, want ErrCaptureRetry", err)
	}
	close(blobs.release)
	if err := <-firstErr; err != nil {
		t.Fatalf("first request: %v", err)
	}
	_, _, err = svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("second"), "")
	if !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("retry of the racing request: err = %v, want ErrConflict", err)
	}
	if n := blobs.count(); n != 1 {
		t.Fatalf("stored %d blobs, want 1", n)
	}
	if items, _ := store.ListByEngagement(ctx, "eng-1"); len(items) != 1 {
		t.Fatalf("ledger has %d links, want 1", len(items))
	}
	if n := audit.count("evidence.captured"); n != 1 {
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
	var committed shared.ID
	for i := 0; i < workers; i++ {
		if errors.Is(errs[i], ErrCaptureRetry) {
			continue // another worker held the reservation; it retries below
		}
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if committed == "" {
			committed = ids[i]
		}
		if ids[i] != committed {
			t.Fatalf("worker %d got %s, want %s", i, ids[i], committed)
		}
		if created[i] {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("%d workers created the capture, want 1", winners)
	}
	for i := 0; i < workers; i++ {
		if !errors.Is(errs[i], ErrCaptureRetry) {
			continue
		}
		ev, replayed, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
		if err != nil || !replayed || ev.ID != committed {
			t.Fatalf("worker %d retry: id=%s replayed=%v err=%v, want a replay of %s", i, ev.ID, replayed, err, committed)
		}
	}
	if n := len(r.links(t, "eng-1")); n != 1 {
		t.Fatalf("ledger has %d links, want 1", n)
	}
	if n := r.audit.count("evidence.captured"); n != 1 {
		t.Fatalf("capture audited %d times, want 1", n)
	}
}

// lostLeaseLocker grants a lease whose context is already cancelled, the way a lease lost
// right after the claim looks to the holder.
type lostLeaseLocker struct {
	mu       sync.Mutex
	claims   int
	released int
}

func (l *lostLeaseLocker) TryLock(ctx context.Context, key string) (func(), bool, error) {
	_, release, ok, err := l.TryLockLeased(ctx, key)
	return release, ok, err
}

func (l *lostLeaseLocker) TryLockLeased(ctx context.Context, _ string) (context.Context, func(), bool, error) {
	l.mu.Lock()
	l.claims++
	l.mu.Unlock()
	leaseCtx, cancel := context.WithCancel(ctx)
	cancel()
	return leaseCtx, func() {
		l.mu.Lock()
		l.released++
		l.mu.Unlock()
	}, true, nil
}

// With a lease locker the capture runs under the lease context. A capture whose lease is
// lost before it writes stores no bytes, seals nothing and reports a retryable result.
func TestCaptureArtifactOnceStopsWhenTheLeaseIsLost(t *testing.T) {
	r := newCaptureRig(t)
	locker := &lostLeaseLocker{}
	r.svc.SetCaptureLock(locker)
	_, _, err := r.svc.CaptureArtifactOnce(context.Background(), "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
	if !errors.Is(err, ErrCaptureRetry) {
		t.Fatalf("err = %v, want ErrCaptureRetry", err)
	}
	if locker.claims != 1 || locker.released != 1 {
		t.Fatalf("lease claims=%d releases=%d, want 1 and 1", locker.claims, locker.released)
	}
	if n := r.blobs.count(); n != 0 {
		t.Fatalf("stored %d blobs after a lost lease, want 0", n)
	}
	if n := len(r.links(t, "eng-1")); n != 0 {
		t.Fatalf("ledger has %d links after a lost lease, want 0", n)
	}
	if n := r.audit.count("evidence.captured"); n != 0 {
		t.Fatalf("capture audited %d times after a lost lease, want 0", n)
	}
}

// cancelOnPutBlobs fails a Put the way a blob writer does when its context ends mid-write:
// it runs cancel, then returns the context error, and stores nothing.
type cancelOnPutBlobs struct {
	*lockedBlobs
	cancel func()
}

func (b *cancelOnPutBlobs) Put(ctx context.Context, _ string, _ []byte) error {
	b.cancel()
	<-ctx.Done()
	return ctx.Err()
}

// cancelableLeaseLocker grants a live lease whose cancel function the test holds, so the
// test can end the reservation at a chosen point while the caller's context stays active.
type cancelableLeaseLocker struct {
	cancel context.CancelFunc
}

func (l *cancelableLeaseLocker) TryLock(ctx context.Context, key string) (func(), bool, error) {
	_, release, ok, err := l.TryLockLeased(ctx, key)
	return release, ok, err
}

func (l *cancelableLeaseLocker) TryLockLeased(ctx context.Context, _ string) (context.Context, func(), bool, error) {
	leaseCtx, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	return leaseCtx, cancel, true, nil
}

// A reservation that ends, or a caller that goes away, during the blob write leaves no link
// and no audit event. Only the lost reservation is a retry hint. The caller's own
// cancellation keeps its context error, so it never maps to 503 with Retry-After.
func TestCaptureArtifactOnceClassifiesAnInterruptedPut(t *testing.T) {
	for _, tc := range []struct {
		name string
		// cancelCaller ends the caller's context during Put instead of the lease.
		cancelCaller bool
		wantRetry    bool
	}{
		{name: "lease lost during put, caller still waiting", cancelCaller: false, wantRetry: true},
		{name: "caller canceled during put", cancelCaller: true, wantRetry: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &interruptingStore{concurrentEvidenceStore: newConcurrentEvidenceStore()}
			audit := &onceAudit{}
			callerCtx, cancelCaller := context.WithCancel(context.Background())
			defer cancelCaller()
			locker := &cancelableLeaseLocker{}
			blobs := &cancelOnPutBlobs{lockedBlobs: newLockedBlobs()}
			blobs.cancel = func() {
				if tc.cancelCaller {
					cancelCaller()
					return
				}
				locker.cancel()
			}
			svc, err := NewService(store, blobs, audit, &stepClock{t: time.Unix(1_700_000_000, 0).UTC()}, &randomTestIDs{})
			if err != nil {
				t.Fatal(err)
			}
			svc.SetCaptureLock(locker)

			_, _, err = svc.CaptureArtifactOnce(callerCtx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
			if err == nil {
				t.Fatal("interrupted Put reported success")
			}
			if got := errors.Is(err, ErrCaptureRetry); got != tc.wantRetry {
				t.Fatalf("errors.Is(err, ErrCaptureRetry) = %v, want %v (err = %v)", got, tc.wantRetry, err)
			}
			if !tc.wantRetry && !errors.Is(err, context.Canceled) {
				t.Fatalf("caller cancellation lost its context error: %v", err)
			}
			items, err := store.ListByEngagement(context.Background(), "eng-1")
			if err != nil {
				t.Fatal(err)
			}
			if len(items) != 0 {
				t.Fatalf("ledger has %d links after an interrupted Put, want 0", len(items))
			}
			if n := audit.count("evidence.captured"); n != 0 {
				t.Fatalf("capture audited %d times after an interrupted Put, want 0", n)
			}
		})
	}
}

// A caller that goes away before the blob write gets its own context error, not a retry
// hint, and nothing is stored.
func TestCaptureArtifactOnceCallerCanceledBeforePut(t *testing.T) {
	r := newCaptureRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "artifact", "f.bin", []byte("data"), "")
	if errors.Is(err, ErrCaptureRetry) || !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the caller's context.Canceled without ErrCaptureRetry", err)
	}
	if n := r.blobs.count(); n != 0 {
		t.Fatalf("stored %d blobs for a canceled caller, want 0", n)
	}
	if n := len(r.links(t, "eng-1")); n != 0 {
		t.Fatalf("ledger has %d links for a canceled caller, want 0", n)
	}
}
