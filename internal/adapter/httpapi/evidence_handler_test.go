package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// in-test evidence store + blob store (adapter tests stay infra-free).
type evStoreFake struct {
	items map[shared.ID][]evdom.Evidence
}

func newEvStoreFake() *evStoreFake { return &evStoreFake{items: map[shared.ID][]evdom.Evidence{}} }
func (s *evStoreFake) Append(_ context.Context, xs []evdom.Evidence) error {
	for _, e := range xs {
		s.items[e.EngagementID] = append(s.items[e.EngagementID], e)
	}
	return nil
}
func (s *evStoreFake) ListByEngagement(_ context.Context, id shared.ID) ([]evdom.Evidence, error) {
	return s.items[id], nil
}
func (s *evStoreFake) Head(_ context.Context, id shared.ID) (string, error) {
	c := s.items[id]
	if len(c) == 0 {
		return "", nil
	}
	return c[len(c)-1].Hash, nil
}

func (s *evStoreFake) LookupSealedForFinding(_ context.Context, engagementID, findingID shared.ID, kind string) (evdom.Evidence, bool, error) {
	chain := s.items[engagementID]
	for i := len(chain) - 1; i >= 0; i-- {
		e := chain[i]
		if e.FindingID == findingID && e.Kind == kind {
			return e, true, nil
		}
	}
	return evdom.Evidence{}, false, nil
}

type blobFake struct{ m map[string][]byte }

func newBlobFake() *blobFake                                        { return &blobFake{m: map[string][]byte{}} }
func (b *blobFake) Put(_ context.Context, k string, d []byte) error { b.m[k] = d; return nil }
func (b *blobFake) Get(_ context.Context, k string) ([]byte, error) {
	d, ok := b.m[k]
	if !ok {
		return nil, shared.ErrNotFound
	}
	return d, nil
}

// onceFakeAudit is an idempotent audit double: RecordOnce dedupes by idempotency_key, and fail
// makes that many RecordOnce calls fail first.
type onceFakeAudit struct {
	fakeAudit
	fail int
}

func (f *onceFakeAudit) RecordOnce(ctx context.Context, e ports.AuditEntry) error {
	if f.fail > 0 {
		f.fail--
		return errors.New("audit write lost")
	}
	for _, existing := range f.entries {
		if existing.Metadata["idempotency_key"] != "" && existing.Metadata["idempotency_key"] == e.Metadata["idempotency_key"] {
			return nil
		}
	}
	return f.Record(ctx, e)
}

func newEvidenceRouter(t *testing.T) (*Router, *blobFake) {
	rt, blobs, _ := newEvidenceRouterWithAudit(t)
	return rt, blobs
}

func newEvidenceRouterWithAudit(t *testing.T) (*Router, *blobFake, *onceFakeAudit) {
	t.Helper()
	repo := newEngRepoFake()
	audit := &onceFakeAudit{}
	clock := fixedClock{t: time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)}
	engSvc := enguc.NewService(repo, clock, engIDs{}, audit)
	if _, err := engSvc.Create(context.Background(), enguc.CreateInput{Name: "Acme", Client: "Acme"}); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	blobs := newBlobFake()
	evSvc, err := evidenceuc.NewService(newEvStoreFake(), blobs, audit, clock, engIDs{})
	if err != nil {
		t.Fatal(err)
	}
	return &Router{log: discardLog(), eng: engSvc, evidence: evSvc}, blobs, audit
}

func TestCaptureEvidenceHandler(t *testing.T) {
	rt, blobs := newEvidenceRouter(t)
	body := `{"kind":"screenshot","filename":"shot.png","note":"login","content_base64":"` +
		base64.StdEncoding.EncodeToString([]byte("screenshot-bytes")) + `"}`

	req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements/eng-1/evidence", strings.NewReader(body))
	req.SetPathValue("id", "eng-1")
	rec := httptest.NewRecorder()
	rt.captureEvidence(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("capture: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var link map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &link); err != nil {
		t.Fatal(err)
	}
	ref, _ := link["StorageRef"].(string)
	if ref == "" || blobs.m[ref] == nil {
		t.Fatalf("blob not stored under StorageRef %q", ref)
	}

	// Unknown engagement -> 404. In production this route is wrapped by withEngTenant (the
	// tenant-isolation chokepoint), which is also what 404s an unknown engagement; exercise it
	// through the wrapper since the handler itself no longer repeats the lookup.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/engagements/nope/evidence", strings.NewReader(body))
	req.SetPathValue("id", "nope")
	rec = httptest.NewRecorder()
	rt.withEngTenant(rt.captureEvidence)(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown engagement: want 404, got %d", rec.Code)
	}

	// Invalid base64 -> 400.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/engagements/eng-1/evidence", strings.NewReader(`{"content_base64":"!!!"}`))
	req.SetPathValue("id", "eng-1")
	rec = httptest.NewRecorder()
	rt.captureEvidence(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad base64: want 400, got %d", rec.Code)
	}
}

func TestDownloadArtifactHandler(t *testing.T) {
	rt, blobs := newEvidenceRouter(t)
	data := []byte("screenshot-bytes")
	body := `{"kind":"screenshot","content_base64":"` + base64.StdEncoding.EncodeToString(data) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements/eng-1/evidence", strings.NewReader(body))
	req.SetPathValue("id", "eng-1")
	rec := httptest.NewRecorder()
	rt.captureEvidence(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("capture: %d", rec.Code)
	}
	var link map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &link)
	sha := link["StorageRef"].(string)

	// Download returns the exact bytes.
	dl := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/eng-1/evidence/"+sha, nil)
		req.SetPathValue("id", "eng-1")
		req.SetPathValue("sha", sha)
		rec := httptest.NewRecorder()
		rt.downloadArtifact(rec, req)
		return rec
	}
	rec = dl()
	if rec.Code != http.StatusOK || rec.Body.String() != string(data) {
		t.Fatalf("download: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Tamper the stored blob -> integrity check fails with 409.
	blobs.m[sha] = []byte("tampered")
	if rec := dl(); rec.Code != http.StatusConflict {
		t.Errorf("tampered artifact: want 409, got %d", rec.Code)
	}
}

func TestCaptureEvidenceIdempotencyKey(t *testing.T) {
	encode := func(data, note string) string {
		return `{"kind":"screenshot","filename":"shot.png","note":"` + note + `","content_base64":"` +
			base64.StdEncoding.EncodeToString([]byte(data)) + `"}`
	}
	post := func(rt *Router, body, actor string, keys ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements/eng-1/evidence", strings.NewReader(body))
		req.SetPathValue("id", "eng-1")
		for _, k := range keys {
			req.Header.Add("Idempotency-Key", k)
		}
		if actor != "" {
			req = withPrincipal(req, actor, "operator")
		}
		rec := httptest.NewRecorder()
		rt.captureEvidence(rec, req)
		return rec
	}
	linkID := func(t *testing.T, rec *httptest.ResponseRecorder) string {
		t.Helper()
		var link map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &link); err != nil {
			t.Fatal(err)
		}
		id, _ := link["ID"].(string)
		return id
	}

	t.Run("replay returns the first link", func(t *testing.T) {
		rt, _ := newEvidenceRouter(t)
		first := post(rt, encode("bytes", "n"), "alice", "key-1")
		if first.Code != http.StatusCreated || first.Header().Get("Idempotency-Replayed") != "" {
			t.Fatalf("first: code=%d replayed=%q body=%s", first.Code, first.Header().Get("Idempotency-Replayed"), first.Body.String())
		}
		again := post(rt, encode("bytes", "n"), "alice", "key-1")
		if again.Code != http.StatusOK || again.Header().Get("Idempotency-Replayed") != "true" {
			t.Fatalf("retry: code=%d replayed=%q body=%s", again.Code, again.Header().Get("Idempotency-Replayed"), again.Body.String())
		}
		if linkID(t, again) != linkID(t, first) {
			t.Fatalf("retry returned %s, want %s", linkID(t, again), linkID(t, first))
		}
		items, err := rt.evidence.List(context.Background(), "eng-1")
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 {
			t.Fatalf("ledger has %d links, want 1", len(items))
		}
	})

	t.Run("replay restores a missing artifact before it answers", func(t *testing.T) {
		rt, blobs := newEvidenceRouter(t)
		if rec := post(rt, encode("bytes", "n"), "alice", "key-1"); rec.Code != http.StatusCreated {
			t.Fatalf("first: %d %s", rec.Code, rec.Body.String())
		}
		for k := range blobs.m {
			delete(blobs.m, k)
		}
		again := post(rt, encode("bytes", "n"), "alice", "key-1")
		if again.Code != http.StatusOK || again.Header().Get("Idempotency-Replayed") != "true" {
			t.Fatalf("replay: code=%d replayed=%q body=%s", again.Code, again.Header().Get("Idempotency-Replayed"), again.Body.String())
		}
		if len(blobs.m) != 1 {
			t.Fatalf("replay left %d stored objects, want the restored one", len(blobs.m))
		}
	})

	t.Run("replay of a corrupt artifact is 409, not a retry hint", func(t *testing.T) {
		rt, blobs := newEvidenceRouter(t)
		if rec := post(rt, encode("bytes", "n"), "alice", "key-1"); rec.Code != http.StatusCreated {
			t.Fatalf("first: %d %s", rec.Code, rec.Body.String())
		}
		for k := range blobs.m {
			blobs.m[k] = []byte("tampered")
		}
		rec := post(rt, encode("bytes", "n"), "alice", "key-1")
		if rec.Code != http.StatusConflict || rec.Header().Get("Retry-After") != "" || !strings.Contains(rec.Body.String(), "integrity") {
			t.Fatalf("corrupt replay: want 409 naming integrity without Retry-After, got %d %q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
		}
		for _, v := range blobs.m {
			if string(v) != "tampered" {
				t.Fatalf("corrupt object was overwritten with %q", v)
			}
		}
	})

	t.Run("conflicting reuse is 409 and stores nothing", func(t *testing.T) {
		rt, blobs := newEvidenceRouter(t)
		if rec := post(rt, encode("bytes", "n"), "alice", "key-1"); rec.Code != http.StatusCreated {
			t.Fatalf("first: %d %s", rec.Code, rec.Body.String())
		}
		before := len(blobs.m)
		rec := post(rt, encode("other", "n"), "alice", "key-1")
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Idempotency-Key was already used") {
			t.Fatalf("conflict: want 409 naming the key, got %d %s", rec.Code, rec.Body.String())
		}
		if len(blobs.m) != before {
			t.Fatalf("conflicting reuse stored a blob")
		}
	})

	t.Run("lost audit write is 503 and the same key completes it", func(t *testing.T) {
		rt, _, audit := newEvidenceRouterWithAudit(t)
		audit.fail = 1
		rec := post(rt, encode("bytes", "n"), "alice", "key-1")
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), "Idempotency-Key") {
			t.Fatalf("lost audit: want 503 with Retry-After naming the key, got %d %q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
		}
		again := post(rt, encode("bytes", "n"), "alice", "key-1")
		if again.Code != http.StatusOK || again.Header().Get("Idempotency-Replayed") != "true" {
			t.Fatalf("retry: code=%d replayed=%q body=%s", again.Code, again.Header().Get("Idempotency-Replayed"), again.Body.String())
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
	})

	t.Run("unkeyed requests keep creating links", func(t *testing.T) {
		rt, _ := newEvidenceRouter(t)
		for i := 0; i < 2; i++ {
			if rec := post(rt, encode("bytes", "n"), "alice"); rec.Code != http.StatusCreated {
				t.Fatalf("unkeyed %d: %d", i, rec.Code)
			}
		}
		items, err := rt.evidence.List(context.Background(), "eng-1")
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 2 {
			t.Fatalf("ledger has %d links, want 2", len(items))
		}
	})

	t.Run("optional whitespace around a key is stripped", func(t *testing.T) {
		rt, _ := newEvidenceRouter(t)
		first := post(rt, encode("bytes", "n"), "alice", " \tkey-1\t ")
		if first.Code != http.StatusCreated {
			t.Fatalf("padded key: want 201, got %d %s", first.Code, first.Body.String())
		}
		again := post(rt, encode("bytes", "n"), "alice", "key-1")
		if again.Code != http.StatusOK || again.Header().Get("Idempotency-Replayed") != "true" {
			t.Fatalf("bare key after padded key: code=%d replayed=%q body=%s", again.Code, again.Header().Get("Idempotency-Replayed"), again.Body.String())
		}
	})

	invalid := []struct {
		name string
		keys []string
	}{
		{"empty", []string{""}},
		{"too long", []string{strings.Repeat("k", evidenceuc.MaxCaptureKeyLength+1)}},
		{"control character", []string{"key\x01"}},
		{"non-ascii", []string{"kéy"}},
		{"leading no-break space", []string{"\u00a0key"}},
		{"trailing no-break space", []string{"key\u00a0"}},
		{"leading next line", []string{"\u0085key"}},
		{"repeated header", []string{"a", "b"}},
	}
	for _, c := range invalid {
		t.Run("invalid key "+c.name, func(t *testing.T) {
			rt, blobs := newEvidenceRouter(t)
			rec := post(rt, encode("bytes", "n"), "alice", c.keys...)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Idempotency-Key") {
				t.Fatalf("want 400 naming the header, got %d %s", rec.Code, rec.Body.String())
			}
			if len(blobs.m) != 0 {
				t.Fatalf("an invalid key stored %d blobs", len(blobs.m))
			}
		})
	}
}
