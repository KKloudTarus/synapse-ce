package report

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/report"
)

// countingBlobs is an object store that records full-body reads and the bytes they move.
type countingBlobs struct {
	mu     sync.Mutex
	m      map[string][]byte
	gets   []string
	got    int
	puts   int
	putLen int
}

func (b *countingBlobs) Put(_ context.Context, sha string, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[sha] = slices.Clone(data)
	b.puts++
	b.putLen += len(data)
	return nil
}

func (b *countingBlobs) Get(_ context.Context, sha string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.gets = append(b.gets, sha)
	data, ok := b.m[sha]
	if !ok {
		return nil, shared.ErrNotFound
	}
	b.got += len(data)
	return slices.Clone(data), nil
}

func (b *countingBlobs) resetReads() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.gets, b.got = nil, 0
}

// countingLedger counts ledger listings, the store operation an export issues to read the
// chain and the artifact metadata (one query per call on the PostgreSQL store).
type countingLedger struct {
	ports.EvidenceStore
	mu    sync.Mutex
	lists int
}

func (c *countingLedger) ListByEngagement(ctx context.Context, id shared.ID) ([]evdom.Evidence, error) {
	c.mu.Lock()
	c.lists++
	c.mu.Unlock()
	return c.EvidenceStore.ListByEngagement(ctx, id)
}

type exhibitRig struct {
	ctx    context.Context
	eng    *engagement.Engagement
	repo   *memory.EngagementRepository
	blobs  *countingBlobs
	ledger *countingLedger
	vault  *reportLedger
	shots  []string // blob digests of the captured PNGs, in capture order
	texts  []string // blob digests of the captured text bodies
}

// newExhibitRig captures `texts` small HTTP transcripts and then `images` distinct PNG
// screenshots through the real evidence vault, as the capture route does.
func newExhibitRig(t *testing.T, texts, images int) *exhibitRig {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	eng := sampleEngagement()
	eng.ID, eng.Status = "exhibits", engagement.StatusDraft
	repo := memory.NewEngagementRepository()
	if err := repo.Create(ctx, eng); err != nil {
		t.Fatal(err)
	}
	r := &exhibitRig{ctx: ctx, eng: eng, repo: repo, blobs: &countingBlobs{m: map[string][]byte{}},
		ledger: &countingLedger{EvidenceStore: memory.NewEvidenceStore()}, vault: new(reportLedger)}
	svc, err := evidence.NewService(r.ledger, r.blobs, r.vault, r.vault, r.vault)
	if err != nil {
		t.Fatal(err)
	}
	r.vault.ledger = svc
	for i := 0; i < texts; i++ {
		body := []byte(fmt.Sprintf("GET /item/%d HTTP/1.1\r\nHost: example.test\r\n\r\n", i))
		link, err := svc.CaptureArtifact(ctx, eng.ID, "reviewer", "http", fmt.Sprintf("request-%03d.png", i), body, "")
		if err != nil {
			t.Fatal(err)
		}
		r.texts = append(r.texts, link.StorageRef)
	}
	for i := 0; i < images; i++ {
		// Bytes after IEND keep the PNG decodable and give each screenshot its own digest.
		body := append(slices.Clone(tinyPNG), byte(i), byte(i>>8))
		link, err := svc.CaptureArtifact(ctx, eng.ID, "reviewer", "screenshot", fmt.Sprintf("shot-%03d.txt", i), body, "")
		if err != nil {
			t.Fatal(err)
		}
		r.shots = append(r.shots, link.StorageRef)
	}
	return r
}

func (r *exhibitRig) export(t *testing.T, format, typ string) ([]byte, error) {
	t.Helper()
	svc := reportuc.NewService(r.repo, memory.NewFindingRepository(), nil, r.vault.ledger, NewRenderer(), r.vault, r.vault, "test")
	svc.RegisterFormat(reportuc.FormatHTML, NewHTMLRenderer())
	svc.RegisterFormat(reportuc.FormatDOCX, NewDOCXRenderer())
	data, _, _, err := svc.Render(r.ctx, r.eng.TenantID, r.eng.ID, reportuc.Options{Format: format, Type: typ})
	if err != nil {
		return nil, err
	}
	if format == reportuc.FormatDOCX {
		data = unzipDOCX(t, data)["word/document.xml"]
	}
	return data, nil
}

// captionOrder returns the screenshot captions in the order the document shows them.
func captionOrder(doc []byte, shots []string) []string {
	type at struct {
		pos int
		sha string
	}
	var seen []at
	for _, sha := range shots {
		if i := bytes.Index(doc, []byte("sha256 "+sha)); i >= 0 {
			seen = append(seen, at{i, sha})
		}
	}
	slices.SortFunc(seen, func(a, b at) int { return a.pos - b.pos })
	out := make([]string, len(seen))
	for i, s := range seen {
		out[i] = s.sha
	}
	return out
}

// TestExportReadsOnlyEmbeddableCapturesEndToEnd captures through the real vault and exports
// through the real report service and renderers. The 60 text captures carry the sealed sniff, so
// selection reads only the 50 screenshots, in capture order, whatever the filenames claim.
func TestExportReadsOnlyEmbeddableCapturesEndToEnd(t *testing.T) {
	r := newExhibitRig(t, 60, 50)
	if r.blobs.puts != 110 {
		t.Fatalf("captures stored %d objects, want 110", r.blobs.puts)
	}
	pngBytes := 0
	for _, sha := range r.shots {
		pngBytes += len(r.blobs.m[sha])
	}
	for _, typ := range []string{reportuc.TypeExternal, reportuc.TypeRetest} {
		for _, format := range []string{reportuc.FormatHTML, reportuc.FormatDOCX} {
			t.Run(typ+"/"+format, func(t *testing.T) {
				r.blobs.resetReads()
				r.ledger.lists = 0
				doc, err := r.export(t, format, typ)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(r.blobs.gets, r.shots) {
					t.Fatalf("object reads = %d, want exactly the 50 screenshots in capture order", len(r.blobs.gets))
				}
				if r.blobs.got != pngBytes {
					t.Fatalf("bytes read = %d, want %d (screenshots only)", r.blobs.got, pngBytes)
				}
				if r.ledger.lists != 1 {
					t.Fatalf("ledger listings = %d, want 1 per export", r.ledger.lists)
				}
				if got := captionOrder(doc, r.shots); !slices.Equal(got, r.shots) {
					t.Fatalf("document shows %d screenshots, want all 50 in capture order", len(got))
				}
				for _, sha := range r.texts {
					if bytes.Contains(doc, []byte(sha)) {
						t.Fatalf("text capture %s appears as an exhibit", sha)
					}
				}
			})
		}
	}
	first, err := r.export(t, reportuc.FormatHTML, reportuc.TypeExternal)
	if err != nil {
		t.Fatal(err)
	}
	again, err := r.export(t, reportuc.FormatHTML, reportuc.TypeExternal)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, again) {
		t.Fatal("a repeat export of an unchanged ledger differs")
	}
}

// TestExportAvailabilityContract pins what an HTML or DOCX export checks per artifact. Every
// artifact that could become an exhibit is read and re-verified, so a lost screenshot still fails
// the export. A capture whose sealed sniff is not a raster type can never be shown and is not
// read, the same contract already applied to artifacts above the embed size limit. The ledger
// verdict does not depend on object availability, so the chain still verifies.
func TestExportAvailabilityContract(t *testing.T) {
	t.Run("lost screenshot fails the export", func(t *testing.T) {
		r := newExhibitRig(t, 2, 2)
		delete(r.blobs.m, r.shots[1])
		for _, format := range []string{reportuc.FormatHTML, reportuc.FormatDOCX} {
			if _, err := r.export(t, format, reportuc.TypeExternal); err == nil {
				t.Fatalf("%s export succeeded with an unreadable screenshot", format)
			}
		}
	})
	t.Run("lost text capture does not fail the export or the chain", func(t *testing.T) {
		r := newExhibitRig(t, 2, 2)
		delete(r.blobs.m, r.texts[0])
		for _, format := range []string{reportuc.FormatHTML, reportuc.FormatDOCX} {
			doc, err := r.export(t, format, reportuc.TypeExternal)
			if err != nil {
				t.Fatalf("%s export failed on a text body it never shows: %v", format, err)
			}
			if got := captionOrder(doc, r.shots); !slices.Equal(got, r.shots) {
				t.Fatalf("%s shows %v, want both screenshots", format, got)
			}
		}
		verdict, err := r.vault.ledger.Verify(r.ctx, r.eng.ID)
		if err != nil || !verdict.Intact || verdict.Verified != 4 {
			t.Fatalf("chain verdict = %+v, %v; want 4 intact links", verdict, err)
		}
	})
}
