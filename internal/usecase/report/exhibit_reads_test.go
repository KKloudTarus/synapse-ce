package report

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// countingEvidence records every full-body read so a test can assert which artifacts the
// exhibit selection fetched.
type countingEvidence struct {
	artifacts  []ports.EvidenceArtifact
	bytesBySHA map[string][]byte
	failSHA    string

	mu    sync.Mutex
	reads []string
	bytes int
}

func (c *countingEvidence) ListArtifacts(context.Context, shared.ID) ([]ports.EvidenceArtifact, error) {
	return slices.Clone(c.artifacts), nil
}

func (c *countingEvidence) ArtifactBytes(_ context.Context, _ shared.ID, sha string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads = append(c.reads, sha)
	if sha == c.failSHA {
		return nil, errors.New("object unavailable")
	}
	b, ok := c.bytesBySHA[sha]
	if !ok {
		return nil, shared.ErrNotFound
	}
	c.bytes += len(b)
	return b, nil
}

func (c *countingEvidence) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads, c.bytes = nil, 0
}

func distinctPNG(i int) []byte {
	return append(slices.Clone(tinyPNG), byte(i), byte(i>>8), 0x00, 0x01)
}

// exhibitLedger builds `images` distinct PNG artifacts, optionally preceded by `texts` small text
// captures. sealed controls whether the captures carry the server-sniffed content type.
func exhibitLedger(images, texts int, sealed bool) *countingEvidence {
	ev := &countingEvidence{bytesBySHA: map[string][]byte{}}
	for i := 0; i < texts; i++ {
		sha := fmt.Sprintf("text%03d", i)
		body := []byte(fmt.Sprintf("GET /item/%d HTTP/1.1\r\nHost: example.test\r\n\r\n", i))
		ev.bytesBySHA[sha] = body
		a := ports.EvidenceArtifact{Kind: "http", Filename: sha + ".txt", SHA256: sha, Size: len(body)}
		if sealed {
			a.ContentType = "text/plain; charset=utf-8"
		}
		ev.artifacts = append(ev.artifacts, a)
	}
	for i := 0; i < images; i++ {
		sha := fmt.Sprintf("png%03d", i)
		body := distinctPNG(i)
		ev.bytesBySHA[sha] = body
		a := ports.EvidenceArtifact{Kind: "screenshot", Filename: sha + ".png", SHA256: sha, Size: len(body)}
		if sealed {
			a.ContentType = "image/png"
		}
		ev.artifacts = append(ev.artifacts, a)
	}
	return ev
}

func manyFindings(n int) []finding.Finding {
	out := make([]finding.Finding, n)
	for i := range out {
		out[i] = finding.Finding{
			ID: shared.ID(fmt.Sprintf("manual:%d", i)), Title: fmt.Sprintf("Finding %d", i),
			Severity: shared.SeverityMedium, Status: finding.StatusConfirmed, Priority: 2, Description: "desc",
		}
	}
	return out
}

func renderExhibits(t *testing.T, ev ports.ReportEvidenceProvider, format, typ string) ports.ReportSection {
	t.Helper()
	svc, html := newServiceFull(ports.ReportInsight{EvidenceIntact: true}, manyFindings(500), nil, ev)
	docx := &captureRenderer{}
	svc.RegisterFormat(FormatDOCX, docx)
	if _, _, _, err := svc.Render(context.Background(), "", "e1", Options{Format: format, Type: typ}); err != nil {
		t.Fatalf("render %s %s: %v", typ, format, err)
	}
	doc := html.last
	if format == FormatDOCX {
		doc = docx.last
	}
	sec := findSection(doc, "Evidence Exhibits")
	if sec == nil {
		t.Fatalf("render %s %s: no Evidence Exhibits section", typ, format)
	}
	return *sec
}

func imageDigests(sec ports.ReportSection) []string {
	out := make([]string, len(sec.Images))
	for i, img := range sec.Images {
		out[i] = img.SHA256
	}
	return out
}

func TestExhibitSelectionSkipsSealedNonImages(t *testing.T) {
	cases := []struct {
		name      string
		texts     int
		sealed    bool
		wantReads int
	}{
		{"images only", 0, true, 50},
		{"60 sealed text captures first", 60, true, 50},
		{"60 legacy text captures first", 60, false, 110},
	}
	var want []string
	for i := 0; i < 50; i++ {
		want = append(want, fmt.Sprintf("png%03d", i))
	}
	for _, typ := range []string{TypeExternal, TypeRetest} {
		for _, format := range []string{FormatHTML, FormatDOCX} {
			for _, tc := range cases {
				t.Run(fmt.Sprintf("%s/%s/%s", typ, format, tc.name), func(t *testing.T) {
					ev := exhibitLedger(50, tc.texts, tc.sealed)
					sec := renderExhibits(t, ev, format, typ)
					if got := imageDigests(sec); !slices.Equal(got, want) {
						t.Fatalf("embedded digests = %v, want the 50 PNGs in chain order", got)
					}
					if len(ev.reads) != tc.wantReads {
						t.Fatalf("full reads = %d, want %d", len(ev.reads), tc.wantReads)
					}
					for _, sha := range ev.reads {
						if tc.sealed && sha[:4] == "text" {
							t.Fatalf("read sealed text capture %s", sha)
						}
					}
				})
			}
		}
	}
}

func TestExhibitSelectionMatchesFullReadOnASnapshot(t *testing.T) {
	sealed := exhibitLedger(50, 60, true)
	legacy := exhibitLedger(50, 60, false)
	a := renderExhibits(t, sealed, FormatHTML, TypeExternal)
	b := renderExhibits(t, legacy, FormatHTML, TypeExternal)
	if !slices.Equal(imageDigests(a), imageDigests(b)) || !slices.Equal(a.Paragraphs, b.Paragraphs) {
		t.Fatalf("sealed and legacy ledgers selected different exhibits:\n%v\n%v", a.Paragraphs, b.Paragraphs)
	}
	if sealed.bytes >= legacy.bytes {
		t.Fatalf("sealed transfer %d bytes, legacy %d: the text bodies were still fetched", sealed.bytes, legacy.bytes)
	}
	sealed.reset()
	again := renderExhibits(t, sealed, FormatHTML, TypeExternal)
	if !slices.Equal(imageDigests(a), imageDigests(again)) || !slices.Equal(a.Paragraphs, again.Paragraphs) {
		t.Fatal("a repeat export of the same snapshot selected different exhibits")
	}
}

// countingBlobs and countingStore count object reads and ledger queries on the real capture path.
type countingBlobs struct {
	m            map[string][]byte
	gets, nbytes int
}

func (b *countingBlobs) Put(_ context.Context, key string, data []byte) error {
	b.m[key] = slices.Clone(data)
	return nil
}

func (b *countingBlobs) Get(_ context.Context, key string) ([]byte, error) {
	b.gets++
	data, ok := b.m[key]
	if !ok {
		return nil, shared.ErrNotFound
	}
	b.nbytes += len(data)
	return slices.Clone(data), nil
}

type countingStore struct {
	ports.EvidenceStore
	lists int
}

func (s *countingStore) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]evdom.Evidence, error) {
	s.lists++
	return s.EvidenceStore.ListByEngagement(ctx, engagementID)
}

type discardAudit struct{}

func (discardAudit) Record(context.Context, ports.AuditEntry) error { return nil }

type sequentialIDs struct{ n int }

func (g *sequentialIDs) NewID() shared.ID { g.n++; return shared.ID(fmt.Sprintf("ev-%d", g.n)) }

// Captures made through the evidence service reach exhibit selection through the verified report
// snapshot, so the real path skips the text bodies without a filename or client hint.
func TestCapturedLedgerSkipsTextBodiesOnTheVerifiedPath(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	blobs := &countingBlobs{m: map[string][]byte{}}
	store := &countingStore{EvidenceStore: memory.NewEvidenceStore()}
	vault, err := evidence.NewService(store, blobs, discardAudit{}, fakeClock{}, &sequentialIDs{})
	if err != nil {
		t.Fatal(err)
	}
	ledger := exhibitLedger(50, 60, false)
	var want []string
	imageBytes := 0
	for _, a := range ledger.artifacts {
		link, err := vault.CaptureArtifact(ctx, "e1", "alice", a.Kind, a.Filename, ledger.bytesBySHA[a.SHA256], "")
		if err != nil {
			t.Fatal(err)
		}
		if a.Kind == "screenshot" {
			want = append(want, link.StorageRef)
			imageBytes += a.Size
		}
	}
	for _, typ := range []string{TypeExternal, TypeRetest} {
		for _, format := range []string{FormatHTML, FormatDOCX} {
			t.Run(typ+"/"+format, func(t *testing.T) {
				blobs.gets, blobs.nbytes, store.lists = 0, 0, 0
				rep, exhibits, err := vault.VerifyForReport(ctx, "e1")
				if err != nil {
					t.Fatal(err)
				}
				svc, html := newServiceFull(ports.ReportInsight{EvidenceIntact: rep.Intact, VerifiedExhibits: exhibits}, manyFindings(500), nil, vault)
				docx := &captureRenderer{}
				svc.RegisterFormat(FormatDOCX, docx)
				if _, _, _, err := svc.Render(ctx, "tenant", "e1", Options{Format: format, Type: typ}); err != nil {
					t.Fatal(err)
				}
				doc := html.last
				if format == FormatDOCX {
					doc = docx.last
				}
				sec := findSection(doc, "Evidence Exhibits")
				if sec == nil || !slices.Equal(imageDigests(*sec), want) {
					t.Fatal("embedded digests differ from the 50 captured PNGs in chain order")
				}
				if blobs.gets != 50 || blobs.nbytes != imageBytes || store.lists != 1 {
					t.Fatalf("object reads = %d (%d bytes), ledger queries = %d; want 50 (%d bytes) and 1", blobs.gets, blobs.nbytes, store.lists, imageBytes)
				}
			})
		}
	}
}

func TestExhibitSelectionEdgeCases(t *testing.T) {
	t.Run("51st eligible image is read and disclosed as omitted", func(t *testing.T) {
		ev := exhibitLedger(51, 60, true)
		sec := renderExhibits(t, ev, FormatHTML, TypeExternal)
		if len(sec.Images) != maxExhibitImages || len(ev.reads) != 51 {
			t.Fatalf("images=%d reads=%d, want %d images and 51 reads", len(sec.Images), len(ev.reads), maxExhibitImages)
		}
		if last := sec.Paragraphs[len(sec.Paragraphs)-1]; last != "Omitted image 1 of 1 due to report limits  ·  png050.png  ·  sha256 png050" {
			t.Fatalf("omission line = %q", last)
		}
	})
	t.Run("misleading names follow the sealed bytes, not the extension", func(t *testing.T) {
		ev := &countingEvidence{bytesBySHA: map[string][]byte{"t": []byte("plain text"), "p": distinctPNG(1)}}
		ev.artifacts = []ports.EvidenceArtifact{
			{Filename: "screenshot.png", SHA256: "t", Size: 10, ContentType: "text/plain; charset=utf-8"},
			{Filename: "notes.txt", SHA256: "p", Size: len(ev.bytesBySHA["p"]), ContentType: "image/png"},
		}
		sec := renderExhibits(t, ev, FormatHTML, TypeExternal)
		if got := imageDigests(sec); !slices.Equal(got, []string{"p"}) || !slices.Equal(ev.reads, []string{"p"}) {
			t.Fatalf("embedded=%v reads=%v, want only the sealed PNG", got, ev.reads)
		}
	})
	t.Run("a sealed image type whose bytes are not raster is rejected after the read", func(t *testing.T) {
		ev := &countingEvidence{bytesBySHA: map[string][]byte{"x": []byte("<svg></svg>")}}
		ev.artifacts = []ports.EvidenceArtifact{{Filename: "x.png", SHA256: "x", Size: 11, ContentType: "image/png"}}
		svc, cap := newServiceFull(ports.ReportInsight{EvidenceIntact: true}, sampleFindings(), nil, ev)
		if _, _, _, err := svc.Render(context.Background(), "", "e1", Options{Format: FormatHTML, Type: TypeExternal}); err != nil {
			t.Fatal(err)
		}
		if findSection(cap.last, "Evidence Exhibits") != nil || len(ev.reads) != 1 {
			t.Fatalf("an inconsistent sealed type must be checked against the bytes; reads=%v", ev.reads)
		}
	})
	t.Run("a failed image read still fails the export", func(t *testing.T) {
		ev := exhibitLedger(3, 2, true)
		ev.failSHA = "png001"
		svc, _ := newServiceFull(ports.ReportInsight{EvidenceIntact: true}, sampleFindings(), nil, ev)
		if _, _, _, err := svc.Render(context.Background(), "", "e1", Options{Format: FormatHTML, Type: TypeExternal}); err == nil {
			t.Fatal("an unreadable eligible image must fail the export")
		}
	})
	t.Run("a legacy text capture is still read, so its failure still fails the export", func(t *testing.T) {
		ev := exhibitLedger(1, 1, false)
		ev.failSHA = "text000"
		svc, _ := newServiceFull(ports.ReportInsight{EvidenceIntact: true}, sampleFindings(), nil, ev)
		if _, _, _, err := svc.Render(context.Background(), "", "e1", Options{Format: FormatHTML, Type: TypeExternal}); err == nil {
			t.Fatal("a legacy artifact without a sealed type must be read and its failure reported")
		}
	})
	t.Run("oversized sealed images are skipped without a read", func(t *testing.T) {
		ev := exhibitLedger(1, 0, true)
		ev.artifacts[0].Size = maxExhibitBytes + 1
		svc, _ := newServiceFull(ports.ReportInsight{EvidenceIntact: true}, sampleFindings(), nil, ev)
		if _, _, _, err := svc.Render(context.Background(), "", "e1", Options{Format: FormatHTML, Type: TypeExternal}); err != nil {
			t.Fatal(err)
		}
		if len(ev.reads) != 0 {
			t.Fatalf("reads = %v, want none", ev.reads)
		}
	})
	t.Run("cancellation stops selection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := loadExhibits(ctx, "e1", exhibitLedger(5, 5, true)); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

// BenchmarkLoadExhibits compares a ledger whose 60 text captures carry a sealed type with a
// legacy ledger of the same shape. reads/op and bytes-read/op are the object-store cost.
func BenchmarkLoadExhibits(b *testing.B) {
	for _, tc := range []struct {
		name   string
		sealed bool
	}{{"sealed", true}, {"legacy", false}} {
		b.Run(tc.name, func(b *testing.B) {
			ev := exhibitLedger(50, 60, tc.sealed)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ev.reset()
				if _, err := loadExhibits(context.Background(), "e1", ev); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(ev.reads)), "reads/op")
			b.ReportMetric(float64(ev.bytes), "bytes-read/op")
		})
	}
}
