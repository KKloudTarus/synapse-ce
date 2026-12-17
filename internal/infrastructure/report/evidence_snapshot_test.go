package report

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/report"
)

type reportLedger struct {
	ledger *evidence.Service
	next   int
}

func (r *reportLedger) NewID() shared.ID {
	r.next++
	return shared.ID(fmt.Sprintf("item-%d", r.next))
}
func (*reportLedger) Now() time.Time                                 { return time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC) }
func (*reportLedger) Record(context.Context, ports.AuditEntry) error { return nil }
func (r *reportLedger) ReportInsight(ctx context.Context, id shared.ID) (ports.ReportInsight, error) {
	verdict, snapshot, err := r.ledger.VerifyForReport(ctx, id)
	if err != nil {
		return ports.ReportInsight{}, err
	}
	return ports.ReportInsight{EvidenceIntact: verdict.Intact, EvidenceCount: verdict.Verified, EvidenceHead: verdict.Head, VerifiedExhibits: snapshot}, nil
}

func TestDraftEvidenceSnapshotAcrossFormats(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	eng := sampleEngagement()
	eng.ID, eng.Status = "draft", engagement.StatusDraft
	repo := memory.NewEngagementRepository()
	if err := repo.Create(ctx, eng); err != nil {
		t.Fatal(err)
	}
	store := memory.NewEvidenceStore()
	open := func() *reportLedger {
		t.Helper()
		r := new(reportLedger)
		svc, err := evidence.NewService(store, nil, r, r, r)
		if err != nil {
			t.Fatal(err)
		}
		r.ledger = svc
		return r
	}
	r := open()
	export := func(count int, head string) [][]byte {
		t.Helper()
		svc := reportuc.NewService(repo, memory.NewFindingRepository(), nil, r.ledger, NewRenderer(), r, r, "test")
		svc.RegisterFormat(reportuc.FormatHTML, NewHTMLRenderer())
		svc.RegisterFormat(reportuc.FormatDOCX, NewDOCXRenderer())
		pdf, _, err := svc.Generate(ctx, eng.TenantID, eng.ID)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
		if !strings.Contains(text, "No scan result is recorded.") || strings.Contains(text, "Scan completeness") || strings.Contains(text, "Origin attested") {
			t.Fatalf("draft claims a scan or attestation: %s", text)
		}
		if count == 0 {
			if strings.Contains(text, "Chain head") || strings.Contains(text, "VERIFIED") {
				t.Fatal("empty draft claims a chain head or verification")
			}
		} else if len(head) != 64 || strings.Count(text, "Evidence integrity") != 1 ||
			!strings.Contains(text, "VERIFIED – evidence chain intact") ||
			!strings.Contains(text, fmt.Sprintf("Evidence entries: %d ", count)) ||
			!strings.Contains(text, "Chain head (sha256): "+head) {
			t.Fatalf("draft PDF lost ledger %d, head %s: %s", count, head, text)
		}
		out := [][]byte{pdf}
		for _, format := range []string{reportuc.FormatHTML, reportuc.FormatDOCX} {
			data, _, _, err := svc.Render(ctx, eng.TenantID, eng.ID, reportuc.Options{Format: format})
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, data)
			if format == reportuc.FormatDOCX {
				data = unzipDOCX(t, data)["word/document.xml"]
			}
			if count > 0 && (!bytes.Contains(data, []byte(head)) || !bytes.Contains(data, []byte(fmt.Sprintf("Evidence ledger: %d entries, hash chain INTACT.", count)))) {
				t.Fatalf("%s lost ledger %d, head %s", format, count, head)
			}
		}
		return out
	}
	export(0, "")
	appendItem := func(note string) string {
		t.Helper()
		item, err := r.ledger.Seal(ctx, eng.ID, "manual", []byte(note), "reviewer")
		if err != nil {
			t.Fatal(err)
		}
		return item.Hash
	}
	before := export(1, appendItem("first observation"))
	head := appendItem("second observation")
	now := export(2, head)
	rows, err := store.ListByEngagement(ctx, eng.ID)
	if err != nil || len(rows) != 2 || rows[1].Hash != head {
		t.Fatalf("ledger readback: %v", err)
	}
	store = memory.NewEvidenceStore()
	if err := store.Append(ctx, rows); err != nil {
		t.Fatal(err)
	}
	r = open()
	restored := export(2, head)
	again := export(2, head)
	for i, doc := range now {
		if bytes.Equal(before[i], doc) || !bytes.Equal(doc, restored[i]) || !bytes.Equal(doc, again[i]) {
			t.Fatalf("format %d failed snapshot comparison", i)
		}
	}
}

func TestScannedEvidenceAppearsOnceWithStoredAttestation(t *testing.T) {
	insight := ports.ReportInsight{HasScan: true, EvidenceCount: 3, EvidenceIntact: true, EvidenceHead: strings.Repeat("ab", 32), EvidenceAttested: true, EvidenceKeyID: "signing-key"}
	pdf, err := NewRenderer().Render(t.Context(), sampleEngagement(), nil, insight, time.Unix(0, 0), "test")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
	for _, want := range []string{"Evidence integrity", "Evidence entries: 3", insight.EvidenceHead, "Origin attested (ed25519) by key signing-key"} {
		if strings.Count(text, want) != 1 {
			t.Fatalf("expected one %q in %s", want, text)
		}
	}
}
