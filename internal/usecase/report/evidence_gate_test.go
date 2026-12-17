package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// countingPDF renders a deterministic stand-in for the PDF from everything it is handed and
// counts its calls, so a test can tell whether a blocked report ever reached the renderer.
type countingPDF struct{ calls int }

func (c *countingPDF) Render(_ context.Context, eng *engagement.Engagement, fs []finding.Finding, ins ports.ReportInsight, at time.Time, version string) ([]byte, error) {
	c.calls++
	return []byte(fmt.Sprintf("pdf|%s|%d|%t|%d|%s|%s|%s", eng.Name, len(fs), ins.EvidenceIntact, ins.EvidenceCount, ins.EvidenceHead, at.Format(time.RFC3339), version)), nil
}

// countingDoc renders the whole document deterministically and counts its calls.
type countingDoc struct{ calls int }

func (c *countingDoc) Render(_ context.Context, doc ports.ReportDocument) ([]byte, error) {
	c.calls++
	return json.Marshal(doc)
}

type erringInsight struct{ err error }

func (e erringInsight) ReportInsight(context.Context, shared.ID) (ports.ReportInsight, error) {
	return ports.ReportInsight{}, e.err
}

type gateHarness struct {
	svc  *Service
	pdf  *countingPDF
	docs map[string]*countingDoc
}

func newGateHarness(provider ports.ReportInsightProvider) gateHarness {
	eng := &engagement.Engagement{ID: "e1", TenantID: "default", Name: "acme-q3", Client: "Acme",
		Audit: shared.Audit{UpdatedAt: time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)}}
	h := gateHarness{pdf: &countingPDF{}, docs: map[string]*countingDoc{FormatHTML: {}, FormatDOCX: {}}}
	h.svc = NewService(fakeEngRepo{eng: eng}, fakeFindingRepo{list: sampleFindings()}, nil, nil, h.pdf, provider, fakeClock{}, "v1.2.3")
	for format, r := range h.docs {
		h.svc.RegisterFormat(format, r)
	}
	return h
}

func (h gateHarness) rendererCalls() int {
	n := h.pdf.calls
	for _, r := range h.docs {
		n += r.calls
	}
	return n
}

// exportAll runs every publication entry point (PDF via Generate and BuildEngagementPublication,
// HTML and DOCX via Render) and returns each artifact's seal, or the first error per format.
func (h gateHarness) exportAll(t *testing.T) (map[string]string, map[string]error) {
	t.Helper()
	ctx := context.Background()
	seals, errs := map[string]string{}, map[string]error{}
	if _, sum, err := h.svc.Generate(ctx, "default", "e1"); err != nil {
		errs["pdf"] = err
	} else {
		seals["pdf"] = sum
	}
	if pub, err := h.svc.BuildEngagementPublication(ctx, "default", "e1"); err != nil {
		errs["publication"] = err
	} else {
		seals["publication"] = pub.Digest
	}
	for _, format := range []string{FormatHTML, FormatDOCX} {
		if _, _, sum, err := h.svc.Render(ctx, "default", "e1", Options{Format: format}); err != nil {
			errs[format] = err
		} else {
			seals[format] = sum
		}
	}
	return seals, errs
}

var gateFormats = []string{"pdf", "publication", FormatHTML, FormatDOCX}

// TestEvidenceVerdictGatesEveryFormatAtEveryCount pins the chain-of-custody gate to the stored
// verdict alone. Record counts cover an empty ledger, one record, the 100/101 boundary and a large
// ledger; the gate must not care. An explicit failed verdict, or an insight whose provider never
// verified the chain, blocks every format before any renderer runs, including at zero records. An
// intact verdict publishes every format, deterministically, at every count.
func TestEvidenceVerdictGatesEveryFormatAtEveryCount(t *testing.T) {
	head := strings.Repeat("ab", 32)
	cases := []struct {
		name    string
		insight ports.ReportInsight
		publish bool
	}{
		{"intact empty ledger", ports.ReportInsight{EvidenceIntact: true}, true},
		{"intact one record", ports.ReportInsight{EvidenceIntact: true, EvidenceCount: 1, EvidenceHead: head}, true},
		{"intact 100 records", ports.ReportInsight{EvidenceIntact: true, EvidenceCount: 100, EvidenceHead: head}, true},
		{"intact 101 records", ports.ReportInsight{EvidenceIntact: true, EvidenceCount: 101, EvidenceHead: head}, true},
		{"intact 100000 records", ports.ReportInsight{EvidenceIntact: true, EvidenceCount: 100000, EvidenceHead: head}, true},
		{"failed verdict, zero records", ports.ReportInsight{EvidenceIntact: false}, false},
		{"failed verdict, zero records with a scan", ports.ReportInsight{HasScan: true, EvidenceIntact: false}, false},
		{"failed verdict, one record", ports.ReportInsight{EvidenceIntact: false, EvidenceCount: 1, EvidenceHead: head}, false},
		{"failed verdict, 100 records", ports.ReportInsight{EvidenceIntact: false, EvidenceCount: 100, EvidenceHead: head}, false},
		{"failed verdict, 101 records", ports.ReportInsight{EvidenceIntact: false, EvidenceCount: 101, EvidenceHead: head}, false},
		{"failed verdict, 100000 records", ports.ReportInsight{EvidenceIntact: false, EvidenceCount: 100000, EvidenceHead: head}, false},
		{"verification never run", ports.ReportInsight{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newGateHarness(fakeInsight{ins: tc.insight})
			seals, errs := h.exportAll(t)
			if !tc.publish {
				for _, format := range gateFormats {
					if !errors.Is(errs[format], shared.ErrValidation) {
						t.Errorf("%s: want a validation error blocking publication, got seal %q err %v", format, seals[format], errs[format])
					}
				}
				if calls := h.rendererCalls(); calls != 0 {
					t.Fatalf("a blocked report reached a renderer %d time(s)", calls)
				}
				return
			}
			for _, format := range gateFormats {
				if errs[format] != nil || seals[format] == "" {
					t.Fatalf("%s: intact evidence must publish, got err %v", format, errs[format])
				}
			}
			again, errs2 := h.exportAll(t)
			for _, format := range gateFormats {
				if errs2[format] != nil || again[format] != seals[format] {
					t.Fatalf("%s: output is not deterministic from one snapshot: %q then %q (err %v)", format, seals[format], again[format], errs2[format])
				}
			}
		})
	}
}

// TestEvidenceProviderErrorReachesCaller pins that a verification provider failure blocks every
// format with the provider's own error, not a generic or silently swallowed one.
func TestEvidenceProviderErrorReachesCaller(t *testing.T) {
	providerErr := errors.New("evidence store unreachable")
	h := newGateHarness(erringInsight{err: providerErr})
	seals, errs := h.exportAll(t)
	for _, format := range gateFormats {
		if !errors.Is(errs[format], providerErr) {
			t.Errorf("%s: want the provider error, got seal %q err %v", format, seals[format], errs[format])
		}
	}
	if calls := h.rendererCalls(); calls != 0 {
		t.Fatalf("a report whose verification errored reached a renderer %d time(s)", calls)
	}
}

// TestEvidenceSectionStatesTheVerdict pins how the document reports custody: an intact empty
// ledger omits the section, an intact ledger states INTACT, and a failed verdict states BROKEN
// even at zero records, so a renderer handed a failed verdict directly cannot present it as
// "no evidence".
func TestEvidenceSectionStatesTheVerdict(t *testing.T) {
	cases := []struct {
		name    string
		insight ports.ReportInsight
		present bool
		state   string
	}{
		{"intact empty", ports.ReportInsight{EvidenceIntact: true}, false, ""},
		{"intact populated", ports.ReportInsight{EvidenceIntact: true, EvidenceCount: 2}, true, "INTACT"},
		{"failed populated", ports.ReportInsight{EvidenceCount: 2}, true, "BROKEN"},
		{"failed empty", ports.ReportInsight{}, true, "BROKEN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sec, ok := evidenceSection(tc.insight)
			if ok != tc.present {
				t.Fatalf("section present = %t, want %t", ok, tc.present)
			}
			if tc.present && !strings.Contains(strings.Join(sec.Paragraphs, "\n"), "hash chain "+tc.state) {
				t.Fatalf("section = %q, want state %s", sec.Paragraphs, tc.state)
			}
		})
	}
}
