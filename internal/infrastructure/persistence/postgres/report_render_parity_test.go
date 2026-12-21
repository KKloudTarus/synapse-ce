package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image"
	"image/color"
	"image/png"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	render "github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report"
)

// reportFullOnlyFindings hides FindingRepository.ListPublishableForReport behind the
// base port interface, so a report service wired with it must take the full read.
type reportFullOnlyFindings struct{ ports.FindingRepository }

type fixedReportInsight struct {
	ins ports.ReportInsight
	err error
}

func (f fixedReportInsight) ReportInsight(context.Context, shared.ID) (ports.ReportInsight, error) {
	return f.ins, f.err
}

type fixedReportEvidence struct {
	artifacts []ports.EvidenceArtifact
	bySHA     map[string][]byte
}

func (f fixedReportEvidence) ListArtifacts(context.Context, shared.ID) ([]ports.EvidenceArtifact, error) {
	return f.artifacts, nil
}

func (f fixedReportEvidence) ArtifactBytes(_ context.Context, _ shared.ID, sha string) ([]byte, error) {
	return f.bySHA[sha], nil
}

type reportTestClock struct{ now time.Time }

func (c reportTestClock) Now() time.Time { return c.now }

func reportTestPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 200, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode PNG: %v", err)
	}
	return buf.Bytes()
}

// TestReportFindingRenderParity runs the real report service and real PDF, HTML and
// DOCX renderers against one stored engagement twice: through the narrow report read
// and through a full-read-only wrapper. Both paths must return identical ordered
// findings, exact rendered bytes and seals for every profile and filter, the same
// publication projection, and the same refusal when verification fails.
func TestReportFindingRenderParity(t *testing.T) {
	pool, _ := ownershipTestDatabase(t, 0, nil)
	seedReportTenant(t, pool, "shared")
	ectx := shared.WithTenant(context.Background(), "shared")
	repo := NewFindingRepository(pool)
	engRepo := NewEngagementRepository(pool)
	retestRepo := NewRetestRepository(pool)

	at := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	eid := shared.ID("rrp-" + randHex(t))
	eng, err := engagement.New(eid, "shared", "acme-q3", "Acme Corp", at)
	if err != nil {
		t.Fatal(err)
	}
	eng.Status = engagement.StatusActive
	eng.Scope = engagement.Scope{
		InScope:    []engagement.Target{{Kind: engagement.TargetDomain, Value: "app.acme.test"}},
		OutOfScope: []engagement.Target{{Kind: engagement.TargetDomain, Value: "prod.acme.test"}},
	}
	from, to := at.Add(-24*time.Hour), at.Add(24*time.Hour)
	eng.AuthorizedFrom, eng.AuthorizedTo = &from, &to
	eng.Timezone = "UTC"
	if err := engRepo.Create(ectx, eng); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	cleanupReportFixture(t, pool, "shared", eid)

	seedReportFindings(t, ectx, pool, repo, "shared", eid, []reportFindingFixture{
		{id: "rr-1", title: "OpenSSL overflow", kind: finding.KindSCA, status: finding.StatusConfirmed,
			severity: shared.SeverityCritical, priority: 1, kev: true, riskScore: 9.5,
			sources: []string{"grype", "osv", "nvd"}, directBumps: []string{"left-pad", "right-pad"},
			publicExploit: true, epssPercentile: 0.91, dataFlow: reportTieDataFlow(),
			class: finding.ClassThirdParty, dedup: "d-1"},
		{id: "rr-2", title: "Weak TLS policy", kind: finding.KindManual, status: finding.StatusConfirmed,
			severity: shared.SeverityHigh, priority: 2, riskScore: 6.5, dedup: "d-2"},
		{id: "rr-3", title: "Proven exploit", kind: finding.KindExploitation, status: finding.StatusConfirmed,
			severity: shared.SeverityMedium, priority: 3, riskScore: 5, evidenceScore: 75, proposedBy: "agent:p", dedup: "d-3"},
		{id: "rr-4", title: "Unproven exploit", kind: finding.KindExploitation, status: finding.StatusConfirmed,
			severity: shared.SeverityMedium, priority: 3, riskScore: 5, evidenceScore: 74, proposedBy: "agent:p", dedup: "d-4"},
		{id: "rr-5", title: "Historic advisory", kind: finding.KindManual, status: finding.StatusOpen,
			severity: shared.SeverityLow, priority: 4, riskScore: 3, class: finding.ClassFirstPartyHistoric, dedup: "d-5"},
		{id: "rr-6", title: "Fixed library", kind: finding.KindSCA, status: finding.StatusRemediated,
			severity: shared.SeverityHigh, priority: 2, riskScore: 4, dedup: "d-6"},
		{id: "rr-7", title: "Pattern hit", kind: finding.KindSAST, status: finding.StatusOpen,
			severity: shared.SeverityMedium, priority: 3, riskScore: 2, class: finding.ClassFirstParty, dedup: "d-7"},
	})

	// Give the columns the report read leaves out a non-default value, so a
	// renderer that starts reading one of them makes the two paths differ here.
	// occurrence_id, risk_assessment_id and assignee_user_id are references
	// and stay unset; engagement_id, dedup_key and the timestamps are set by
	// the seed.
	if err := WithContextTenant(ectx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ectx, `UPDATE findings SET confidence='high', scope='runtime', reachability='reachable',
			impact='data exposure', assignee='analyst@acme.test', advisory_id='GHSA-aaaa-bbbb-cccc',
			component_fingerprint='pkg:npm/left-pad@1.0.0', fixed_version='1.0.1', detection_state='active',
			evaluated_at=$2, pager_episode=3, version=4 WHERE engagement_id=$1`, eid.String(), at)
		return err
	}); err != nil {
		t.Fatalf("populate columns the report read omits: %v", err)
	}

	// Latest retests for two findings: one still vulnerable, one remediated.
	for _, rt := range []struct {
		id, findingID shared.ID
		outcome       finding.RetestOutcome
		note          string
		at            time.Time
	}{
		{"rr-rt-1", "rr-1", finding.RetestStillVulnerable, "still open", at.Add(time.Hour)},
		{"rr-rt-2", "rr-1", finding.RetestStillVulnerable, "rechecked", at.Add(2 * time.Hour)},
		{"rr-rt-3", "rr-6", finding.RetestRemediated, "fixed", at.Add(time.Hour)},
	} {
		valid, err := finding.NewRetest(rt.id, eid, rt.findingID, rt.outcome, rt.note, "tester@acme.test", rt.at)
		if err != nil {
			t.Fatalf("retest %s: %v", rt.id, err)
		}
		if err := retestRepo.Add(ectx, valid); err != nil {
			t.Fatalf("add retest %s: %v", rt.id, err)
		}
	}

	pngBytes := reportTestPNG(t)
	pngSum := sha256.Sum256(pngBytes)
	pngSHA := hex.EncodeToString(pngSum[:])
	evidence := fixedReportEvidence{
		artifacts: []ports.EvidenceArtifact{{Kind: "screenshot", Filename: "screens/evidence-1.png", SHA256: pngSHA, Size: len(pngBytes)}},
		bySHA:     map[string][]byte{pngSHA: pngBytes},
	}
	insight := ports.ReportInsight{
		DetectionSources: []string{"grype", "osv"}, ScanTarget: "/src/app",
		HasScan: true, ScanTime: at, LicenseDetected: 1, LicensePct: 100, Confident: true,
		CompletenessNote: "complete", ExecutionMode: "scheduled",
		EvidenceIntact: true, EvidenceHead: "abababababababababababababababababababababababababababababababab",
		EvidenceCount: 3, EvidenceAttested: true, EvidenceKeyID: "key-1",
		ThirdPartyFindings: 4, FirstPartyHistorical: 1, RawFindings: 5, Actionable: 4, Background: 1,
		PriorityCounts: map[int]int{1: 1, 2: 2, 3: 2},
	}

	narrowRepo := NewFindingRepository(pool)
	fullRepo := reportFullOnlyFindings{narrowRepo}
	if _, ok := ports.FindingRepository(narrowRepo).(ports.ReportFindingReader); !ok {
		t.Fatal("real FindingRepository must satisfy ports.ReportFindingReader")
	}
	if _, ok := ports.FindingRepository(fullRepo).(ports.ReportFindingReader); ok {
		t.Fatal("full-only wrapper must not satisfy ports.ReportFindingReader")
	}
	newService := func(findings ports.FindingRepository, ins ports.ReportInsight) *report.Service {
		svc := report.NewService(engRepo, findings, retestRepo, evidence, render.NewRenderer(),
			fixedReportInsight{ins: ins}, reportTestClock{now: at}, "v9.9.9")
		svc.RegisterFormat(report.FormatHTML, render.NewHTMLRenderer())
		svc.RegisterFormat(report.FormatDOCX, render.NewDOCXRenderer())
		return svc
	}
	narrowSvc := newService(narrowRepo, insight)
	fullSvc := newService(fullRepo, insight)

	// Ordered IDs on both paths first.
	orderedFull, err := narrowRepo.ListPublishableByEngagement(ectx, eid)
	if err != nil {
		t.Fatalf("full list: %v", err)
	}
	orderedNarrow, err := narrowRepo.ListPublishableForReport(ectx, eid)
	if err != nil {
		t.Fatalf("narrow list: %v", err)
	}
	wantIDs := []shared.ID{"rr-1", "rr-2", "rr-6", "rr-3", "rr-7", "rr-5"}
	if got := reportFindingIDs(orderedNarrow); !reflect.DeepEqual(got, wantIDs) {
		t.Fatalf("narrow ordered IDs = %v, want %v", got, wantIDs)
	}
	if !reflect.DeepEqual(reportFindingIDs(orderedFull), reportFindingIDs(orderedNarrow)) {
		t.Fatalf("ordered IDs differ: full=%v narrow=%v", reportFindingIDs(orderedFull), reportFindingIDs(orderedNarrow))
	}
	if orderedFull[0].Confidence != "high" || orderedNarrow[0].Confidence != "" {
		t.Fatalf("omitted columns not populated: full confidence %q, narrow %q", orderedFull[0].Confidence, orderedNarrow[0].Confidence)
	}
	for i := range orderedFull {
		if !sameReportFinding(orderedFull[i], orderedNarrow[i]) {
			t.Fatalf("finding %s differs between full and narrow read", orderedFull[i].ID)
		}
	}

	// PDF via Generate and the stored-fact publication projection.
	pdfN, digN, err := narrowSvc.Generate(ectx, "shared", eid)
	if err != nil {
		t.Fatalf("narrow Generate: %v", err)
	}
	pdfF, digF, err := fullSvc.Generate(ectx, "shared", eid)
	if err != nil {
		t.Fatalf("full Generate: %v", err)
	}
	if !bytes.Equal(pdfN, pdfF) || digN != digF {
		t.Fatalf("PDF differs: narrow %d bytes sha=%s, full %d bytes sha=%s", len(pdfN), digN, len(pdfF), digF)
	}
	if pdfSum := sha256.Sum256(pdfN); hex.EncodeToString(pdfSum[:]) != digN {
		t.Fatalf("PDF seal does not match bytes")
	}
	if len(pdfN) == 0 {
		t.Fatal("PDF rendering produced no bytes")
	}

	pubN, err := narrowSvc.BuildEngagementPublication(ectx, "shared", eid)
	if err != nil {
		t.Fatalf("narrow publication: %v", err)
	}
	pubF, err := fullSvc.BuildEngagementPublication(ectx, "shared", eid)
	if err != nil {
		t.Fatalf("full publication: %v", err)
	}
	if !reflect.DeepEqual(pubN, pubF) {
		t.Fatalf("publication projection differs:\nnarrow=%+v\nfull=%+v", pubN, pubF)
	}
	if !bytes.Equal(pubN.PDF, pdfN) || pubN.Digest != digN {
		t.Fatalf("publication PDF differs from Generate output")
	}
	if pubN.HighestSeverity != shared.SeverityCritical {
		t.Fatalf("publication severity = %q, want %q (parity checked above)", pubN.HighestSeverity, shared.SeverityCritical)
	}
	if pubN.EvidenceHead != insight.EvidenceHead || !pubN.GeneratedAt.Equal(at) {
		t.Fatalf("publication stored facts = head %q at %s, want %q at %s", pubN.EvidenceHead, pubN.GeneratedAt, insight.EvidenceHead, at)
	}

	// HTML and DOCX across every document profile, filtered statuses/sections,
	// latest retests, historical split and verified exhibits.
	type renderCase struct {
		name string
		opts report.Options
	}
	var cases []renderCase
	for _, typ := range []string{report.TypeSCA, report.TypeExternal, report.TypeInternal, report.TypeRetest} {
		for _, format := range []string{report.FormatHTML, report.FormatDOCX} {
			cases = append(cases, renderCase{typ + "/" + format + " defaults", report.Options{Format: format, Type: typ}})
		}
	}
	for _, format := range []string{report.FormatHTML, report.FormatDOCX} {
		cases = append(cases,
			renderCase{"sca/" + format + " open only", report.Options{Format: format, Type: report.TypeSCA, Statuses: []string{"open"}}},
			renderCase{"sca/" + format + " open and confirmed", report.Options{Format: format, Type: report.TypeSCA, Statuses: []string{"open", "confirmed"}}},
			renderCase{"sca/" + format + " closed statuses", report.Options{Format: format, Type: report.TypeSCA, Statuses: []string{"remediated", "false_positive"}}},
			renderCase{"sca/" + format + " findings section", report.Options{Format: format, Type: report.TypeSCA, Sections: []string{report.SectionFindings}}},
			renderCase{"sca/" + format + " details section", report.Options{Format: format, Type: report.TypeSCA, Sections: []string{report.SectionDetails}}},
			renderCase{"sca/" + format + " compliance section", report.Options{Format: format, Type: report.TypeSCA, Sections: []string{report.SectionCompliance}}},
			renderCase{"sca/" + format + " exhibits section", report.Options{Format: format, Type: report.TypeSCA, Sections: []string{report.SectionExhibits}}},
			renderCase{"retest/" + format + " remediation section", report.Options{Format: format, Type: report.TypeRetest, Sections: []string{report.SectionRemediation}}},
			renderCase{"custom title/" + format, report.Options{Format: format, Type: report.TypeExternal, Title: "Q4 Review", Sections: []string{report.SectionFindings, report.SectionExhibits}}},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataN, ctN, shaN, err := narrowSvc.Render(ectx, "shared", eid, tc.opts)
			if err != nil {
				t.Fatalf("narrow Render: %v", err)
			}
			dataF, ctF, shaF, err := fullSvc.Render(ectx, "shared", eid, tc.opts)
			if err != nil {
				t.Fatalf("full Render: %v", err)
			}
			if len(dataN) == 0 {
				t.Fatal("render produced no bytes")
			}
			if !bytes.Equal(dataN, dataF) || shaN != shaF || ctN != ctF {
				t.Fatalf("render differs: narrow %d bytes sha=%s ct=%s; full %d bytes sha=%s ct=%s",
					len(dataN), shaN, ctN, len(dataF), shaF, ctF)
			}
			if sum := sha256.Sum256(dataN); hex.EncodeToString(sum[:]) != shaN {
				t.Fatal("render seal does not match bytes")
			}
		})
	}

	// Failed verification with zero records refuses every format on both paths.
	emptyID := shared.ID("rrp-empty-" + randHex(t))
	empty, err := engagement.New(emptyID, "shared", "empty engagement", "", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := engRepo.Create(ectx, empty); err != nil {
		t.Fatalf("create empty engagement: %v", err)
	}
	cleanupReportFixture(t, pool, "shared", emptyID)

	// An engagement with no findings renders the same bytes on both paths.
	emptyPDFN, _, err := narrowSvc.Generate(ectx, "shared", emptyID)
	if err != nil {
		t.Fatalf("narrow Generate without findings: %v", err)
	}
	emptyPDFF, _, err := fullSvc.Generate(ectx, "shared", emptyID)
	if err != nil {
		t.Fatalf("full Generate without findings: %v", err)
	}
	if len(emptyPDFN) == 0 || !bytes.Equal(emptyPDFN, emptyPDFF) {
		t.Fatalf("PDF without findings differs: narrow %d bytes, full %d bytes", len(emptyPDFN), len(emptyPDFF))
	}
	for _, format := range []string{report.FormatHTML, report.FormatDOCX} {
		dataN, _, _, err := narrowSvc.Render(ectx, "shared", emptyID, report.Options{Format: format})
		if err != nil {
			t.Fatalf("narrow %s without findings: %v", format, err)
		}
		dataF, _, _, err := fullSvc.Render(ectx, "shared", emptyID, report.Options{Format: format})
		if err != nil {
			t.Fatalf("full %s without findings: %v", format, err)
		}
		if len(dataN) == 0 || !bytes.Equal(dataN, dataF) {
			t.Fatalf("%s without findings differs: narrow %d bytes, full %d bytes", format, len(dataN), len(dataF))
		}
	}

	failed := ports.ReportInsight{EvidenceIntact: false}
	narrowBad := newService(narrowRepo, failed)
	fullBad := newService(fullRepo, failed)
	checkRefusal := func(name string, call func(*report.Service) error) {
		t.Helper()
		errN := call(narrowBad)
		errF := call(fullBad)
		if !errors.Is(errN, shared.ErrValidation) || !errors.Is(errF, shared.ErrValidation) {
			t.Fatalf("%s: refusals narrow=%v full=%v, want ErrValidation", name, errN, errF)
		}
		if errN.Error() != errF.Error() {
			t.Fatalf("%s: refusal text differs: narrow=%q full=%q", name, errN, errF)
		}
	}
	checkRefusal("Generate", func(s *report.Service) error {
		data, _, err := s.Generate(ectx, "shared", emptyID)
		if len(data) != 0 {
			t.Errorf("blocked Generate returned a document")
		}
		return err
	})
	checkRefusal("Publication", func(s *report.Service) error {
		pub, err := s.BuildEngagementPublication(ectx, "shared", emptyID)
		if len(pub.PDF) != 0 || pub.Digest != "" {
			t.Errorf("blocked publication returned a document")
		}
		return err
	})
	for _, format := range []string{report.FormatHTML, report.FormatDOCX} {
		checkRefusal("Render "+format, func(s *report.Service) error {
			data, _, _, err := s.Render(ectx, "shared", emptyID, report.Options{Format: format})
			if len(data) != 0 {
				t.Errorf("blocked %s render returned a document", format)
			}
			return err
		})
	}
}
