package sourcerelocation

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

type fixedClock struct{}

func (fixedClock) Now() time.Time { return now }

type fakeStore struct {
	analyses map[string]projectanalysis.Analysis
	audits   []ports.AuditEntry
	// relocateErr, when set for an analysis, is returned instead of switching it.
	relocateErr map[string]error
	pages       int
	// forceList, when set, is the single page the store returns, as a store does for rows it lists but
	// whose payload disagrees with the row.
	forceList []projectanalysis.Analysis
}

func (s *fakeStore) ListSourceRelocationCandidates(_ context.Context, tenantID shared.ID, afterID string, limit int) (ports.SourceRelocationPage, error) {
	if s.forceList != nil {
		page := ports.SourceRelocationPage{Candidates: s.forceList, Scanned: len(s.forceList), LastScanned: s.forceList[len(s.forceList)-1].ID}
		s.forceList = nil
		return page, nil
	}
	ids := make([]string, 0, len(s.analyses))
	for id := range s.analyses {
		if id > afterID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	page := ports.SourceRelocationPage{Scanned: len(ids)}
	for _, id := range ids {
		page.LastScanned = id
		analysis := s.analyses[id]
		if analysis.TenantID == tenantID.String() && analysis.SourceBackendOrLocal() == projectanalysis.SourceBackendLocal &&
			analysis.Capabilities.Source.Available && analysis.SourceManifest.Stored() {
			page.Candidates = append(page.Candidates, analysis)
		}
	}
	s.pages++
	return page, nil
}

func (s *fakeStore) RelocateSource(_ context.Context, _, _ shared.ID, analysisID string, expect ports.SourceRelocationExpectation, audit ports.AuditEntry) error {
	if err := s.relocateErr[analysisID]; err != nil {
		return err
	}
	analysis, ok := s.analyses[analysisID]
	if !ok {
		return shared.ErrNotFound
	}
	if !expect.HoldsFor(analysis) {
		moved := expect
		moved.FromBackend = expect.ToBackend
		if moved.HoldsFor(analysis) {
			return ports.ErrSourceAlreadyRelocated
		}
		return shared.ErrConflict
	}
	analysis.SourceBackend = expect.ToBackend
	s.analyses[analysisID] = analysis
	s.audits = append(s.audits, audit)
	return nil
}

type fakeCopier struct {
	copied    []string
	discarded []string
	fail      map[string]error
	retained  map[string]time.Time
}

func (c *fakeCopier) CopyToObjects(_ context.Context, _, _ shared.ID, analysisID string, _, _ projectanalysis.SourceManifest, retainedFrom time.Time) error {
	if err := c.fail[analysisID]; err != nil {
		return err
	}
	c.copied = append(c.copied, analysisID)
	if c.retained == nil {
		c.retained = map[string]time.Time{}
	}
	c.retained[analysisID] = retainedFrom
	return nil
}

func (c *fakeCopier) DiscardCopy(_ context.Context, _, _ shared.ID, analysisID string) error {
	c.discarded = append(c.discarded, analysisID)
	return nil
}

func analysisWithSource(id string, created time.Time) projectanalysis.Analysis {
	manifest := projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: "a.go", Available: true, Digest: "00", Bytes: 1}}}
	manifest.SetArtifactDigest()
	return projectanalysis.Analysis{ID: id, TenantID: "tenant", ProjectID: "project", CreatedAt: created, SourceManifest: manifest,
		Capabilities: projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}}}
}

func newFixture(t *testing.T, analyses ...projectanalysis.Analysis) (*Service, *fakeStore, *fakeCopier) {
	t.Helper()
	store := &fakeStore{analyses: map[string]projectanalysis.Analysis{}, relocateErr: map[string]error{}}
	for _, analysis := range analyses {
		store.analyses[analysis.ID] = analysis
	}
	copier := &fakeCopier{fail: map[string]error{}}
	svc, err := NewService(store, copier, fixedClock{}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return svc, store, copier
}

// run runs svc and returns the report with its items rendered as "id=outcome[/reason];".
func run(t *testing.T, svc *Service, ctx context.Context, req Request) (Report, string, error) {
	t.Helper()
	var items []Item
	report, err := svc.Run(ctx, req, func(item Item) { items = append(items, item) })
	return report, outcomes(items), err
}

func outcomes(items []Item) string {
	out := ""
	for _, item := range items {
		out += fmt.Sprintf("%s=%s%s;", item.AnalysisID, item.Outcome, map[bool]string{true: "/" + item.Reason, false: ""}[item.Reason != ""])
	}
	return out
}

// TestRunRelocatesEveryCandidateAcrossPages: every local analysis with source moves to the object backend
// with one audit entry each, in ID order, and the report lists each one.
func TestRunRelocatesEveryCandidateAcrossPages(t *testing.T) {
	var analyses []projectanalysis.Analysis
	for i := 1; i <= 5; i++ {
		analyses = append(analyses, analysisWithSource(fmt.Sprintf("a%d", i), now.Add(-time.Hour)))
	}
	noSource := projectanalysis.Analysis{ID: "a0", TenantID: "tenant", ProjectID: "project", CreatedAt: now}
	alreadyObject := analysisWithSource("a9", now)
	alreadyObject.SourceBackend = projectanalysis.SourceBackendObject
	svc, store, copier := newFixture(t, append(analyses, noSource, alreadyObject)...)
	report, got, err := run(t, svc, context.Background(), Request{TenantID: "tenant", Actor: "operator", BatchSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if got != "a1=relocated;a2=relocated;a3=relocated;a4=relocated;a5=relocated;" {
		t.Fatalf("report = %s", got)
	}
	if report.Counts[OutcomeRelocated] != 5 || report.Checkpoint != "a5" || len(copier.copied) != 5 {
		t.Fatalf("counts=%v checkpoint=%q copied=%v", report.Counts, report.Checkpoint, copier.copied)
	}
	for i := 1; i <= 5; i++ {
		if backend := store.analyses[fmt.Sprintf("a%d", i)].SourceBackend; backend != projectanalysis.SourceBackendObject {
			t.Fatalf("a%d backend = %q", i, backend)
		}
	}
	audit := store.audits[0]
	if len(store.audits) != 5 || audit.Action != ports.ProjectSourceRelocateAuditAction || audit.Actor != "operator" || audit.Target != "a1" ||
		audit.Metadata["from_backend"] != "local" || audit.Metadata["to_backend"] != "object" || audit.Metadata["head_digest"] != analyses[0].SourceManifest.ArtifactDigest() {
		t.Fatalf("audits = %+v", store.audits)
	}
	// A second run finds nothing left to move.
	if _, again, err := run(t, svc, context.Background(), Request{TenantID: "tenant", Actor: "operator"}); err != nil || again != "" {
		t.Fatalf("second run = %q, %v", again, err)
	}
}

// TestRunClassifiesEachAnalysisAndKeepsGoing: one analysis's failure never stops the others, and only a
// copy nothing can reference is discarded.
func TestRunClassifiesEachAnalysisAndKeepsGoing(t *testing.T) {
	published := analysisWithSource("e-published", now.Add(-40*24*time.Hour))
	published.SourceManifest.Writer = &projectanalysis.SourceWriter{Actor: "ci", ToolVersion: "1", PublishedAt: now.Add(-time.Hour)}
	published.SourceManifest.SetArtifactDigest()
	svc, store, copier := newFixture(t,
		analysisWithSource("a-expired", now.Add(-31*24*time.Hour)),
		analysisWithSource("b-missing", now),
		analysisWithSource("c-deleted", now),
		analysisWithSource("d-changed", now),
		published,
		analysisWithSource("f-uncertain", now),
	)
	copier.fail["b-missing"] = fmt.Errorf("read local source a.go: %w", projectanalysis.ErrSourceNotRetained)
	store.relocateErr["c-deleted"] = shared.ErrNotFound
	store.relocateErr["d-changed"] = shared.ErrConflict
	store.relocateErr["f-uncertain"] = fmt.Errorf("%w: commit", ports.ErrProjectSourceCommitUncertain)
	report, got, err := run(t, svc, context.Background(), Request{TenantID: "tenant", Actor: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	want := "a-expired=expired;b-missing=failed/local_missing;c-deleted=deleted;d-changed=changed;e-published=relocated;f-uncertain=uncertain;"
	if got != want {
		t.Fatalf("report = %s\nwant     %s", got, want)
	}
	if !report.Incomplete() || report.Counts[OutcomeExpired] != 1 || report.Checkpoint != "f-uncertain" {
		t.Fatalf("report = %+v", report)
	}
	if len(copier.discarded) != 1 || copier.discarded[0] != "c-deleted" {
		t.Fatalf("discarded = %v, want only the deleted analysis", copier.discarded)
	}
	if !copier.retained["e-published"].Equal(now.Add(-time.Hour)) {
		t.Fatalf("published source retained from %v, want its publication time", copier.retained["e-published"])
	}
	for _, id := range []string{"a-expired", "b-missing"} {
		if store.analyses[id].SourceBackend != "" {
			t.Fatalf("%s was switched", id)
		}
	}
}

// TestDryRunWritesNothing and TestRunResumesAfterACheckpoint cover the operator's two controls.
func TestDryRunWritesNothing(t *testing.T) {
	svc, store, copier := newFixture(t, analysisWithSource("a1", now), analysisWithSource("a2", now))
	report, got, err := run(t, svc, context.Background(), Request{TenantID: "tenant", DryRun: true})
	if err != nil || got != "a1=pending;a2=pending;" || !report.Incomplete() {
		t.Fatalf("dry run = %s incomplete=%v, %v", got, report.Incomplete(), err)
	}
	if len(copier.copied) != 0 || len(store.audits) != 0 || store.analyses["a1"].SourceBackend != "" {
		t.Fatal("a dry run wrote")
	}
}

func TestRunResumesAfterACheckpoint(t *testing.T) {
	svc, _, copier := newFixture(t, analysisWithSource("a1", now), analysisWithSource("a2", now), analysisWithSource("a3", now))
	_, got, err := run(t, svc, context.Background(), Request{TenantID: "tenant", Actor: "operator", ResumeAfter: "a1"})
	if err != nil || got != "a2=relocated;a3=relocated;" || len(copier.copied) != 2 {
		t.Fatalf("resumed run = %s, copied=%v, %v", got, copier.copied, err)
	}
}

func TestRunStopsWhenItsContextEnds(t *testing.T) {
	svc, _, copier := newFixture(t, analysisWithSource("a1", now))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := run(t, svc, ctx, Request{TenantID: "tenant", Actor: "operator"}); !errors.Is(err, context.Canceled) || len(copier.copied) != 0 {
		t.Fatalf("cancelled run = %v, copied=%v", err, copier.copied)
	}
}

func TestRunNeedsATenantAndAnActor(t *testing.T) {
	svc, _, _ := newFixture(t)
	for _, req := range []Request{{Actor: "operator"}, {TenantID: "tenant"}} {
		if _, _, err := run(t, svc, context.Background(), req); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%+v: %v", req, err)
		}
	}
}

// TestRunPagesByScannedRowsNotMatches: a page full of rows that need no move still advances the cursor,
// so the listing ends after one scan of the tenant.
func TestRunPagesByScannedRowsNotMatches(t *testing.T) {
	var analyses []projectanalysis.Analysis
	for i := 0; i < 7; i++ {
		noSource := projectanalysis.Analysis{ID: fmt.Sprintf("a%d", i), TenantID: "tenant", ProjectID: "project", CreatedAt: now}
		analyses = append(analyses, noSource)
	}
	analyses = append(analyses, analysisWithSource("z", now))
	svc, store, _ := newFixture(t, analyses...)
	_, got, err := run(t, svc, context.Background(), Request{TenantID: "tenant", Actor: "operator", BatchSize: 3})
	if err != nil || got != "z=relocated;" || store.pages != 3 {
		t.Fatalf("run = %q pages=%d, %v", got, store.pages, err)
	}
}

// TestRunMovesNothingOutsideTheRequestedTenant: a payload that names another tenant, or none, is reported
// and left alone, never copied under the payload's tenant.
func TestRunMovesNothingOutsideTheRequestedTenant(t *testing.T) {
	foreign := analysisWithSource("a1", now)
	foreign.TenantID = "other"
	undecodable := projectanalysis.Analysis{ID: "a2"}
	svc, store, copier := newFixture(t, foreign, undecodable)
	store.forceList = []projectanalysis.Analysis{foreign, undecodable}
	_, got, err := run(t, svc, context.Background(), Request{TenantID: "tenant", Actor: "operator"})
	if err != nil || got != "a1=skipped/tenant_mismatch;a2=skipped/invalid;" || len(copier.copied) != 0 {
		t.Fatalf("run = %q copied=%v, %v", got, copier.copied, err)
	}
}

// TestAConcurrentRunThatAlreadyMovedTheAnalysisCountsAsRelocated: losing the race to another run is not a
// failure.
func TestAConcurrentRunThatAlreadyMovedTheAnalysisCountsAsRelocated(t *testing.T) {
	svc, store, _ := newFixture(t, analysisWithSource("a1", now))
	analysis := store.analyses["a1"]
	store.forceList = []projectanalysis.Analysis{analysis}
	analysis.SourceBackend = projectanalysis.SourceBackendObject
	store.analyses["a1"] = analysis
	report, got, err := run(t, svc, context.Background(), Request{TenantID: "tenant", Actor: "operator"})
	if err != nil || got != "a1=relocated/already;" || report.Incomplete() {
		t.Fatalf("run = %q incomplete=%v, %v", got, report.Incomplete(), err)
	}
}

func TestReportIncomplete(t *testing.T) {
	for outcome, want := range map[string]bool{
		OutcomeRelocated: false, OutcomeExpired: false, OutcomeDeleted: false, OutcomeSkipped: false,
		OutcomePending: true, OutcomeFailed: true, OutcomeChanged: true, OutcomeUncertain: true,
	} {
		if got := (Report{Counts: map[string]int{outcome: 1}}).Incomplete(); got != want {
			t.Fatalf("%s: Incomplete() = %v, want %v", outcome, got, want)
		}
	}
}

// TestALegacyPayloadIsSkippedOrExpiredNotFailed: rows written before tenants were backfilled into the
// column carry no tenant in their payload. They are never moved, and they never keep a run incomplete:
// past retention they are expired, before it they are skipped.
func TestALegacyPayloadIsSkippedOrExpiredNotFailed(t *testing.T) {
	old := analysisWithSource("a-old", now.Add(-200*24*time.Hour))
	old.TenantID = ""
	recent := analysisWithSource("b-recent", now)
	recent.TenantID = ""
	svc, store, copier := newFixture(t, old, recent)
	store.forceList = []projectanalysis.Analysis{old, recent}
	report, got, err := run(t, svc, context.Background(), Request{TenantID: "tenant", Actor: "operator"})
	if err != nil || got != "a-old=expired;b-recent=skipped/legacy_tenant;" || report.Incomplete() || len(copier.copied) != 0 {
		t.Fatalf("run = %q incomplete=%v copied=%v, %v", got, report.Incomplete(), copier.copied, err)
	}
}
