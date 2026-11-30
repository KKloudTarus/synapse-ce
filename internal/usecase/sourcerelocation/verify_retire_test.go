package sourcerelocation

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type objectListing struct {
	analyses []projectanalysis.Analysis
	pages    int
}

func (s *objectListing) ListSourceObjectAnalyses(_ context.Context, _ shared.ID, afterID string, limit int) (ports.SourceRelocationPage, error) {
	s.pages++
	var page ports.SourceRelocationPage
	for _, analysis := range s.analyses {
		if analysis.ID <= afterID || page.Scanned == limit {
			continue
		}
		page.Scanned++
		page.LastScanned = analysis.ID
		page.Candidates = append(page.Candidates, analysis)
	}
	return page, nil
}

type scriptedVerifier map[string]struct {
	check ports.SourceObjectCheck
	err   error
}

func (v scriptedVerifier) VerifyObjects(_ context.Context, _, _ shared.ID, analysisID string, _, _ projectanalysis.SourceManifest) (ports.SourceObjectCheck, error) {
	got := v[analysisID]
	return got.check, got.err
}

func objectAnalysis(id string) projectanalysis.Analysis {
	return projectanalysis.Analysis{ID: id, TenantID: "tenant", ProjectID: "project", CreatedAt: now.Add(-time.Second), SourceBackend: projectanalysis.SourceBackendObject,
		Capabilities: projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}}}
}

// TestVerifierClassifiesEveryAnalysis: each object-backed analysis is read back once, in ID order across
// pages, and only a missing, different or unreadable object fails the tenant.
func TestVerifierClassifiesEveryAnalysis(t *testing.T) {
	expired := objectAnalysis("a5")
	expired.CreatedAt = now.Add(-48 * time.Hour)
	invalid := objectAnalysis("a6")
	invalid.ProjectID = ""
	store := &objectListing{analyses: []projectanalysis.Analysis{objectAnalysis("a1"), objectAnalysis("a2"), objectAnalysis("a3"), objectAnalysis("a4"), expired, invalid}}
	objects := scriptedVerifier{
		"a1": {check: ports.SourceObjectCheck{Checked: 3}},
		"a2": {check: ports.SourceObjectCheck{Checked: 3, Missing: 1}},
		"a3": {check: ports.SourceObjectCheck{Checked: 3, Mismatched: 2}},
		"a4": {err: projectanalysis.ErrSourceTransient},
	}
	verifier, err := NewVerifier(store, objects, fixedClock{}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var items []VerifyItem
	report, err := verifier.Run(context.Background(), VerifyRequest{TenantID: "tenant", BatchSize: 2}, func(item VerifyItem) { items = append(items, item) })
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, item := range items {
		got[item.AnalysisID] = item.Outcome + "/" + item.Reason
	}
	want := map[string]string{"a1": "verified/", "a2": "failed/missing", "a3": "failed/mismatched", "a4": "failed/transient", "a5": "expired/", "a6": "failed/invalid"}
	for id, outcome := range want {
		if got[id] != outcome {
			t.Fatalf("%s = %q, want %q (all %v)", id, got[id], outcome, got)
		}
	}
	if !sort.SliceIsSorted(items, func(i, j int) bool { return items[i].AnalysisID < items[j].AnalysisID }) || store.pages < 3 {
		t.Fatalf("items out of order or not paged: pages=%d", store.pages)
	}
	if !report.Incomplete() || report.Counts[OutcomeVerified] != 1 || report.Counts[OutcomeFailed] != 4 || items[1].Missing != 1 {
		t.Fatalf("report = %+v, item = %+v", report, items[1])
	}
	clean, err := NewVerifier(&objectListing{analyses: []projectanalysis.Analysis{objectAnalysis("a1")}}, objects, fixedClock{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report, err := clean.Run(context.Background(), VerifyRequest{TenantID: "tenant"}, func(VerifyItem) {}); err != nil || report.Incomplete() {
		t.Fatalf("clean run = %+v, %v", report, err)
	}
	if _, err := clean.Run(context.Background(), VerifyRequest{}, func(VerifyItem) {}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no tenant err = %v", err)
	}
}

type retireStore struct {
	analyses  map[string]projectanalysis.Analysis
	audits    []ports.AuditEntry
	retireErr error
}

func (s *retireStore) GetSourceAnalysis(_ context.Context, _ shared.ID, analysisID string) (projectanalysis.Analysis, error) {
	analysis, ok := s.analyses[analysisID]
	if !ok {
		return projectanalysis.Analysis{}, shared.ErrNotFound
	}
	return analysis, nil
}

func (s *retireStore) RetireLostSource(_ context.Context, _ shared.ID, analysisID string, expect ports.SourceRetirementExpectation, audit ports.AuditEntry) error {
	if s.retireErr != nil {
		return s.retireErr
	}
	analysis := s.analyses[analysisID]
	if !expect.HoldsFor(analysis) {
		if expect.SameCapture(analysis) && !analysis.Capabilities.Source.Available {
			return ports.ErrSourceAlreadyRetired
		}
		return shared.ErrConflict
	}
	analysis.Capabilities.Source = projectanalysis.Capability{Reason: projectanalysis.UnavailableNotRetained}
	s.analyses[analysisID] = analysis
	s.audits = append(s.audits, audit)
	return nil
}

type localResult map[string]error

func (c localResult) CheckLocal(_ context.Context, _, _ shared.ID, analysisID string, _, _ projectanalysis.SourceManifest) error {
	return c[analysisID]
}

func localAnalysis(id string) projectanalysis.Analysis {
	analysis := objectAnalysis(id)
	analysis.SourceBackend = ""
	analysis.SourceManifest = projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: "a.go", Available: true, Digest: strings.Repeat("a", 64), Bytes: 1}}}
	return analysis
}

// TestRetirerRetiresOnlyALostLocalCapture: a dry run changes nothing; -apply marks the source not retained
// with an audit entry that carries the operator's reason; an intact, unreadable, object-backed or changed
// analysis is refused; a rerun reports the earlier retirement.
func TestRetirerRetiresOnlyALostLocalCapture(t *testing.T) {
	ctx := context.Background()
	object := localAnalysis("object")
	object.SourceBackend = projectanalysis.SourceBackendObject
	store := &retireStore{analyses: map[string]projectanalysis.Analysis{
		"lost": localAnalysis("lost"), "corrupt": localAnalysis("corrupt"), "intact": localAnalysis("intact"),
		"unreadable": localAnalysis("unreadable"), "object": object,
	}}
	checker := localResult{"lost": projectanalysis.ErrSourceNotRetained, "corrupt": projectanalysis.ErrSourceIntegrity, "unreadable": projectanalysis.ErrSourceTransient}
	retirer, err := NewRetirer(store, checker, fixedClock{})
	if err != nil {
		t.Fatal(err)
	}
	req := func(id string, apply bool) RetireRequest {
		return RetireRequest{TenantID: "tenant", AnalysisID: id, Actor: "ops", Reason: "volume lost in incident 42", Apply: apply}
	}

	item, err := retirer.Retire(ctx, req("lost", false))
	if err != nil || item.Outcome != OutcomeWouldRetire || item.Reason != "local_missing" || len(store.audits) != 0 || !store.analyses["lost"].Capabilities.Source.Available {
		t.Fatalf("dry run = %+v, %v", item, err)
	}
	item, err = retirer.Retire(ctx, req("lost", true))
	if err != nil || item.Outcome != OutcomeRetired || store.analyses["lost"].Capabilities.Source.Available || len(store.audits) != 1 {
		t.Fatalf("apply = %+v, %v", item, err)
	}
	audit := store.audits[0]
	if audit.Action != ports.ProjectSourceRetireLostAuditAction || audit.Actor != "ops" || audit.Target != "lost" ||
		audit.Metadata["reason"] != "volume lost in incident 42" || audit.Metadata["local_check"] != "local_missing" || audit.Metadata["head_digest"] == "" {
		t.Fatalf("audit = %+v", audit)
	}
	if item, err := retirer.Retire(ctx, req("lost", true)); err != nil || item.Outcome != OutcomeRetired || item.Reason != "already_unavailable" || len(store.audits) != 1 {
		t.Fatalf("rerun = %+v, %v", item, err)
	}
	if item, err := retirer.Retire(ctx, req("corrupt", true)); err != nil || item.Outcome != OutcomeRetired || store.audits[1].Metadata["local_check"] != "integrity" {
		t.Fatalf("corrupt = %+v, %v", item, err)
	}
	for id, reason := range map[string]string{"intact": "intact", "unreadable": "transient", "object": "not_local"} {
		item, err := retirer.Retire(ctx, req(id, true))
		if !errors.Is(err, ErrRetireRefused) || item.Outcome != OutcomeRefused || item.Reason != reason || !store.analyses[id].Capabilities.Source.Available {
			t.Fatalf("%s = %+v, %v", id, item, err)
		}
	}
	if _, err := retirer.Retire(ctx, req("missing", true)); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("unknown analysis err = %v", err)
	}
	store.analyses["raced"] = localAnalysis("raced")
	checker["raced"] = projectanalysis.ErrSourceNotRetained
	store.retireErr = shared.ErrConflict
	if item, err := retirer.Retire(ctx, req("raced", true)); !errors.Is(err, ErrRetireRefused) || item.Reason != "changed" {
		t.Fatalf("raced = %+v, %v", item, err)
	}
	store.retireErr = ports.ErrProjectSourceCommitUncertain
	if item, err := retirer.Retire(ctx, req("raced", true)); !errors.Is(err, ports.ErrProjectSourceCommitUncertain) || item.Outcome != OutcomeUncertain {
		t.Fatalf("uncertain = %+v, %v", item, err)
	}
}

func TestRetireRequestValidation(t *testing.T) {
	valid := RetireRequest{TenantID: "tenant", AnalysisID: "a", Actor: "ops", Reason: "lost"}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*RetireRequest){
		"no tenant":   func(r *RetireRequest) { r.TenantID = "" },
		"no analysis": func(r *RetireRequest) { r.AnalysisID = " " },
		"no actor":    func(r *RetireRequest) { r.Actor = "" },
		"no reason":   func(r *RetireRequest) { r.Reason = "  " },
		"newline":     func(r *RetireRequest) { r.Reason = "lost\nforged line" },
		"too long":    func(r *RetireRequest) { r.Reason = strings.Repeat("x", MaxRetireReasonLength+1) },
		"invalid":     func(r *RetireRequest) { r.Reason = "\xff" },
		"separator":   func(r *RetireRequest) { r.Reason = "lost\u2028forged line" },
		"bidi":        func(r *RetireRequest) { r.Reason = "lost \u202edesrever" },
		"actor line":  func(r *RetireRequest) { r.Actor = "ops\nroot" },
		"actor bidi":  func(r *RetireRequest) { r.Actor = "ops\u2066" },
		"actor long":  func(r *RetireRequest) { r.Actor = strings.Repeat("a", MaxRetireActorLength+1) },
	} {
		req := valid
		mutate(&req)
		if err := req.Validate(); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}
