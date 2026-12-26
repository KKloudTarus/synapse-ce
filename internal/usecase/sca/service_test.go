package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepackage"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeEngRepo struct {
	eng *engdom.Engagement
	err error
}

func (f *fakeEngRepo) Create(context.Context, *engdom.Engagement) error { return nil }
func (f *fakeEngRepo) Update(context.Context, *engdom.Engagement) error { return nil }
func (f *fakeEngRepo) Delete(context.Context, shared.ID) error          { return nil }
func (f *fakeEngRepo) GetByID(context.Context, shared.ID) (*engdom.Engagement, error) {
	return f.eng, f.err
}
func (f *fakeEngRepo) GetByIDInTenant(context.Context, shared.ID, shared.ID) (*engdom.Engagement, error) {
	return f.eng, f.err
}
func (*fakeEngRepo) GetByHostAssetID(context.Context, shared.ID, shared.ID) (*engdom.Engagement, error) {
	return nil, shared.ErrNotFound
}
func (*fakeEngRepo) GetByProjectID(context.Context, shared.ID, shared.ID) (*engdom.Engagement, error) {
	return nil, shared.ErrNotFound
}
func (*fakeEngRepo) ProjectContexts(context.Context, shared.ID, []shared.ID) (map[shared.ID]*engdom.Engagement, error) {
	return map[shared.ID]*engdom.Engagement{}, nil
}
func (f *fakeEngRepo) List(context.Context, shared.ID) ([]*engdom.Engagement, error) {
	return nil, nil
}

type fakeClock struct{ t time.Time }

func (c fakeClock) Now() time.Time { return c.t }

type fakeAudit struct{ entries []ports.AuditEntry }

func (f *fakeAudit) Record(_ context.Context, e ports.AuditEntry) error {
	f.entries = append(f.entries, e)
	return nil
}

type fakeAcquirer struct {
	dir     string
	rootfs  string
	image   *sbom.ImageInfo
	commit  string
	cleaned int
	called  bool
}

type failedOSPackageCataloger struct{ err error }

func (f failedOSPackageCataloger) Catalog(context.Context, string) (ports.OSPackageResult, error) {
	return ports.OSPackageResult{}, f.err
}

type cancelingAcquirer struct{}

func (cancelingAcquirer) Acquire(ctx context.Context, _ ports.AcquireRequest) (*ports.Workspace, error) {
	<-ctx.Done()
	return nil, fmt.Errorf("acquire canceled: %w", ctx.Err())
}

type cancelAfterAppendEvidenceStore struct {
	*fakeEvidence
	cancel context.CancelFunc
}

func (s *cancelAfterAppendEvidenceStore) Append(ctx context.Context, items []evidence.Evidence) error {
	if err := s.fakeEvidence.Append(ctx, items); err != nil {
		return err
	}
	s.cancel()
	return context.Canceled
}

func (f *fakeAcquirer) Acquire(_ context.Context, _ ports.AcquireRequest) (*ports.Workspace, error) {
	f.called = true
	return &ports.Workspace{Dir: f.dir, RootFS: f.rootfs, Image: f.image, Commit: f.commit, Cleanup: func() error { f.cleaned++; return nil }}, nil
}

type fakeDetector struct{ gotPath string }

type staticSASTAnalyzer struct {
	findings []ports.SASTRawFinding
}

type staticTaintCoverage struct {
	outcome ports.TaintScanOutcome
	err     error
	calls   int
}

type staticCorrelatedTaint struct {
	calls    int
	subjects []ports.ReachabilitySubject
}

func (*staticCorrelatedTaint) Scan(context.Context, shared.ID, string) (int, error) { return 0, nil }

func (s *staticCorrelatedTaint) ScanCorrelated(_ context.Context, _ shared.ID, _ string, subjects []ports.ReachabilitySubject) (ports.TaintScanOutcome, error) {
	s.calls++
	s.subjects = append([]ports.ReachabilitySubject(nil), subjects...)
	return ports.TaintScanOutcome{Proposed: 1}, nil
}

func (s *staticTaintCoverage) Scan(context.Context, shared.ID, string) (int, error) {
	return s.outcome.Proposed, s.err
}

func (s *staticTaintCoverage) ScanWithCoverage(context.Context, shared.ID, string) (ports.TaintScanOutcome, error) {
	s.calls++
	return s.outcome, s.err
}

func (a staticSASTAnalyzer) Name() string { return "static-sast" }

func (a staticSASTAnalyzer) AnalyzeSource(context.Context, string) ([]ports.SASTRawFinding, error) {
	return append([]ports.SASTRawFinding(nil), a.findings...), nil
}

type changingTelemetryTriager struct {
	calls int
}

func (t *changingTelemetryTriager) Triage(context.Context, []finding.Finding, string) []ports.AICritique {
	return nil
}

func (t *changingTelemetryTriager) TriageObserved(_ context.Context, candidates []finding.Finding, _ string) ports.FPTriageObservedResult {
	t.calls++
	metric := ports.FPTriageCallMetric{Role: "proposer", Provider: "test", Model: "test", PromptVersion: "v1", Outcome: "success", LatencyMillis: int64(t.calls)}
	if len(candidates) > 0 {
		metric.FindingID = string(candidates[0].ID)
		metric.DedupKey = candidates[0].DedupKey
	}
	return ports.FPTriageObservedResult{Telemetry: ports.FPTriageTelemetry{Calls: []ports.FPTriageCallMetric{metric}, RequestCount: 1, SuccessCount: 1}}
}

func (f *fakeDetector) Detect(_ context.Context, p string) ([]ports.DetectedLanguage, error) {
	f.gotPath = p
	return []ports.DetectedLanguage{{Name: "Go", Percent: 100}}, nil
}

type fakeSBOM struct{}

func (fakeSBOM) Generate(_ context.Context, ref string) (*sbom.SBOM, error) {
	return &sbom.SBOM{TargetRef: ref}, nil
}

type staticSBOM struct{ doc *sbom.SBOM }

func (s staticSBOM) Generate(context.Context, string) (*sbom.SBOM, error) { return s.doc, nil }

type countingSBOM struct{ calls int }

func (s *countingSBOM) Generate(context.Context, string) (*sbom.SBOM, error) {
	s.calls++
	return &sbom.SBOM{}, nil
}

type fakeVuln struct{}

func (fakeVuln) Name() string { return "fake" }
func (fakeVuln) Scan(_ context.Context, _ *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	return nil, nil
}

type failingVuln struct{ err error }

func (f failingVuln) Name() string { return "failing-source" }
func (f failingVuln) Scan(context.Context, *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	return nil, f.err
}

type countingVuln struct{ calls int }

func (c *countingVuln) Name() string { return "counting" }
func (c *countingVuln) Scan(context.Context, *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	c.calls++
	return []vulnerability.RawFinding{{Source: "counting", AdvisoryID: "CVE-1", Component: "pkg", Version: "1.0.0", Severity: shared.SeverityHigh}}, nil
}

type staticVuln []vulnerability.RawFinding

func (staticVuln) Name() string { return "static" }
func (v staticVuln) Scan(context.Context, *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	return v, nil
}

type fakeLic struct{}

func (fakeLic) Scan(_ context.Context, _ *sbom.SBOM) ([]ports.LicenseFinding, error) {
	return nil, nil
}

type staticLic struct{ findings []ports.LicenseFinding }

func (s staticLic) Scan(context.Context, *sbom.SBOM) ([]ports.LicenseFinding, error) {
	return s.findings, nil
}

type countingLic struct{ calls int }

func (c *countingLic) Scan(context.Context, *sbom.SBOM) ([]ports.LicenseFinding, error) {
	c.calls++
	return []ports.LicenseFinding{{License: "MIT", Category: sbom.LicensePermissive, Verdict: ports.LicenseAllow, Components: []string{"pkg"}}}, nil
}

type countingCodeQuality struct {
	calls  int
	report codequality.Report
	err    error
}

func (c *countingCodeQuality) BuildReport(context.Context, string) (codequality.Report, error) {
	c.calls++
	return c.report, c.err
}

type pinnedCodeQuality struct {
	countingCodeQuality
	head string
}

func (c *pinnedCodeQuality) BuildReportForCommit(_ context.Context, _ string, head string) (codequality.Report, error) {
	c.calls++
	c.head = head
	return c.report, c.err
}

func engagementWithScope(t *testing.T, inScope ...string) *engdom.Engagement {
	t.Helper()
	e, err := engdom.New("e1", "", "test", "", time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	var ts []engdom.Target
	for _, v := range inScope {
		ts = append(ts, engdom.Target{Kind: engdom.TargetRepo, Value: v})
	}
	e.Scope = engdom.Scope{InScope: ts}
	return e
}

func newSvc(repo ports.EngagementRepository, clk ports.Clock, acq ports.Acquirer, audit ports.AuditLogger, det ports.LanguageDetector) *Service {
	return NewService(repo, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{}, clk, audit, shared.SeverityHigh, 0, acq, det, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
}

func newSvcWithSources(repo ports.EngagementRepository, clk ports.Clock, acq ports.Acquirer, audit ports.AuditLogger, det ports.LanguageDetector, sources []ports.DetectionSource) *Service {
	return NewService(repo, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{}, clk, audit, shared.SeverityHigh, 0, acq, det, fakeSBOM{}, sources, nil, fakeLic{}, nil)
}

type countingBuildResolver struct {
	resolveCalls int
	edgeCalls    int
}

func (r *countingBuildResolver) Ecosystem() string { return "test" }
func (r *countingBuildResolver) Resolve(context.Context, string) ([]sbom.Component, error) {
	r.resolveCalls++
	return nil, nil
}
func (r *countingBuildResolver) ResolveEdges(context.Context, string, *sbom.SBOM) (int, error) {
	r.edgeCalls++
	return 0, nil
}

type goModuleWorkspace struct{}

func (goModuleWorkspace) Acquire(context.Context, ports.AcquireRequest) (*ports.Workspace, error) {
	return &ports.Workspace{Dir: "/go-project", Lockfiles: []string{"go.sum"}, Cleanup: func() error { return nil }}, nil
}

func TestGoModuleGraphOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, status, want string
		missing, disabled  bool
	}{
		{"disabled", sbom.GoGraphManifestOnly, sbom.GoGraphDisabled, false, false},
		{"missing tool at startup", sbom.GoGraphManifestOnly, sbom.GoGraphUnavailable, true, false},
		{"no execution", sbom.GoGraphManifestOnly, sbom.GoGraphDisabled, false, true},
		{"partial cache", sbom.GoGraphIncomplete, sbom.GoGraphIncomplete, false, false},
		{"complete without internal edges", sbom.GoGraphComplete, sbom.GoGraphComplete, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, goModuleWorkspace{}, &fakeAudit{}, &fakeDetector{})
			svc.sbomGen = staticSBOM{doc: &sbom.SBOM{
				GoModuleGraph: tc.status, Components: []sbom.Component{{Name: "example.org/leaf", Version: "v1.0.0", PURL: "pkg:golang/example.org/leaf@v1.0.0"}},
			}}
			if tc.missing {
				svc.SetGoToolchainUnavailable()
			}
			if tc.disabled {
				svc.SetGraphResolver(&countingBuildResolver{})
			}
			res, err := svc.ScanWithOptions(t.Context(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeLicenses, NoBuildExecution: tc.disabled})
			if err != nil {
				t.Fatal(err)
			}
			confident := tc.want == sbom.GoGraphComplete
			if res.SBOM.GoModuleGraph != tc.want || res.Completeness.Confident != confident || len(res.SBOM.Components) != 1 || (!confident && !strings.Contains(strings.Join(res.SourceWarnings, " "), "Go module graph "+tc.want)) {
				t.Fatalf("graph %q, completeness %+v, warnings %v", res.SBOM.GoModuleGraph, res.Completeness, res.SourceWarnings)
			}
		})
	}
}

func TestNoBuildExecutionSkipsBuildSystemResolvers(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{})
	resolver := &countingBuildResolver{}
	svc.SetMavenResolver(resolver)
	svc.SetGradleResolver(resolver)
	svc.SetNPMResolver(resolver)
	svc.AddManifestResolver(resolver)
	svc.SetGraphResolver(resolver)

	if _, err := svc.ScanWithOptions(
		context.Background(), "gitlab-webhook", "e1",
		ports.AcquireRequest{Kind: "local", Value: "myrepo"},
		ScanOptions{Mode: ScanModeFull, NoBuildExecution: true},
	); err != nil {
		t.Fatalf("fork-safe scan: %v", err)
	}
	if resolver.resolveCalls != 0 || resolver.edgeCalls != 0 {
		t.Fatalf("build-system resolvers ran with NoBuildExecution: resolve=%d edges=%d", resolver.resolveCalls, resolver.edgeCalls)
	}
}

func TestScanInScopeRunsAndAudits(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	acq := &fakeAcquirer{dir: "/tmp/ws"}
	audit := &fakeAudit{}
	det := &fakeDetector{}
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, acq, audit, det)

	res, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if res.Target != "myrepo" {
		t.Errorf("result target = %q, want myrepo", res.Target)
	}
	if det.gotPath != "/tmp/ws" {
		t.Errorf("detector scanned %q, want workspace dir", det.gotPath)
	}
	if acq.cleaned != 1 {
		t.Errorf("workspace cleanup ran %d times, want 1", acq.cleaned)
	}
	if len(audit.entries) != 1 || audit.entries[0].Action != "sca.scan" || audit.entries[0].Actor != "operator" {
		t.Errorf("want one attributed sca.scan audit entry, got %+v", audit.entries)
	}
	if len(res.DebugEvents) == 0 {
		t.Fatal("scan result should include debug trace events")
	}
	assertDebugEvent(t, res.DebugEvents, stageVulns, "fake", ports.ScanDebugSucceeded)
	assertDebugEvent(t, res.DebugEvents, stageLicense, "license-policy", ports.ScanDebugSucceeded)
}

func TestScanSurfacesPythonTaintCoverageEvenWhenBestEffortScannerFails(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{})
	scanner := &staticTaintCoverage{
		outcome: ports.TaintScanOutcome{Coverage: ports.AnalysisCoverage{
			Analyzer: "python-semantic-taint-v1", Language: "python", Status: ports.AnalysisCoveragePartial,
			Available: true, FilesSeen: 2, FilesParsed: 1, Gaps: []ports.AnalysisCoverageGap{{Kind: "parse_recovery", Count: 1}},
		}},
		err: errors.New("untrusted parser detail"),
	}
	svc.SetPythonTaint(scanner)
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("best-effort semantic scanner failed the SCA scan: %v", err)
	}
	if scanner.calls != 1 || len(result.AnalysisCoverage) != 1 || result.AnalysisCoverage[0].FilesParsed != 1 {
		t.Fatalf("coverage result = %+v calls=%d", result.AnalysisCoverage, scanner.calls)
	}
	if len(result.SourceWarnings) != 1 || strings.Contains(result.SourceWarnings[0], "untrusted parser detail") {
		t.Fatalf("safe source warning = %v", result.SourceWarnings)
	}
}

func TestScanSurfacesJSTaintCoverageEvenWhenBestEffortScannerFails(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{})
	scanner := &staticTaintCoverage{
		outcome: ports.TaintScanOutcome{Coverage: ports.AnalysisCoverage{
			Analyzer: "js-semantic-taint-v1", Language: "javascript", Status: ports.AnalysisCoveragePartial,
			Available: true, FilesSeen: 2, FilesParsed: 1, Gaps: []ports.AnalysisCoverageGap{{Kind: "parse_recovery", Count: 1}},
		}},
		err: errors.New("untrusted parser detail"),
	}
	svc.SetJsTaint(scanner)
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("best-effort JavaScript semantic scanner failed the SCA scan: %v", err)
	}
	if scanner.calls != 1 || len(result.AnalysisCoverage) != 1 || result.AnalysisCoverage[0].Language != "javascript" {
		t.Fatalf("coverage result = %+v calls=%d", result.AnalysisCoverage, scanner.calls)
	}
	if len(result.SourceWarnings) != 1 || strings.Contains(result.SourceWarnings[0], "untrusted parser detail") {
		t.Fatalf("safe source warning = %v", result.SourceWarnings)
	}
}

func TestScanPassesVersionCorrectFindingSymbolsToCorrelatedTaint(t *testing.T) {
	svc := newSvcWithSources(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()},
		&fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{},
		[]ports.DetectionSource{staticVuln{{
			Source: "static", AdvisoryID: "CVE-2026-1050", Component: "example.com/lib", Version: "1.0.0",
			Severity: shared.SeverityHigh, AffectedSymbols: []string{"example.com/lib.Parser.Parse"},
		}}},
	)
	scanner := &staticCorrelatedTaint{}
	svc.SetTaint(scanner)
	if _, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeVulnerabilities}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if scanner.calls != 1 || len(scanner.subjects) != 1 {
		t.Fatalf("correlated scanner calls=%d subjects=%+v", scanner.calls, scanner.subjects)
	}
	if scanner.subjects[0].FindingID.IsZero() || len(scanner.subjects[0].Symbols) != 1 || scanner.subjects[0].Symbols[0] != "example.com/lib.Parser.Parse" {
		t.Fatalf("scanner must receive the real finding id and version-correct advisory symbol: %+v", scanner.subjects[0])
	}
}

func TestCodeQualityRequiresExplicitScanOption(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	quality := &countingCodeQuality{}
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{})
	svc.SetCodeQuality(quality)

	ordinary, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("ordinary scan: %v", err)
	}
	if quality.calls != 0 || ordinary.CodeQuality != nil {
		t.Fatalf("ordinary scan attached code quality: calls=%d report=%v", quality.calls, ordinary.CodeQuality != nil)
	}

	project, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true})
	if err != nil {
		t.Fatalf("project scan: %v", err)
	}
	if quality.calls != 1 || project.CodeQuality == nil {
		t.Fatalf("opted-in scan code quality: calls=%d report=%v", quality.calls, project.CodeQuality != nil)
	}
}

func TestCodeQualityTruncationMakesSelectedEnginePartial(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	svc.SetCodeQuality(&countingCodeQuality{report: codequality.Report{Truncated: true}})
	result, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	outcome, ok := result.engineOutcome("code_quality")
	if !ok || !outcome.Required || outcome.Coverage != scanrun.CoveragePartial || outcome.Reason != scanrun.ReasonTruncated {
		t.Fatalf("code quality outcome=%+v", outcome)
	}
}

func TestCodeQualityUsesAcquiredWorkspaceCommit(t *testing.T) {
	const commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	quality := &pinnedCodeQuality{}
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws", commit: commit}, &fakeAudit{}, &fakeDetector{})
	svc.SetCodeQuality(quality)

	if _, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true}); err != nil {
		t.Fatalf("project scan: %v", err)
	}
	if quality.calls != 1 || quality.head != commit {
		t.Fatalf("code quality calls=%d head=%q, want acquired commit %q", quality.calls, quality.head, commit)
	}
}

func TestCodeQualityFindingsPersistWithScan(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	now := time.Unix(100, 0).UTC()
	findings := memory.NewFindingRepository()
	runs := memory.NewScanRunStore()
	results := memory.NewScanResultStore()
	evidenceStore := &fakeEvidence{}
	ids := &sequenceIDs{}
	evidenceService, err := evidenceuc.NewService(evidenceStore, nil, &fakeAudit{}, fakeClock{t: now}, ids)
	if err != nil {
		t.Fatal(err)
	}
	quality := &countingCodeQuality{report: codequality.Report{Findings: []finding.Finding{{
		Title: "High complexity (internal/handler.go:42)", Description: "Split this function.", Severity: shared.SeverityMedium,
		CWE: "CWE-1120", Sources: []string{"synapse-codeanalysis"}, Class: finding.ClassFirstParty,
		Status: finding.StatusOpen, Kind: finding.KindQuality, RuleKey: "quality-high-complexity", DedupKey: "cq:quality:quality-high-complexity:internal/handler.go:42",
	}}}}
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, findings, nil, results, nil, runs, evidenceService, ids,
		ports.Provenance{}, fakeClock{t: now}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: "/tmp/ws"}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil,
	)
	svc.SetCodeQuality(quality)

	for i := 0; i < 2; i++ {
		result, err := svc.ScanWithOptions(ctx, "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true})
		if err != nil {
			t.Fatalf("scan %d: %v", i, err)
		}
		if result.CodeQuality == nil || len(result.Findings) != 1 || result.FindingQuality.RawFindings != 1 || result.ReproDigest == "" {
			t.Fatalf("result did not include code-quality finding: %+v", result)
		}
	}

	stored, err := findings.ListByEngagement(ctx, "e1")
	if err != nil || len(stored) != 1 {
		t.Fatalf("persisted findings = %+v, err=%v", stored, err)
	}
	f := stored[0]
	if f.ID != findingID("e1", f.DedupKey) || f.EngagementID != "e1" || f.Kind != finding.KindQuality || f.RuleKey != "quality-high-complexity" || f.Class != finding.ClassFirstParty || f.Scope != sbom.ScopeProduction || !f.Audit.CreatedAt.Equal(now) {
		t.Fatalf("persisted code-quality finding = %+v", f)
	}
	history, err := runs.List(ctx, "e1")
	if err != nil || len(history) != 2 || len(history[0].FindingKeys) != 1 || history[0].FindingKeys[0] != f.DedupKey {
		t.Fatalf("scan history = %+v, err=%v", history, err)
	}
	if len(evidenceStore.items) != 2 || !strings.Contains(string(evidenceStore.items[0].Content), f.DedupKey) {
		t.Fatalf("evidence did not seal code-quality finding: %+v", evidenceStore.items)
	}
	data, err := results.LatestResult(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	var cached ScanResult
	if err := json.Unmarshal(data, &cached); err != nil || len(cached.Findings) != 1 || cached.Findings[0].DedupKey != f.DedupKey {
		t.Fatalf("cached result = %+v, err=%v", cached, err)
	}
}

func TestCodeQualityFailurePersistsNoFindings(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	findings := memory.NewFindingRepository()
	runs := memory.NewScanRunStore()
	results := memory.NewScanResultStore()
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, findings, nil, results, nil, runs, nil, fakeIDs{},
		ports.Provenance{}, fakeClock{t: time.Unix(100, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: "/tmp/ws"}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil,
	)
	svc.SetCodeQuality(&countingCodeQuality{err: errors.New("analyzer unavailable")})

	if _, err := svc.ScanWithOptions(ctx, "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true}); err == nil || !strings.Contains(err.Error(), "analyze code quality") {
		t.Fatalf("err=%v, want code-quality failure", err)
	}
	if got, _ := findings.ListByEngagement(ctx, "e1"); len(got) != 0 {
		t.Fatalf("partial findings persisted: %+v", got)
	}
	if got, _ := runs.List(ctx, "e1"); len(got) != 0 {
		t.Fatalf("scan history persisted after failure: %+v", got)
	}
	if _, err := results.LatestResult(ctx, "e1"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cached result error = %v, want not found", err)
	}
}

func TestProjectScanLoadsRepositoryGate(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".synapse-gate.yaml"), []byte("conditions:\n  - metric: new_high\n    op: \">=\"\n    threshold: 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: dir}, &fakeAudit{}, &fakeDetector{})
	svc.SetGateDecoder(func(data []byte) (qualitygate.Gate, error) {
		if string(data) == "" {
			t.Fatal("gate decoder received no data")
		}
		return qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpGE, Threshold: 0}}}, nil
	})

	result, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: true})
	if err != nil || len(result.Gate.Conditions) != 1 || result.Gate.Conditions[0].Metric != qualitygate.MetricNewHigh {
		t.Fatalf("gate=%+v err=%v", result.Gate, err)
	}
}

func TestProjectScanRejectsMalformedRepositoryGate(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".synapse-gate.yaml"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: dir}, &fakeAudit{}, &fakeDetector{})
	svc.SetGateDecoder(func([]byte) (qualitygate.Gate, error) { return qualitygate.Gate{}, errors.New("malformed gate") })

	if _, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: true}); err == nil || !strings.Contains(err.Error(), "load project quality gate") {
		t.Fatalf("err=%v, want gate load failure", err)
	}
}

func TestScanStampsSBOMCreationTime(t *testing.T) {
	// The producers (fakeSBOM here) return an SBOM with no creation time; the pipeline must stamp it from
	// the scan clock so the NTIA "timestamp" minimum element is present on Synapse's own SBOM.
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	clkTime := time.Date(2026, 7, 7, 12, 0, 0, 0, time.UTC)
	svc := newSvc(repo, fakeClock{t: clkTime}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{})

	res, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if res.SBOM == nil {
		t.Fatal("scan result has no SBOM")
	}
	if res.SBOM.Audit.CreatedAt.IsZero() {
		t.Error("SBOM creation time (NTIA minimum element) must be stamped, got zero")
	}
	if !res.SBOM.Audit.CreatedAt.Equal(clkTime) {
		t.Errorf("SBOM CreatedAt = %v, want scan clock %v", res.SBOM.Audit.CreatedAt, clkTime)
	}
	if q := res.SBOMQuality; q.Score > 0 { // and the quality scorer must now credit the timestamp element
		for _, e := range q.Elements {
			if e.ID == "ntia-timestamp" && e.Score != 100 {
				t.Errorf("ntia-timestamp element = %d, want 100 once the SBOM is stamped", e.Score)
			}
		}
	}
}

func TestScanUsesImportedSBOMWithoutAcquiringTarget(t *testing.T) {
	store := memory.NewImportedSBOMStore()
	data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"product-service"}},"components":[{"name":"pkg","version":"1.0.0","purl":"pkg:npm/pkg@1.0.0","licenses":[{"license":{"id":"MIT"}}]}],"dependencies":[{"ref":"pkg:npm/pkg@1.0.0","dependsOn":[]}]}`)
	if _, err := parseCycloneDX(data); err != nil {
		t.Fatalf("fixture parse: %v", err)
	}
	if err := store.SaveActive(context.Background(), importedsbom.Record{
		ID:              "sbom-1",
		TenantID:        "tenant-1",
		EngagementID:    "e1",
		Filename:        "SBOM.json",
		Format:          importedsbom.FormatCycloneDX,
		SpecVersion:     "1.4",
		TargetRef:       "product-service",
		ComponentCount:  1,
		DependencyCount: 1,
		SHA256:          hashHex(data),
		RawJSON:         data,
		CreatedBy:       "operator",
		CreatedAt:       time.Unix(100, 0).UTC(),
	}); err != nil {
		t.Fatalf("SaveActive: %v", err)
	}

	eng := engagementWithScope(t, "myrepo")
	eng.TenantID = "tenant-1"
	acq := &fakeAcquirer{dir: "/tmp/ws"}
	det := &fakeDetector{}
	gen := &countingSBOM{}
	vuln := &countingVuln{}
	lic := &countingLic{}
	svc := NewService(&fakeEngRepo{eng: eng}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{VulnDBSource: "osv.dev"}, fakeClock{t: time.Unix(200, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, acq, det, gen, []ports.DetectionSource{vuln}, nil, lic, nil)
	svc.SetImportedSBOMStore(store)

	res, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{}, ScanOptions{Mode: ScanModeFull})
	if err != nil {
		t.Fatalf("ScanWithOptions: %v", err)
	}
	if acq.called || det.gotPath != "" || gen.calls != 0 {
		t.Fatalf("workspace path was used: acq=%v det=%q sbomCalls=%d", acq.called, det.gotPath, gen.calls)
	}
	if vuln.calls != 1 || lic.calls != 1 {
		t.Fatalf("scanner calls vuln/lic = %d/%d, want 1/1", vuln.calls, lic.calls)
	}
	if res.Target != "product-service" || len(res.SBOM.Components) != 1 || len(res.SBOM.Dependencies) != 1 {
		t.Fatalf("result imported SBOM = target %q comps %d deps %d", res.Target, len(res.SBOM.Components), len(res.SBOM.Dependencies))
	}
}

type uploadedSourceStoreStub struct {
	ports.EngagementSourceStore
	item         sourcepackage.Package
	tenantID     shared.ID
	engagementID shared.ID
}

func (s *uploadedSourceStoreStub) Get(_ context.Context, tenantID, engagementID shared.ID) (sourcepackage.Package, error) {
	s.tenantID, s.engagementID = tenantID, engagementID
	return s.item, nil
}

func TestStartUploadedSourceScanUsesStoredIdentityOverImportedSBOM(t *testing.T) {
	tenantID := shared.ID("tenant-1")
	digest := strings.Repeat("a", 64)
	item := sourcepackage.Package{
		TenantID: tenantID, EngagementID: "e1", Filename: "source.zip", Size: 7, SHA256: digest,
		CreatedBy: "operator", CreatedAt: time.Unix(100, 0).UTC(), Locator: "internal-source-locator",
	}
	eng := engagementWithScope(t, item.Target())
	eng.TenantID = tenantID

	imported := memory.NewImportedSBOMStore()
	data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"pkg","version":"1.0.0"}]}`)
	if err := imported.SaveActive(context.Background(), importedsbom.Record{
		ID: "sbom-1", TenantID: tenantID, EngagementID: "e1", Filename: "SBOM.json",
		Format: importedsbom.FormatCycloneDX, SpecVersion: "1.4", TargetRef: "imported-target",
		ComponentCount: 1, SHA256: hashHex(data), RawJSON: data, CreatedBy: "operator", CreatedAt: time.Unix(100, 0).UTC(),
	}); err != nil {
		t.Fatalf("SaveActive: %v", err)
	}

	jobs := newFakeJobStore()
	queue := memory.NewJobQueue(fakeIDs{}, func() time.Time { return time.Unix(200, 0).UTC() })
	sources := &uploadedSourceStoreStub{item: item}
	svc := newAsyncSvc(&fakeEngRepo{eng: eng}, fakeClock{t: time.Unix(200, 0).UTC()}, &fakeAcquirer{}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.SetImportedSBOMStore(imported)
	svc.SetUploadedSourceStore(sources)
	svc.SetQueue(queue)

	job, err := svc.StartUploadedSourceScanWithOptions(shared.WithTenant(context.Background(), tenantID), "operator", tenantID, "e1", ScanOptions{Mode: ScanModeFull})
	if err != nil {
		t.Fatalf("StartUploadedSourceScanWithOptions: %v", err)
	}
	if job.Kind != ports.TargetUpload || job.Target != item.Target() {
		t.Fatalf("scan job target = kind %q target %q", job.Kind, job.Target)
	}
	if sources.tenantID != tenantID || sources.engagementID != "e1" {
		t.Fatalf("source lookup = tenant %q engagement %q", sources.tenantID, sources.engagementID)
	}

	queued, err := queue.Claim(context.Background(), time.Minute, ScanJobKind)
	if err != nil || queued == nil {
		t.Fatalf("Claim: job=%+v err=%v", queued, err)
	}
	var payload scaJobPayload
	if err := json.Unmarshal(queued.Payload, &payload); err != nil {
		t.Fatalf("decode queued scan: %v", err)
	}
	if payload.Req.Kind != ports.TargetUpload || payload.Req.Value != item.Target() || payload.Req.Locator != item.Locator {
		t.Fatalf("queued source request = %+v", payload.Req)
	}
}

type failingSourceArtifacts struct{ err error }

func (f failingSourceArtifacts) Capture(context.Context, shared.ID, shared.ID, string, string) (projectanalysis.SourceCapture, error) {
	return projectanalysis.SourceCapture{}, f.err
}
func (f failingSourceArtifacts) CaptureBase(context.Context, shared.ID, shared.ID, string, map[string][]byte) (projectanalysis.SourceManifest, error) {
	return projectanalysis.SourceManifest{}, f.err
}
func (f failingSourceArtifacts) Load(context.Context, shared.ID, shared.ID, string, string) ([]byte, projectanalysis.SourceFile, error) {
	return nil, projectanalysis.SourceFile{}, f.err
}
func (f failingSourceArtifacts) LoadBase(context.Context, shared.ID, shared.ID, string, string) ([]byte, projectanalysis.SourceFile, error) {
	return nil, projectanalysis.SourceFile{}, f.err
}
func (f failingSourceArtifacts) DeleteAnalysis(context.Context, shared.ID, shared.ID, string) error {
	return f.err
}
func (f failingSourceArtifacts) DeleteProject(context.Context, shared.ID, shared.ID) error {
	return f.err
}
func (f failingSourceArtifacts) CleanupExpired(context.Context, time.Time) error { return f.err }

type comparisonSourceStub struct {
	changes []projectanalysis.FileChange
	files   map[string][]byte
	err     error
	fileErr error
}

func (s comparisonSourceStub) FileChanges(context.Context, string, string, string) ([]projectanalysis.FileChange, error) {
	return s.changes, s.err
}

func (s comparisonSourceStub) IsCodeFile(path string, data []byte) bool {
	return strings.HasSuffix(path, ".go") && data != nil
}

func (s comparisonSourceStub) FileAtRevision(_ context.Context, _ string, _ string, path string) ([]byte, error) {
	if s.fileErr != nil {
		return nil, s.fileErr
	}
	return s.files[path], nil
}

type recordingSourceArtifacts struct {
	failingSourceArtifacts
	baseFiles map[string][]byte
}

func (s *recordingSourceArtifacts) CaptureBase(_ context.Context, _ shared.ID, _ shared.ID, _ string, files map[string][]byte) (projectanalysis.SourceManifest, error) {
	s.baseFiles = files
	return projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: "main.go", Available: true}}}, nil
}

func TestProjectComparisonUsesInjectedSource(t *testing.T) {
	change := projectanalysis.FileChange{Status: projectanalysis.FileStatusModified, OldPath: "main.go", NewPath: "main.go"}
	artifacts := &recordingSourceArtifacts{}
	svc := newSvc(&fakeEngRepo{eng: &engdom.Engagement{TenantID: "tenant", ProjectID: "project"}}, fakeClock{}, &fakeAcquirer{}, &fakeAudit{}, &fakeDetector{})
	svc.SetProjectSourceArtifactStore(artifacts)
	svc.SetProjectComparisonSource(comparisonSourceStub{changes: []projectanalysis.FileChange{change}, files: map[string][]byte{"main.go": []byte("base\n")}})
	result := &ScanResult{Comparison: projectanalysis.Comparison{Available: true, MergeBase: "base"}}

	svc.captureProjectComparison(context.Background(), "engagement", "analysis", "/workspace", "head", result)

	if len(result.FileChanges) != 1 || string(artifacts.baseFiles["main.go"]) != "base\n" || len(result.Comparison.BaseManifest.Files) != 1 {
		t.Fatalf("result=%+v baseFiles=%q", result, artifacts.baseFiles)
	}
}

func TestProjectComparisonSourceFailuresDegradeCapability(t *testing.T) {
	change := projectanalysis.FileChange{Status: projectanalysis.FileStatusModified, OldPath: "main.go", NewPath: "main.go"}
	for _, tc := range []struct {
		name   string
		source ports.ProjectComparisonSource
		want   projectanalysis.UnavailableReason
	}{
		{name: "missing adapter", want: projectanalysis.UnavailableCaptureFailed},
		{name: "list changes", source: comparisonSourceStub{err: errors.New("diff")}, want: projectanalysis.UnavailableNoComparableBase},
		{name: "read base file", source: comparisonSourceStub{changes: []projectanalysis.FileChange{change}, fileErr: errors.New("show")}, want: projectanalysis.UnavailableCaptureFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSvc(&fakeEngRepo{eng: &engdom.Engagement{TenantID: "tenant", ProjectID: "project"}}, fakeClock{}, &fakeAcquirer{}, &fakeAudit{}, &fakeDetector{})
			svc.SetProjectSourceArtifactStore(&recordingSourceArtifacts{})
			svc.SetProjectComparisonSource(tc.source)
			result := &ScanResult{Comparison: projectanalysis.Comparison{Available: true, MergeBase: "base"}}
			svc.captureProjectComparison(context.Background(), "engagement", "analysis", "/workspace", "head", result)
			if result.Comparison.Reason != tc.want {
				t.Fatalf("reason=%q, want %q", result.Comparison.Reason, tc.want)
			}
		})
	}
}

func TestProjectCaptureFailureIsSafeAndNonFatal(t *testing.T) {
	var logs bytes.Buffer
	svc := newSvc(&fakeEngRepo{eng: &engdom.Engagement{TenantID: "tenant", ProjectID: "project"}}, fakeClock{}, &fakeAcquirer{}, &fakeAudit{}, &fakeDetector{})
	svc.SetProjectSourceArtifactStore(failingSourceArtifacts{err: fmt.Errorf("capture failed at /secret/workspace/main.go")})
	svc.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	result := &ScanResult{}
	svc.captureProjectSource(context.Background(), "engagement", "analysis", "/secret/workspace", result)
	if result.SourceCapture == nil || result.SourceCapture.Capabilities.Source.Reason != projectanalysis.UnavailableCaptureFailed {
		t.Fatalf("source capture=%+v", result.SourceCapture)
	}
	output := logs.String()
	if !strings.Contains(output, "analysis") || !strings.Contains(output, "stage=head") || strings.Contains(output, "/secret/workspace") || strings.Contains(output, "main.go") {
		t.Fatalf("unsafe capture log %q", output)
	}
	if !strings.Contains(output, "cause=other") {
		t.Fatalf("capture log names no cause: %q", output)
	}
	logs.Reset()
	svc.SetProjectSourceArtifactStore(failingSourceArtifacts{err: fmt.Errorf("%w: /secret/workspace", projectanalysis.ErrSourceTransient)})
	svc.captureProjectSource(context.Background(), "engagement", "analysis", "/secret/workspace", &ScanResult{})
	if output := logs.String(); !strings.Contains(output, "cause=transient") || strings.Contains(output, "/secret/workspace") {
		t.Fatalf("transient capture log %q", output)
	}
}

func TestProjectAnalysisCapturesSourceWhenImportedSBOMIsActive(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"product-service"}},"components":[{"name":"pkg","version":"1.0.0","purl":"pkg:npm/pkg@1.0.0"}]}`)
	store := memory.NewImportedSBOMStore()
	if err := store.SaveActive(context.Background(), importedsbom.Record{
		ID: "sbom-1", TenantID: "tenant-1", EngagementID: "e1", Filename: "SBOM.json",
		Format: importedsbom.FormatCycloneDX, SpecVersion: "1.4", TargetRef: "product-service", ComponentCount: 1,
		SHA256: hashHex(data), RawJSON: data, CreatedBy: "operator", CreatedAt: time.Unix(100, 0).UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	eng := engagementWithScope(t, "myrepo")
	eng.TenantID, eng.ProjectID = "tenant-1", "project-1"
	acq := &fakeAcquirer{dir: workspace}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(&fakeEngRepo{eng: eng}, fakeClock{t: time.Unix(200, 0).UTC()}, acq, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.SetImportedSBOMStore(store)
	svc.SetProjectSourceArtifactStore(sourceartifact.New(filepath.Join(t.TempDir(), "artifacts"), 0, 0, 0))
	recorder := &contextRecorder{}
	svc.SetProjectAnalysisRecorder(recorder)
	job := ports.ScanJob{ID: "analysis-1", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(200, 0).UTC()}

	svc.runScanJob(shared.WithTenant(context.Background(), "tenant-1"), "operator", "e1", time.Unix(200, 0).UTC(), ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: true}, job)

	if !acq.called {
		t.Fatal("Project analysis must acquire its configured source, not use the imported SBOM")
	}
	if !recorder.called || recorder.result == nil || recorder.result.SourceCapture == nil || !recorder.result.SourceCapture.Capabilities.Source.Available {
		t.Fatalf("Project source capture = %+v", recorder.result)
	}
	if files := recorder.result.SourceCapture.Manifest.Files; len(files) != 1 || files[0].Path != "main.go" || !files[0].Available {
		t.Fatalf("captured manifest = %+v", files)
	}
	final, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil || final.Status != ports.ScanSucceeded {
		t.Fatalf("job=%+v err=%v", final, err)
	}
}

func assertDebugEvent(t *testing.T, events []ports.ScanDebugEvent, stage, step string, status ports.ScanDebugStatus) {
	t.Helper()
	for _, ev := range events {
		if ev.Stage == stage && ev.Step == step && ev.Status == status {
			if ev.DurationMS < 0 {
				t.Fatalf("event %s/%s has negative duration: %d", stage, step, ev.DurationMS)
			}
			return
		}
	}
	t.Fatalf("missing debug event %s/%s/%s in %+v", stage, step, status, events)
}

func TestScanOutOfScopeForbidden(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "allowed")}
	acq := &fakeAcquirer{dir: "/tmp/ws"}
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, acq, &fakeAudit{}, &fakeDetector{})

	_, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Value: "not-allowed"})
	if !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("want ErrForbidden, got %v", err)
	}
	if acq.called {
		t.Error("acquirer must not run for an out-of-scope target")
	}
}

func TestScanImageDeniedByRegistryURLCarveOut(t *testing.T) {
	eng := engagementWithScope(t)
	eng.Scope = engdom.Scope{
		InScope:    []engdom.Target{{Kind: engdom.TargetImage, Value: "registry.example/team/app:1"}},
		OutOfScope: []engdom.Target{{Kind: engdom.TargetURL, Value: "https://registry.example/private"}},
	}
	acq := &fakeAcquirer{dir: "/tmp/ws"}
	svc := newSvc(&fakeEngRepo{eng: eng}, fakeClock{t: time.Unix(0, 0).UTC()}, acq, &fakeAudit{}, &fakeDetector{})

	_, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{
		Kind: ports.TargetImage, Value: "registry.example/team/app:1",
	})
	if !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("registry URL carve-out error = %v, want ErrForbidden", err)
	}
	if acq.called {
		t.Error("image acquirer must not run for a denied registry")
	}
}

func TestScanDebugTraceCapturesVulnerabilitySourceFailure(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	svc := newSvcWithSources(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, []ports.DetectionSource{failingVuln{err: errors.New("database unavailable")}})

	// Default (non-strict): a source failure DEGRADES – the scan still completes, the debug trace
	// records the failed source, and the result carries a SourceWarning naming it (matching how Grype
	// already self-degrades). A transient OSV/advisory outage must not abort an otherwise-good scan.
	var events []ports.ScanDebugEvent
	res, err := svc.runPipeline(context.Background(), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull}, func(_ string, _ int, evs []ports.ScanDebugEvent) {
		events = evs
	}, "")
	if err != nil {
		t.Fatalf("a non-strict source failure must not abort the scan: %v", err)
	}
	assertDebugEvent(t, events, stageVulns, "failing-source", ports.ScanDebugFailed)
	var warned bool
	for _, w := range res.SourceWarnings {
		if strings.Contains(w, "failing-source") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("expected a SourceWarning naming the skipped source; got %v", res.SourceWarnings)
	}

	// Strict mode (SYNAPSE_STRICT_SOURCES): the same source failure aborts the scan.
	svc.SetStrictSources(true)
	if _, err := svc.runPipeline(context.Background(), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull}, func(string, int, []ports.ScanDebugEvent) {}, ""); err == nil {
		t.Fatal("strict mode must abort the scan when a vulnerability source fails")
	}
}

func TestScanResultIncludesComponentLicenseAuditAndCoverageBreakdown(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{
		{
			Name:              "prod-lib",
			Version:           "1.0.0",
			PURL:              "pkg:npm/prod-lib@1.0.0",
			Scope:             sbom.ScopeProduction,
			Location:          "package-lock.json",
			Licenses:          []sbom.License{{SPDXID: "MIT"}},
			LicenseSource:     "sbom",
			LicenseConfidence: "declared",
		},
		{
			Name:              "prod-mystery",
			Version:           "2.0.0",
			PURL:              "pkg:maven/org.example/prod-mystery@2.0.0",
			Scope:             sbom.ScopeProduction,
			Location:          "pom.xml",
			UnknownReason:     sbom.ReasonMetadataMissing,
			LicenseConfidence: "unknown",
		},
		{
			Name:              "docs-mystery",
			Version:           "3.0.0",
			PURL:              "pkg:pypi/docs-mystery@3.0.0",
			Scope:             sbom.ScopeDocumentation,
			Location:          "docs/requirements.txt",
			UnknownReason:     sbom.ReasonNoLicenseDeclared,
			LicenseConfidence: "unknown",
		},
	}}
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil,
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: "/tmp/ws"}, &fakeDetector{}, staticSBOM{doc: doc}, []ports.DetectionSource{fakeVuln{}}, nil,
		staticLic{findings: []ports.LicenseFinding{{License: "MIT", Category: sbom.LicensePermissive, Verdict: ports.LicenseAllow, Components: []string{"prod-lib"}}}}, nil,
	)

	res, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res.ComponentLicenses) != 3 {
		t.Fatalf("component_licenses len = %d, want 3: %+v", len(res.ComponentLicenses), res.ComponentLicenses)
	}
	if got := res.ComponentLicenses[0]; got.Component != "prod-lib" || got.License != "MIT" || got.Verdict != ports.LicenseAllow || got.Scope != sbom.ScopeProduction || got.RecommendedChoice != "" {
		t.Errorf("prod-lib audit = %+v, want MIT allow production", got)
	}
	if got := res.ComponentLicenses[1]; got.Component != "prod-mystery" || got.License != "" || got.Verdict != ports.LicenseWarn || got.UnknownReason != sbom.ReasonMetadataMissing {
		t.Errorf("prod-mystery audit = %+v, want unknown warn metadata_missing", got)
	}
	if res.LicenseCoverageBreakdown.ProductionUnknown != 1 {
		t.Errorf("production_unknown = %d, want 1", res.LicenseCoverageBreakdown.ProductionUnknown)
	}
	if got := res.LicenseCoverageBreakdown.ByScope[sbom.ScopeProduction]; got.Total != 2 || got.Detected != 1 || got.Unknown != 1 {
		t.Errorf("production coverage = %+v, want 2/1/1", got)
	}
	if got := res.LicenseCoverageBreakdown.ByEcosystem["npm"]; got.Total != 1 || got.Detected != 1 || got.Unknown != 0 {
		t.Errorf("npm coverage = %+v, want 1/1/0", got)
	}
}

func TestScanWithOptionsLicenseOnlySkipsVulnerabilitySources(t *testing.T) {
	vulnSrc := &countingVuln{}
	licScan := &countingLic{}
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil,
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: "/tmp/ws"}, &fakeDetector{}, staticSBOM{doc: &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT"}}}}}},
		[]ports.DetectionSource{vulnSrc}, nil, licScan, nil,
	)

	res, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeLicenses})
	if err != nil {
		t.Fatalf("ScanWithOptions: %v", err)
	}
	if vulnSrc.calls != 0 {
		t.Fatalf("vulnerability source calls = %d, want 0", vulnSrc.calls)
	}
	if licScan.calls != 1 {
		t.Fatalf("license scanner calls = %d, want 1", licScan.calls)
	}
	if res.ScanMode != ScanModeLicenses || len(res.Vulnerabilities) != 0 || len(res.Licenses) != 1 {
		t.Fatalf("result mode/vulns/licenses = %q/%d/%d, want licenses/0/1", res.ScanMode, len(res.Vulnerabilities), len(res.Licenses))
	}
}

func TestStartScanWithOptionsLicenseOnlySkipsVulnerabilitySources(t *testing.T) {
	vulnSrc := &countingVuln{}
	licScan := &countingLic{}
	jobs := newFakeJobStore()
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, jobs, nil, nil, fakeIDs{},
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: "/tmp/ws"}, &fakeDetector{}, staticSBOM{doc: &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT"}}}}}},
		[]ports.DetectionSource{vulnSrc}, nil, licScan, nil,
	)

	job, err := svc.StartScanWithOptions(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeLicenses})
	if err != nil {
		t.Fatalf("StartScanWithOptions: %v", err)
	}
	for i := 0; i < 200; i++ {
		latest, err := jobs.GetJob(context.Background(), job.ID)
		if err != nil {
			t.Fatalf("GetJob: %v", err)
		}
		if latest.Status != ports.ScanRunning {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if vulnSrc.calls != 0 {
		t.Fatalf("vulnerability source calls = %d, want 0", vulnSrc.calls)
	}
	if licScan.calls != 1 {
		t.Fatalf("license scanner calls = %d, want 1", licScan.calls)
	}
	latest, err := jobs.GetJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetJob final: %v", err)
	}
	for _, ev := range latest.DebugEvents {
		if ev.Stage == stageVulns {
			t.Fatalf("license-only async scan should not emit vuln stage, got events %+v", latest.DebugEvents)
		}
	}
}

func TestScanWithOptionsVulnerabilitiesOnlySkipsLicenseScanner(t *testing.T) {
	vulnSrc := &countingVuln{}
	licScan := &countingLic{}
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil,
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: "/tmp/ws"}, &fakeDetector{}, staticSBOM{doc: &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0"}}}},
		[]ports.DetectionSource{vulnSrc}, nil, licScan, nil,
	)

	res, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeVulnerabilities})
	if err != nil {
		t.Fatalf("ScanWithOptions: %v", err)
	}
	if vulnSrc.calls != 1 {
		t.Fatalf("vulnerability source calls = %d, want 1", vulnSrc.calls)
	}
	if licScan.calls != 0 {
		t.Fatalf("license scanner calls = %d, want 0", licScan.calls)
	}
	if res.ScanMode != ScanModeVulnerabilities || len(res.Vulnerabilities) != 1 || len(res.Licenses) != 0 {
		t.Fatalf("result mode/vulns/licenses = %q/%d/%d, want vulnerabilities/1/0", res.ScanMode, len(res.Vulnerabilities), len(res.Licenses))
	}
}

func TestScanWithOptionsMergesCachedComplementaryModeData(t *testing.T) {
	vulnSrc := &countingVuln{}
	licScan := &countingLic{}
	results := memory.NewScanResultStore()
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, results, nil, nil, nil, nil,
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: "/tmp/ws"}, &fakeDetector{}, staticSBOM{doc: &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT"}}}}}},
		[]ports.DetectionSource{vulnSrc}, nil, licScan, nil,
	)

	first, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeVulnerabilities})
	if err != nil {
		t.Fatalf("vulnerability scan: %v", err)
	}
	if first.ScanMode != ScanModeVulnerabilities || len(first.Vulnerabilities) != 1 || len(first.Licenses) != 0 {
		t.Fatalf("first mode/vulns/licenses = %q/%d/%d, want vulnerabilities/1/0", first.ScanMode, len(first.Vulnerabilities), len(first.Licenses))
	}

	second, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeLicenses})
	if err != nil {
		t.Fatalf("license scan: %v", err)
	}
	if second.ScanMode != ScanModeFull || len(second.Vulnerabilities) != 1 || len(second.Licenses) != 1 {
		t.Fatalf("second mode/vulns/licenses = %q/%d/%d, want full/1/1", second.ScanMode, len(second.Vulnerabilities), len(second.Licenses))
	}

	data, err := svc.LatestResult(context.Background(), "e1")
	if err != nil {
		t.Fatalf("LatestResult: %v", err)
	}
	var latest ScanResult
	if err := json.Unmarshal(data, &latest); err != nil {
		t.Fatalf("decode latest: %v", err)
	}
	if latest.ScanMode != ScanModeFull || len(latest.Vulnerabilities) != 1 || len(latest.Licenses) != 1 {
		t.Fatalf("latest mode/vulns/licenses = %q/%d/%d, want full/1/1", latest.ScanMode, len(latest.Vulnerabilities), len(latest.Licenses))
	}
}

func TestPartialScanEvidenceSealsMergedCachedFindings(t *testing.T) {
	ctx := context.Background()
	evidenceStore := &fakeEvidence{}
	evidenceService, err := evidenceuc.NewService(evidenceStore, nil, &fakeAudit{}, fakeClock{t: time.Unix(100, 0).UTC()}, fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	results := memory.NewScanResultStore()
	vulnSrc := &countingVuln{}
	licScan := staticLic{findings: []ports.LicenseFinding{{License: "GPL-3.0-only", Category: sbom.LicenseCopyleft, Verdict: ports.LicenseDeny, Components: []string{"pkg"}}}}
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, results, nil, nil, evidenceService, fakeIDs{},
		ports.Provenance{}, fakeClock{t: time.Unix(100, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, staticSBOM{doc: &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT"}}}}}},
		[]ports.DetectionSource{vulnSrc}, nil, licScan, nil,
	)
	if _, err := svc.ScanWithOptions(ctx, "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeVulnerabilities}); err != nil {
		t.Fatalf("vulnerability scan: %v", err)
	}
	if _, err := svc.ScanWithOptions(ctx, "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeLicenses}); err != nil {
		t.Fatalf("license scan: %v", err)
	}
	if len(evidenceStore.items) != 2 {
		t.Fatalf("sealed evidence count=%d, want 2", len(evidenceStore.items))
	}
	content := string(evidenceStore.items[1].Content)
	for _, key := range []string{"vuln:CVE-1:pkg:1.0.0", "license:GPL-3.0-only"} {
		if !strings.Contains(content, key) {
			t.Fatalf("merged finding %q absent from evidence: %s", key, content)
		}
	}
}

func TestScanWithOptionsInvalidMode(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{})
	_, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: "secrets"})
	if !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("want ErrValidation, got %v", err)
	}
}

func TestScanOutsideAuthWindowForbidden(t *testing.T) {
	eng := engagementWithScope(t, "myrepo")
	to := time.Unix(1, 0).UTC()
	eng.AuthorizedTo = &to // window closes at t=1s
	repo := &fakeEngRepo{eng: eng}
	acq := &fakeAcquirer{dir: "/tmp/ws"}
	// clock is well after the window (beyond the 2-minute skew tolerance)
	svc := newSvc(repo, fakeClock{t: time.Unix(3600, 0).UTC()}, acq, &fakeAudit{}, &fakeDetector{})

	_, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Value: "myrepo"})
	if !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("want ErrForbidden (outside window), got %v", err)
	}
	if acq.called {
		t.Error("acquirer must not run outside the authorization window")
	}
}

func TestScanEngagementNotFound(t *testing.T) {
	repo := &fakeEngRepo{err: shared.ErrNotFound}
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{}, &fakeAudit{}, &fakeDetector{})

	_, err := svc.Scan(context.Background(), "operator", "missing", ports.AcquireRequest{Value: "x"})
	if !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestMergeCachedScanResultPreservesComplementaryModeData(t *testing.T) {
	previous := ScanResult{
		ScanMode: ScanModeVulnerabilities,
		Vulnerabilities: []vulnerability.Vulnerability{{
			ID:        "CVE-1",
			Component: "pkg",
			Version:   "1.0.0",
			Severity:  shared.SeverityHigh,
		}},
		Findings:         []finding.Finding{{DedupKey: "vuln:CVE-1:pkg:1.0.0"}},
		AnalysisCoverage: []ports.AnalysisCoverage{{Analyzer: "python-semantic-taint-v1", Language: "python", Status: ports.AnalysisCoveragePartial, Gaps: []ports.AnalysisCoverageGap{{Kind: "dynamic_call", Count: 1}}}},
	}
	current := &ScanResult{
		ScanMode: ScanModeLicenses,
		Licenses: []ports.LicenseFinding{{
			License:    "GPL-3.0-only",
			Category:   sbom.LicenseCopyleft,
			Verdict:    ports.LicenseDeny,
			Components: []string{"pkg"},
		}},
		Findings: []finding.Finding{{DedupKey: "license:GPL-3.0-only:pkg"}},
	}

	mergeCachedScanResult(current, previous, ScanOptions{Mode: ScanModeLicenses})

	if current.ScanMode != ScanModeFull {
		t.Fatalf("ScanMode = %q, want %q", current.ScanMode, ScanModeFull)
	}
	if got := len(current.Vulnerabilities); got != 1 {
		t.Fatalf("vulnerabilities = %d, want preserved previous vuln", got)
	}
	if got := len(current.Licenses); got != 1 {
		t.Fatalf("licenses = %d, want current license", got)
	}
	if got := len(current.Findings); got != 2 {
		t.Fatalf("findings = %d, want previous vuln + current license", got)
	}
	if current.Findings[0].DedupKey != "vuln:CVE-1:pkg:1.0.0" || current.Findings[1].DedupKey != "license:GPL-3.0-only:pkg" {
		t.Fatalf("unexpected merged findings: %+v", current.Findings)
	}
	if len(current.AnalysisCoverage) != 1 || current.AnalysisCoverage[0].Status != ports.AnalysisCoveragePartial {
		t.Fatalf("analysis coverage was not preserved: %+v", current.AnalysisCoverage)
	}
}

func TestSemanticCoverageWarningNeverIncludesFailureDetail(t *testing.T) {
	partial := ports.AnalysisCoverage{Analyzer: "python-semantic-taint-v1", Status: ports.AnalysisCoveragePartial, Reason: ports.AnalysisReasonResolutionFailed}
	unavailable := ports.AnalysisCoverage{Analyzer: "python-semantic-taint-v1", Status: ports.AnalysisCoverageUnavailable, Reason: ports.AnalysisReasonExtractionFailed}
	if got := semanticCoverageWarning(partial); got != "python-semantic-taint-v1 coverage is partial; negative findings are not conclusive" {
		t.Fatalf("partial warning = %q", got)
	}
	if got := semanticCoverageWarning(unavailable); got != "python-semantic-taint-v1 is unavailable; no semantic taint coverage was produced" {
		t.Fatalf("unavailable warning = %q", got)
	}
	if got := semanticCoverageWarning(ports.AnalysisCoverage{Analyzer: "python-semantic-taint-v1", Status: ports.AnalysisCoverageNotApplicable}); got != "" {
		t.Fatalf("not-applicable warning = %q", got)
	}
}

func TestMergeCachedScanResultPreservesVulnerabilityProvenanceAndAnnotations(t *testing.T) {
	const vulnKey = "vuln:CVE-1:pkg:1.0.0"
	previous := ScanResult{
		Vulnerabilities:       []vulnerability.Vulnerability{{ID: "CVE-1", Component: "pkg", Version: "1.0.0", Severity: shared.SeverityHigh}},
		Findings:              []finding.Finding{{DedupKey: vulnKey}},
		ToolVersions:          map[string]string{"grype": "old"},
		VulnDBSnapshot:        "osv.dev@T1",
		Manifest:              ports.ScanManifest{VulnDBSnapshot: "osv.dev@T1", GrypeDBVersion: "db-T1"},
		SourceWarnings:        []string{"secret scan incomplete or truncated; secret findings are a lower bound"},
		SuppressedFindings:    []SuppressedFinding{{DedupKey: vulnKey, RuleID: "CVE-1"}},
		ExpiredSuppressions:   []string{"expired-vuln-rule"},
		MalformedSuppressions: []string{"malformed-vuln-rule"},
		NeedsVerification:     []NeedsVerifyFinding{{DedupKey: vulnKey, Reason: "prior triage"}},
		AITriage:              []ports.AICritique{{DedupKey: vulnKey, SuspectedFP: true}},
	}
	current := &ScanResult{
		ScanMode:       ScanModeLicenses,
		Findings:       []finding.Finding{{DedupKey: "license:MIT:pkg"}},
		ToolVersions:   map[string]string{"grype": "new"},
		VulnDBSnapshot: "osv.dev@T2",
		Manifest:       ports.ScanManifest{VulnDBSnapshot: "osv.dev@T2", GrypeDBVersion: "db-T2"},
		AITriage:       []ports.AICritique{{DedupKey: "stale:unmerged"}},
	}

	mergeCachedScanResult(current, previous, ScanOptions{Mode: ScanModeLicenses})

	if current.VulnDBSnapshot != "osv.dev@T1" || current.Manifest.VulnDBSnapshot != "osv.dev@T1" || current.Manifest.GrypeDBVersion != "db-T1" || current.ToolVersions["grype"] != "old" {
		t.Fatalf("retained vulnerability provenance is inconsistent: %+v", current)
	}
	if len(current.SourceWarnings) != 1 || len(current.SuppressedFindings) != 1 || len(current.ExpiredSuppressions) != 1 || len(current.MalformedSuppressions) != 1 || len(current.NeedsVerification) != 1 || len(current.AITriage) != 1 {
		t.Fatalf("retained annotations=%+v", current)
	}
	if current.AITriage[0].DedupKey != vulnKey || current.SuppressedFindings[0].DedupKey != vulnKey || current.NeedsVerification[0].DedupKey != vulnKey {
		t.Fatalf("annotations must only reference merged findings: %+v", current)
	}
}

func TestPartialScanRecomputesMergedCounters(t *testing.T) {
	results := memory.NewScanResultStore()
	vulnSrc := staticVuln{
		{Source: "static", AdvisoryID: "CVE-fixed", Component: "pkg", Version: "1.0.0", Severity: shared.SeverityHigh, FixedVersion: "1.0.1"},
		{Source: "static", AdvisoryID: "CVE-unfixed", Component: "pkg", Version: "1.0.0", Severity: shared.SeverityHigh},
	}
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, results, nil, nil, nil, nil,
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, staticSBOM{doc: &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0"}}}},
		[]ports.DetectionSource{vulnSrc}, nil, fakeLic{}, nil,
	)
	svc.SetIgnoreUnfixed(true)

	first, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeVulnerabilities})
	if err != nil {
		t.Fatalf("vulnerability scan: %v", err)
	}
	if first.UnfixedSuppressed != 1 || first.FindingQuality.RawFindings != 1 {
		t.Fatalf("first derived values=%+v", first)
	}
	second, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeLicenses})
	if err != nil {
		t.Fatalf("license scan: %v", err)
	}
	if second.VulnsBelowThreshold != 0 || second.UnfixedSuppressed != 1 || second.FindingQuality.RawFindings != 1 {
		t.Fatalf("final derived values=%+v", second)
	}
}

func TestMergeCachedScanResultPreservesLicenseDataForVulnMode(t *testing.T) {
	previous := ScanResult{
		ScanMode: ScanModeLicenses,
		Licenses: []ports.LicenseFinding{{License: "MIT", Category: sbom.LicensePermissive, Verdict: ports.LicenseAllow, Components: []string{"pkg"}}},
		Findings: []finding.Finding{{DedupKey: "license:MIT:pkg"}},
	}
	current := &ScanResult{
		ScanMode:        ScanModeVulnerabilities,
		Vulnerabilities: []vulnerability.Vulnerability{{ID: "CVE-2", Component: "pkg", Version: "1.0.0", Severity: shared.SeverityCritical}},
		Findings:        []finding.Finding{{DedupKey: "vuln:CVE-2:pkg:1.0.0"}},
	}

	mergeCachedScanResult(current, previous, ScanOptions{Mode: ScanModeVulnerabilities})

	if current.ScanMode != ScanModeFull {
		t.Fatalf("ScanMode = %q, want %q", current.ScanMode, ScanModeFull)
	}
	if got := len(current.Licenses); got != 1 {
		t.Fatalf("licenses = %d, want preserved previous license", got)
	}
	if got := len(current.Vulnerabilities); got != 1 {
		t.Fatalf("vulnerabilities = %d, want current vuln", got)
	}
	if got := len(current.Findings); got != 2 {
		t.Fatalf("findings = %d, want current vuln + previous license", got)
	}
}

// --- async scan (StartScan) ---

type fakeJobStore struct {
	mu   sync.Mutex
	jobs map[string]ports.ScanJob // by engagement id
}

func newFakeJobStore() *fakeJobStore { return &fakeJobStore{jobs: map[string]ports.ScanJob{}} }

func (f *fakeJobStore) CreateRunning(_ context.Context, j ports.ScanJob) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if current, ok := f.jobs[j.EngagementID]; ok && current.Status == ports.ScanRunning {
		return shared.ErrConflict
	}
	f.jobs[j.EngagementID] = j
	return nil
}

func (f *fakeJobStore) Save(_ context.Context, j ports.ScanJob) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs[j.EngagementID] = j
	return nil
}

func (f *fakeJobStore) LatestForEngagement(_ context.Context, id shared.ID) (ports.ScanJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[id.String()]
	if !ok {
		return ports.ScanJob{}, shared.ErrNotFound
	}
	return j, nil
}

func (f *fakeJobStore) LatestForEngagements(_ context.Context, ids []shared.ID) (map[shared.ID]ports.ScanJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[shared.ID]ports.ScanJob{}
	for _, id := range ids {
		if job, ok := f.jobs[id.String()]; ok {
			out[id] = job
		}
	}
	return out, nil
}

func (f *fakeJobStore) LatestProjectAnalysisForEngagement(ctx context.Context, id shared.ID) (ports.ScanJob, error) {
	jobs, err := f.LatestProjectAnalysisForEngagements(ctx, []shared.ID{id})
	if err != nil {
		return ports.ScanJob{}, err
	}
	job, ok := jobs[id]
	if !ok {
		return ports.ScanJob{}, shared.ErrNotFound
	}
	return job, nil
}

func (f *fakeJobStore) LatestProjectAnalysisForEngagements(_ context.Context, ids []shared.ID) (map[shared.ID]ports.ScanJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[shared.ID]ports.ScanJob{}
	for _, id := range ids {
		if job, ok := f.jobs[id.String()]; ok && job.Purpose != ports.ScanPurposeProjectSource {
			out[id] = job
		}
	}
	return out, nil
}

func (f *fakeJobStore) GetJob(_ context.Context, id string) (ports.ScanJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, j := range f.jobs {
		if j.ID == id {
			return j, nil
		}
	}
	return ports.ScanJob{}, shared.ErrNotFound
}

func (f *fakeJobStore) ListStaleRunning(_ context.Context, olderThan time.Time, _ int) ([]ports.StaleScanJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []ports.StaleScanJob{}
	for _, j := range f.jobs {
		if j.Status == ports.ScanRunning && j.StartedAt.Before(olderThan) {
			out = append(out, ports.StaleScanJob{TenantID: shared.DefaultTenant, Job: j})
		}
	}
	return out, nil
}

type fakeIDs struct{}

func (fakeIDs) NewID() shared.ID { return shared.ID("scan-job-1") }

type sequenceIDs struct{ next int }

func (s *sequenceIDs) NewID() shared.ID {
	s.next++
	return shared.ID(fmt.Sprintf("scan-sequence-%d", s.next))
}
func newAsyncSvc(repo ports.EngagementRepository, clk ports.Clock, acq ports.Acquirer, audit ports.AuditLogger, det ports.LanguageDetector, jobs ports.ScanJobStore, ids ports.IDGenerator) *Service {
	return NewService(repo, nil, nil, nil, jobs, nil, nil, ids, ports.Provenance{}, clk, audit, shared.SeverityHigh, 0, acq, det, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
}

type contextRecorder struct {
	called          bool
	live            bool
	deadline        time.Time
	waitForDeadline bool
	result          *ScanResult
	err             error
	tenant          shared.ID
	tenantOK        bool
}

func (r *contextRecorder) RecordProjectAnalysis(ctx context.Context, _ shared.ID, _ string, _ time.Time, result *ScanResult) error {
	r.called = true
	r.live = ctx.Err() == nil
	r.deadline, _ = ctx.Deadline()
	r.tenant, r.tenantOK = shared.TenantFrom(ctx)
	r.result = result
	if r.waitForDeadline {
		<-ctx.Done()
		return ctx.Err()
	}
	return r.err
}

func TestStartScanRejectsConcurrentRunningJob(t *testing.T) {
	jobs := newFakeJobStore()
	if err := jobs.CreateRunning(context.Background(), ports.ScanJob{ID: "first", EngagementID: "e1", Status: ports.ScanRunning}); err != nil {
		t.Fatal(err)
	}
	if err := jobs.CreateRunning(context.Background(), ports.ScanJob{ID: "second", EngagementID: "e1", Status: ports.ScanRunning}); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("second running job error=%v, want conflict", err)
	}
}

func TestStartScanAsyncCompletes(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	acq := &fakeAcquirer{dir: "/tmp/ws"}
	audit := &fakeAudit{}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, acq, audit, &fakeDetector{}, jobs, fakeIDs{})

	job, err := svc.StartScan(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	if job.Status != ports.ScanRunning {
		t.Errorf("initial status = %q, want running", job.Status)
	}
	// The audit must be recorded synchronously, before the goroutine runs any tool.
	if len(audit.entries) != 1 || audit.entries[0].Action != "sca.scan" {
		t.Errorf("want sca.scan audited before async run, got %+v", audit.entries)
	}

	// Poll LatestJob (concurrently with the running goroutine – run under -race) until terminal.
	var final ports.ScanJob
	for i := 0; i < 400; i++ {
		j, err := svc.LatestJob(context.Background(), "e1")
		if err != nil {
			t.Fatalf("LatestJob: %v", err)
		}
		final = j
		if j.Status != ports.ScanRunning {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if final.Status != ports.ScanSucceeded {
		t.Fatalf("final status = %q (stage %q, err %q), want succeeded", final.Status, final.Stage, final.Error)
	}
	if final.Progress != 100 {
		t.Errorf("final progress = %d, want 100", final.Progress)
	}
	if final.FinishedAt == nil {
		t.Error("FinishedAt must be set on completion")
	}
	assertDebugEvent(t, final.DebugEvents, stageVulns, "fake", ports.ScanDebugSucceeded)
	assertDebugEvent(t, final.DebugEvents, stageLicense, "license-policy", ports.ScanDebugSucceeded)
}

// TestFailStrandedScanJobFinalizes covers the SCA DeadLetterer hook: a dead-lettered scan job
// drives its backing ScanJob to a terminal failed state (parity with recon + agent), instead of
// leaving it stuck `running` with no result. Idempotent / no-op once terminal.
func TestRunScanJobCancellationReturnsRetryableWithoutTerminalState(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, cancelingAcquirer{}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}
	if err := jobs.CreateRunning(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(scaJobPayload{
		Actor: "operator", TenantID: strPtr(shared.DefaultTenant.String()), EngagementID: "e1",
		Now: time.Unix(0, 0).UTC(), Req: ports.AcquireRequest{Kind: "local", Value: "myrepo"}, Options: ScanOptions{Mode: ScanModeFull}, Job: job,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(shared.WithTenant(context.Background(), shared.DefaultTenant))
	cancel()

	err = svc.RunScanJob(ctx, payload)
	if !errors.Is(err, ports.ErrRetryable) {
		t.Fatalf("RunScanJob error = %v, want ErrRetryable", err)
	}
	stored, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != ports.ScanRunning || stored.FinishedAt != nil || stored.Error != "" {
		t.Fatalf("canceled delivery published terminal scan state: %+v", stored)
	}
}

func TestRunScanJobAmbiguousEvidenceAppendCancellationIsIdempotentlyRetryable(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	ctx, cancel := context.WithCancel(shared.WithTenant(context.Background(), shared.DefaultTenant))
	store := &cancelAfterAppendEvidenceStore{fakeEvidence: &fakeEvidence{}, cancel: cancel}
	evidenceService, err := evidenceuc.NewService(store, nil, &fakeAudit{}, fakeClock{t: time.Unix(0, 0).UTC()}, fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(repo, nil, nil, nil, jobs, nil, evidenceService, fakeIDs{}, ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, &fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	svc.SetSASTAnalyzer(staticSASTAnalyzer{findings: []ports.SASTRawFinding{{File: "service.go", Line: 7, RuleID: "weak-hash", CWE: "CWE-327", Severity: shared.SeverityHigh, Title: "Weak hash"}}})
	triager := &changingTelemetryTriager{}
	svc.SetFPTriage(triager)
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}
	if err := jobs.CreateRunning(context.Background(), job); err != nil {
		t.Fatal(err)
	}

	err = svc.runScanJob(ctx, "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull}, job)
	if !errors.Is(err, ports.ErrRetryable) {
		t.Fatalf("ambiguous evidence append error = %v, want ErrRetryable", err)
	}
	stored, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != ports.ScanRunning || stored.FinishedAt != nil {
		t.Fatalf("ambiguous evidence append published terminal scan state: %+v", stored)
	}
	if len(store.items) != 1 || store.items[0].ID != shared.ID(job.ID) {
		t.Fatalf("reserved evidence links = %+v, want one link with job ID", store.items)
	}

	store.cancel = func() {}
	retryCtx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	if err := svc.runScanJob(retryCtx, "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull}, job); err != nil {
		t.Fatalf("redelivery error = %v", err)
	}
	stored, err = jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != ports.ScanSucceeded {
		t.Fatalf("redelivery status = %+v, want succeeded", stored)
	}
	if triager.calls != 2 {
		t.Fatalf("AI triage calls = %d, want telemetry from both deliveries", triager.calls)
	}
	if len(store.items) != 1 {
		t.Fatalf("redelivery appended duplicate evidence: %+v", store.items)
	}
}

func TestRunScanJobTimeoutRemainsTerminal(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, cancelingAcquirer{}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.timeout = 10 * time.Millisecond
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}
	if err := jobs.CreateRunning(context.Background(), job); err != nil {
		t.Fatal(err)
	}

	err := svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull}, job)
	if err != nil {
		t.Fatalf("configured scan timeout returned queue error: %v", err)
	}
	stored, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != ports.ScanFailed || !strings.Contains(stored.Error, context.DeadlineExceeded.Error()) {
		t.Fatalf("configured timeout job = %+v, want terminal deadline failure", stored)
	}
}

func TestProjectRecorderUsesFreshCompletionContext(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	recorder := &contextRecorder{}
	svc.SetProjectAnalysisRecorder(recorder)
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}

	svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: true}, job)

	final, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if !recorder.called || !recorder.live {
		t.Fatalf("recorder called=%v live=%v, want live completion context", recorder.called, recorder.live)
	}
	if final.Status != ports.ScanSucceeded {
		t.Fatalf("status=%q err=%q, want succeeded", final.Status, final.Error)
	}
}

// TestProjectRecorderCompletionContextKeepsTenant pins the tenant onto the project-analysis
// completion context. The recorder reads the engagement through a tenant-scoped (RLS)
// repository, so deriving the completion context from a bare context.Background() drops the
// tenant and fails every Project analysis at the persistence boundary with
// "tenant context is required" — after the whole pipeline has already succeeded.
func TestProjectRecorderCompletionContextKeepsTenant(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	recorder := &contextRecorder{}
	svc.SetProjectAnalysisRecorder(recorder)
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}
	svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: true}, job)
	if !recorder.called {
		t.Fatal("recorder was not called")
	}
	if !recorder.tenantOK {
		t.Fatal("completion context carries no tenant; a tenant-scoped repository read would fail")
	}
	if recorder.tenant != shared.DefaultTenant {
		t.Fatalf("completion context tenant = %q, want %q", recorder.tenant, shared.DefaultTenant)
	}
	final, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != ports.ScanSucceeded {
		t.Fatalf("status=%q err=%q, want succeeded", final.Status, final.Error)
	}
}

func TestProjectRecorderUsesConfiguredCompletionTimeout(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	recorder := &contextRecorder{waitForDeadline: true}
	svc.SetProjectAnalysisRecorder(recorder)
	svc.SetProjectAnalysisCompletionTimeout(20 * time.Millisecond)
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}

	start := time.Now()
	svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: true}, job)
	if !recorder.called || recorder.deadline.Sub(start) > time.Second {
		t.Fatalf("recorder deadline=%s start=%s", recorder.deadline, start)
	}
	final, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil || final.Status != ports.ScanFailed || !strings.Contains(final.Error, context.DeadlineExceeded.Error()) {
		t.Fatalf("job=%+v err=%v", final, err)
	}
}

func TestOrdinaryScanSkipsProjectRecorder(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.SetProjectAnalysisRecorder(&contextRecorder{err: errors.New("snapshot unavailable")})
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}

	svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull}, job)

	final, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != ports.ScanSucceeded {
		t.Fatalf("status=%q err=%q, want succeeded", final.Status, final.Error)
	}
}

func TestProjectRecorderFailureFailsJob(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.SetProjectAnalysisRecorder(&contextRecorder{err: errors.New("snapshot unavailable")})
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Target: "myrepo", Kind: ports.TargetLocal, Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}

	svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: true}, job)

	final, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != ports.ScanFailed || !strings.Contains(final.Error, "snapshot unavailable") {
		t.Fatalf("status=%q err=%q, want snapshot failure", final.Status, final.Error)
	}
	if final.NotificationSnapshot.TargetKey != "" {
		t.Fatalf("failed project-analysis correction retained a completion snapshot: %+v", final.NotificationSnapshot)
	}
}

func TestLineCoverageSurvivesQueuedScanOptions(t *testing.T) {
	options := ScanOptions{Mode: ScanModeFull, LineCoverage: &measure.CoverageReport{Files: []measure.FileCoverage{{File: "a.go", CoveredLines: 1, TotalLines: 2}}, CoveredLines: 1, TotalLines: 2}}
	tenant := shared.DefaultTenant.String()
	payload, err := json.Marshal(scaJobPayload{Actor: "operator", TenantID: &tenant, EngagementID: "e1", Options: options})
	if err != nil {
		t.Fatal(err)
	}
	var decoded scaJobPayload
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Options.LineCoverage == nil || decoded.Options.LineCoverage.Percent() != 50 {
		t.Fatalf("coverage lost in payload: %+v", decoded.Options.LineCoverage)
	}
}

func TestFailStrandedScanJobFinalizes(t *testing.T) {
	jobs := newFakeJobStore()
	svc := newAsyncSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(100, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Status: ports.ScanRunning, Stage: "sbom", Progress: 40}
	if err := jobs.Save(ctx, job); err != nil {
		t.Fatal(err)
	}
	tenant := shared.DefaultTenant.String()
	payload, err := json.Marshal(scaJobPayload{Actor: "operator", TenantID: &tenant, EngagementID: "e1", Job: job})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.FailStrandedScanJob(ctx, payload, errors.New("boom")); err != nil {
		t.Fatalf("FailStrandedScanJob: %v", err)
	}
	got, err := svc.LatestJob(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != ports.ScanFailed {
		t.Fatalf("a stranded scan job must be finalized failed, got %q", got.Status)
	}
	if got.FinishedAt == nil || got.Error == "" {
		t.Errorf("finalized scan must set FinishedAt + Error: %+v", got)
	}
	// Idempotent: a second finalize on the now-terminal job is a clean no-op.
	if err := svc.FailStrandedScanJob(ctx, payload, errors.New("boom2")); err != nil {
		t.Fatalf("second finalize must no-op cleanly, got %v", err)
	}
}

// TestSweepStaleScansReclaims covers the stale-scan sweeper (parity with recon): a scan job
// stranded `running` past staleFor with no live owner is finalized failed.
func TestSweepStaleScansReclaims(t *testing.T) {
	jobs := newFakeJobStore()
	svc := newAsyncSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(10000, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.SetRunLock(memory.NewRunLock())
	ctx := context.Background()
	// now = 10000s; staleFor 5m ⇒ olderThan = 9700s. StartedAt 1000s ⇒ stranded.
	stale := ports.ScanJob{ID: "job-stale", EngagementID: "e1", Status: ports.ScanRunning, Stage: "sbom", StartedAt: time.Unix(1000, 0).UTC()}
	if err := jobs.Save(ctx, stale); err != nil {
		t.Fatal(err)
	}
	n, err := svc.SweepStaleScans(ctx, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected exactly 1 stranded scan reclaimed, got %d", n)
	}
	got, err := svc.LatestJob(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != ports.ScanFailed || got.FinishedAt == nil {
		t.Fatalf("stale scan must be finalized failed, got %q finished=%v", got.Status, got.FinishedAt)
	}
}

// blockingAcquirer parks the pipeline inside Acquire until release is closed, so a test can
// observe the inline scan goroutine while it is unambiguously live.
type blockingAcquirer struct {
	dir     string
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (a *blockingAcquirer) Acquire(_ context.Context, _ ports.AcquireRequest) (*ports.Workspace, error) {
	a.once.Do(func() { close(a.entered) })
	<-a.release
	return &ports.Workspace{Dir: a.dir, Cleanup: func() error { return nil }}, nil
}

// TestStartScanInlineHoldsRunLease pins the liveness signal SweepStaleScans depends on. The
// sweeper reads an acquirable lease as "no live owner", so an inline scan that never takes the
// lease is indistinguishable from one a crash stranded. It must hold the lease while it runs
// and release it when it finishes.
func TestStartScanInlineHoldsRunLease(t *testing.T) {
	acq := &blockingAcquirer{dir: "/tmp/ws", entered: make(chan struct{}), release: make(chan struct{})}
	jobs := newFakeJobStore()
	lock := memory.NewRunLock()
	svc := newAsyncSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, acq, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.SetRunLock(lock)

	job, err := svc.StartScan(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	select {
	case <-acq.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("inline scan never reached the acquirer")
	}

	if _, ok, lerr := lock.TryLock(context.Background(), job.ID); lerr != nil || ok {
		t.Fatalf("lease for a live inline scan must be held, got ok=%v err=%v", ok, lerr)
	}

	close(acq.release)
	var final ports.ScanJob
	for i := 0; i < 400; i++ {
		j, jerr := svc.LatestJob(context.Background(), "e1")
		if jerr != nil {
			t.Fatalf("LatestJob: %v", jerr)
		}
		final = j
		if j.Status != ports.ScanRunning {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if final.Status == ports.ScanRunning {
		t.Fatalf("scan never finished, stage %q", final.Stage)
	}
	// The release runs after runScanJob returns, which is after the job reached a terminal
	// status, so poll rather than assume the goroutine has already unwound.
	var freed bool
	for i := 0; i < 400; i++ {
		release, ok, lerr := lock.TryLock(context.Background(), job.ID)
		if lerr != nil {
			t.Fatalf("TryLock: %v", lerr)
		}
		if ok {
			release()
			freed = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !freed {
		t.Error("lease must be released once the inline scan finishes, or the next scan of this engagement cannot be swept")
	}
}

func TestStartScanOutOfScopeStartsNoJob(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "allowed")}
	acq := &fakeAcquirer{dir: "/tmp/ws"}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, acq, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})

	_, err := svc.StartScan(context.Background(), "operator", "e1", ports.AcquireRequest{Value: "not-allowed"})
	if !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("want ErrForbidden, got %v", err)
	}
	if acq.called {
		t.Error("acquirer must not run for an out-of-scope async scan")
	}
	if _, err := svc.LatestJob(context.Background(), "e1"); !errors.Is(err, shared.ErrNotFound) {
		t.Error("no job should be persisted when the scan is gated out")
	}
}

func TestStartScanUnconfiguredErrors(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	// nil jobs + ids (the CLI wiring): async is unavailable, must not nil-panic.
	svc := newSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{})

	_, err := svc.StartScan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("want ErrValidation (async unavailable), got %v", err)
	}
}

func TestDiffRunsAndExplain(t *testing.T) {
	a := ports.ScanRun{
		ID: "a", FindingKeys: []string{"vuln:CVE-1:x:1", "vuln:CVE-2:y:1"},
		Manifest: ports.ScanManifest{GrypeDBVersion: "schema-5@2026-06-01", VulnDBSnapshot: "osv.dev@2026-06-01T00:00:00Z"},
	}
	b := ports.ScanRun{
		ID: "b", FindingKeys: []string{"vuln:CVE-2:y:1", "vuln:CVE-3:z:1"},
		Manifest: ports.ScanManifest{GrypeDBVersion: "schema-6@2026-06-20", VulnDBSnapshot: "osv.dev@2026-06-20T00:00:00Z"},
	}
	d := diffRuns(a, b)
	if len(d.Added) != 1 || d.Added[0] != "vuln:CVE-3:z:1" {
		t.Errorf("added = %v, want [vuln:CVE-3:z:1]", d.Added)
	}
	if len(d.Removed) != 1 || d.Removed[0] != "vuln:CVE-1:x:1" {
		t.Errorf("removed = %v, want [vuln:CVE-1:x:1]", d.Removed)
	}
	if d.Unchanged != 1 {
		t.Errorf("unchanged = %d, want 1", d.Unchanged)
	}
	joined := ""
	for _, e := range d.Explanation {
		joined += e + "\n"
	}
	if !strings.Contains(joined, "grype-db changed") || !strings.Contains(joined, "OSV.dev is a live source") {
		t.Errorf("explanation missing manifest deltas: %v", d.Explanation)
	}
}

func TestBuildManifestReproScore(t *testing.T) {
	tv := map[string]string{"syft": "1.45.1", "grype": "0.114.0", "kev-catalog": "2026.06.18", "epss-date": "2026-06-20"}
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21"}}}
	m := buildManifest(tv, "osv.dev@2026-06-20T00:00:00Z", "schema-6@2026-06-20", doc)
	// pinned: syft, grype-db, kev-catalog, epss, correlation, sbom = 6; unpinned: osv.dev = 1
	if m.ReproScore != 6*100/7 {
		t.Errorf("repro score = %d, want %d", m.ReproScore, 6*100/7)
	}
	if m.SBOMSHA256 == "" || m.CorrelationVersion != vulnerability.CorrelationVersion {
		t.Errorf("manifest incomplete: %+v", m)
	}
}

// fakeEvidence is a tamperable in-test evidence ledger.
type fakeEvidence struct {
	items []evidence.Evidence
	err   error
}

func (f *fakeEvidence) Append(_ context.Context, items []evidence.Evidence) error {
	if f.err != nil {
		return f.err
	}
	f.items = append(f.items, items...)
	return nil
}
func (f *fakeEvidence) ListByEngagement(_ context.Context, _ shared.ID) ([]evidence.Evidence, error) {
	return f.items, nil
}
func (f *fakeEvidence) Head(_ context.Context, _ shared.ID) (string, error) {
	if len(f.items) == 0 {
		return "", nil
	}
	return f.items[len(f.items)-1].Hash, nil
}
func (f *fakeEvidence) LookupSealedForFinding(_ context.Context, engagementID, findingID shared.ID, kind string) (evidence.Evidence, bool, error) {
	for i := len(f.items) - 1; i >= 0; i-- {
		e := f.items[i]
		if e.EngagementID == engagementID && e.FindingID == findingID && e.Kind == kind {
			return e, true, nil
		}
	}
	return evidence.Evidence{}, false, nil
}

type truncatedSecretScanner struct{}

func (truncatedSecretScanner) Name() string { return "test-secret-scanner" }
func (truncatedSecretScanner) ScanFiles(context.Context, string) (ports.SecretScanReport, error) {
	return ports.SecretScanReport{Truncated: true}, nil
}

func TestSecretScanTruncationWarning(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	svc.SetSecretScanner(truncatedSecretScanner{})
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.SourceWarnings) != 1 || result.SourceWarnings[0] != "secret scan incomplete or truncated; secret findings are a lower bound" {
		t.Fatalf("SourceWarnings=%v", result.SourceWarnings)
	}
}

func TestVulnDBSnapshotHonestWhenOffline(t *testing.T) {
	ts := time.Unix(0, 0).UTC()
	if got := vulnDBSnapshot("", ts); got != "" {
		t.Fatalf("an offline scan (no online source queried) must yield an empty snapshot, got %q", got)
	}
	if got := vulnDBSnapshot("osv.dev", ts); got != "osv.dev@1970-01-01T00:00:00Z" {
		t.Fatalf("online snapshot = %q, want osv.dev@<time>", got)
	}
}

// TestScanOfflineSnapshotDoesNotClaimOSV: a scan whose provenance names no online vuln source (the
// --offline / air-gapped CLI path) must NOT record vuln_db_snapshot="osv.dev@…" — that would assert a
// feed that was never queried.
func TestScanOfflineSnapshotDoesNotClaimOSV(t *testing.T) {
	// newSvc builds the Service with ports.Provenance{} (empty VulnDBSource) = the offline shape.
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	res, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	if res.VulnDBSnapshot != "" {
		t.Fatalf("offline scan must not claim an online vuln feed, got vuln_db_snapshot=%q", res.VulnDBSnapshot)
	}
	if res.Manifest.VulnDBSnapshot != "" {
		t.Fatalf("offline scan manifest must not claim an online vuln feed, got %q", res.Manifest.VulnDBSnapshot)
	}
}

type erroringSBOM struct{}

func (erroringSBOM) Generate(context.Context, string) (*sbom.SBOM, error) {
	return nil, errors.New("syft not installed")
}

type countingSecretScanner struct{ calls int }

func (*countingSecretScanner) Name() string { return "counting-secret-scanner" }
func (c *countingSecretScanner) ScanFiles(context.Context, string) (ports.SecretScanReport, error) {
	c.calls++
	return ports.SecretScanReport{}, nil
}

// TestScanDegradesWhenSBOMGenerationFails: an SBOM producer failure must NOT abort the whole scan — the
// source-only analyzers still run and the scan is marked INCOMPLETE rather than returning a silent clean
// (zero-finding) result.
func TestScanDegradesWhenSBOMGenerationFails(t *testing.T) {
	sec := &countingSecretScanner{}
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, &fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, erroringSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	svc.SetSecretScanner(sec)
	res, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("SBOM-generation failure must degrade, not abort the scan: %v", err)
	}
	if res.Completeness.Confident {
		t.Fatal("a scan without an SBOM must be marked INCOMPLETE (Confident=false)")
	}
	if res.Completeness.Warning == "" {
		t.Fatal("expected an INCOMPLETE completeness warning when SBOM generation fails")
	}
	if sec.calls != 1 {
		t.Fatalf("the source-only secret scanner must still run when SBOM generation fails (calls=%d)", sec.calls)
	}
}

func TestEvidenceFailurePreventsPersistence(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	findings := memory.NewFindingRepository()
	runs := memory.NewScanRunStore()
	results := memory.NewScanResultStore()
	evidenceStore := &fakeEvidence{err: errors.New("evidence unavailable")}
	evidenceService, err := evidenceuc.NewService(evidenceStore, nil, &fakeAudit{}, fakeClock{t: time.Unix(100, 0).UTC()}, fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, findings, nil, results, nil, runs, evidenceService, fakeIDs{}, ports.Provenance{}, fakeClock{t: time.Unix(100, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, &fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	if _, err := svc.Scan(ctx, "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}); err == nil || !strings.Contains(err.Error(), "seal scan evidence") {
		t.Fatalf("Scan error=%v", err)
	}
	if got, _ := findings.ListByEngagement(ctx, "e1"); len(got) != 0 {
		t.Fatalf("findings persisted after seal failure: %+v", got)
	}
	if got, _ := runs.List(ctx, "e1"); len(got) != 0 {
		t.Fatalf("runs persisted after seal failure: %+v", got)
	}
	if _, err := results.LatestResult(ctx, "e1"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("result persisted after seal failure: %v", err)
	}
}

func TestEvidenceSealedAndVerifiable(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	ev := &fakeEvidence{}
	evSvc, err := evidenceuc.NewService(ev, nil, &fakeAudit{}, fakeClock{t: time.Unix(100, 0).UTC()}, fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(repo, nil, nil, nil, nil, nil, evSvc, fakeIDs{}, ports.Provenance{}, fakeClock{t: time.Unix(100, 0).UTC()},
		&fakeAudit{}, shared.SeverityHigh, 0, &fakeAcquirer{dir: "/tmp/ws"}, &fakeDetector{}, fakeSBOM{},
		[]ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)

	for i := 0; i < 2; i++ {
		if _, err := svc.Scan(context.Background(), "op", "e1", ports.AcquireRequest{Value: "myrepo"}); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := svc.VerifyEvidence(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Intact || rep.Verified != 2 {
		t.Fatalf("chain should be intact with 2 links, got intact=%v verified=%d err=%q", rep.Intact, rep.Verified, rep.Error)
	}
	if rep.Items[1].PreviousHash != rep.Items[0].Hash {
		t.Error("second link must chain to the first")
	}
	// Tamper: mutate a stored link's content -> verification must fail.
	ev.items[0].Content = []byte("tampered")
	rep, _ = svc.VerifyEvidence(context.Background(), "e1")
	if rep.Intact {
		t.Error("tampered chain must fail verification")
	}
}

type recordingSecretScanner struct{ roots []string }

func (*recordingSecretScanner) Name() string { return "rec-secret" }
func (r *recordingSecretScanner) ScanFiles(_ context.Context, root string) (ports.SecretScanReport, error) {
	r.roots = append(r.roots, root)
	return ports.SecretScanReport{}, nil
}

type recordingMisconfigScanner struct{ roots []string }

func (*recordingMisconfigScanner) Name() string { return "rec-misconfig" }
func (r *recordingMisconfigScanner) ScanConfigs(_ context.Context, root string) ([]ports.MisconfigRawFinding, error) {
	r.roots = append(r.roots, root)
	return nil, nil
}

func rootsContain(roots []string, want string) bool {
	for _, r := range roots {
		if r == want {
			return true
		}
	}
	return false
}

// An image scan runs the secret and misconfig scanners over the materialized rootfs IN ADDITION to the
// scanned layout, so a credential or misconfig baked into an image layer is caught. A source scan (no
// RootFS) runs each scanner once.
func TestImageRootFSSecretAndMisconfigScan(t *testing.T) {
	newSvc := func(rootfs string, sec *recordingSecretScanner, mis *recordingMisconfigScanner) *Service {
		svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, &fakeAcquirer{dir: t.TempDir(), rootfs: rootfs}, &fakeDetector{}, erroringSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
		svc.SetSecretScanner(sec)
		svc.SetMisconfigScanner(mis)
		return svc
	}

	// Image scan: RootFS distinct from the scanned layout -> each scanner runs over BOTH.
	rootfs := t.TempDir()
	sec, mis := &recordingSecretScanner{}, &recordingMisconfigScanner{}
	if _, err := newSvc(rootfs, sec, mis).Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}); err != nil {
		t.Fatalf("image scan: %v", err)
	}
	if !rootsContain(sec.roots, rootfs) {
		t.Errorf("the secret scanner must scan the image rootfs, roots=%v", sec.roots)
	}
	if !rootsContain(mis.roots, rootfs) {
		t.Errorf("the misconfig scanner must scan the image rootfs, roots=%v", mis.roots)
	}

	// Source scan: no RootFS -> each scanner runs exactly once (only the workspace).
	sec2, mis2 := &recordingSecretScanner{}, &recordingMisconfigScanner{}
	if _, err := newSvc("", sec2, mis2).Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}); err != nil {
		t.Fatalf("source scan: %v", err)
	}
	if len(sec2.roots) != 1 || len(mis2.roots) != 1 {
		t.Errorf("a source scan must run each scanner once, secret=%v misconfig=%v", sec2.roots, mis2.roots)
	}
}

func TestImageOSPackageCatalogFailureFailsScan(t *testing.T) {
	rootfs := t.TempDir()
	acquirer := &fakeAcquirer{dir: t.TempDir(), rootfs: rootfs}
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, acquirer, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	marker := errors.New("incomplete RPM database")
	svc.SetOSPackageCataloger(failedOSPackageCataloger{err: marker})
	svc.SetStrictSources(true)
	if _, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}); !errors.Is(err, marker) {
		t.Fatalf("OS-package inventory failure must fail the scan, got %v", err)
	}
	if acquirer.cleaned != 1 {
		t.Fatalf("workspace cleanup count = %d, want 1", acquirer.cleaned)
	}
}

func TestImageOSPackageCatalogFailureDegradesScanByDefault(t *testing.T) {
	acquirer := &fakeAcquirer{dir: t.TempDir(), rootfs: t.TempDir()}
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, acquirer, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	svc.SetOSPackageCataloger(failedOSPackageCataloger{err: errors.New("incomplete RPM database")})
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("default scan should surface incomplete coverage: %v", err)
	}
	if result.Completeness.Confident || !strings.Contains(strings.Join(result.SourceWarnings, " "), "OS-package cataloging was incomplete") {
		t.Fatalf("catalog failure must be visible and non-confident: completeness=%+v warnings=%v", result.Completeness, result.SourceWarnings)
	}
}

// rootfsAwareSBOM is an owned-producer stub: it returns an empty SBOM for the OCI layout dir (as ownsbom does
// over packed blobs) and the baked-in image manifests for the rootfs dir, recording every ref it was asked to
// scan. producer sets the reported SBOM.Source so the D7.1 owned-producer gate can be exercised for both
// ownsbom (rootfs pass runs) and syft (rootfs pass skipped).
type rootfsAwareSBOM struct {
	rootfs   string
	producer string
	refs     []string
}

func (g *rootfsAwareSBOM) Generate(_ context.Context, ref string) (*sbom.SBOM, error) {
	g.refs = append(g.refs, ref)
	doc := &sbom.SBOM{TargetRef: ref, Source: g.producer}
	if ref == g.rootfs {
		doc.Components = []sbom.Component{
			{Name: "left-pad", Version: "1.0.0", PURL: "pkg:npm/left-pad@1.0.0"},
			{Name: "requests", Version: "2.20.0", PURL: "pkg:pypi/requests@2.20.0"},
		}
		doc.Dependencies = []sbom.Dependency{{Ref: "pkg:npm/app@1.0.0", DependsOn: []string{"pkg:npm/left-pad@1.0.0"}}}
	}
	return doc, nil
}

func hasComponentNamed(comps []sbom.Component, name string) bool {
	for _, c := range comps {
		if c.Name == name {
			return true
		}
	}
	return false
}

// TestImageRootFSOwnedSBOMManifestMerge covers EPIC #860 D7.1: with the OWNED producer and an image rootfs,
// language manifests baked into the image (an empty OCI-layout scan misses them) are cataloged from the rootfs
// and merged. A source scan (no rootfs) never runs the rootfs pass, and the syft producer is not re-scanned
// over the rootfs (syft catalogs the squashed filesystem from the layout natively).
func TestImageRootFSOwnedSBOMManifestMerge(t *testing.T) {
	newSvc := func(gen *rootfsAwareSBOM) *Service {
		return NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, &fakeAcquirer{dir: t.TempDir(), rootfs: gen.rootfs}, &fakeDetector{}, gen, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	}

	// Owned producer + image rootfs: the rootfs manifests are cataloged and merged.
	rootfs := t.TempDir()
	gen := &rootfsAwareSBOM{rootfs: rootfs, producer: "ownsbom"}
	res, err := newSvc(gen).Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("image scan: %v", err)
	}
	if res.SBOM == nil || !hasComponentNamed(res.SBOM.Components, "left-pad") || !hasComponentNamed(res.SBOM.Components, "requests") {
		t.Fatalf("rootfs manifests must be merged into the SBOM, components=%+v", res.SBOM.Components)
	}
	if !rootsContain(gen.refs, rootfs) {
		t.Errorf("the owned producer must be run over the image rootfs, refs=%v", gen.refs)
	}

	// syft producer: the rootfs pass is skipped (syft already catalogs the squashed filesystem).
	syftGen := &rootfsAwareSBOM{rootfs: t.TempDir(), producer: "syft"}
	if _, err := newSvc(syftGen).Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}); err != nil {
		t.Fatalf("syft image scan: %v", err)
	}
	if rootsContain(syftGen.refs, syftGen.rootfs) {
		t.Errorf("syft must NOT be re-scanned over the rootfs, refs=%v", syftGen.refs)
	}
}

// TestMergeDependenciesUnionsEdges: a duplicate Ref unions its DependsOn (no edge lost), a new Ref is appended.
func TestMergeDependenciesUnionsEdges(t *testing.T) {
	base := []sbom.Dependency{{Ref: "a", DependsOn: []string{"x"}}}
	extra := []sbom.Dependency{
		{Ref: "a", DependsOn: []string{"x", "y"}}, // union: a -> {x,y}
		{Ref: "b", DependsOn: []string{"z"}},      // new node appended
	}
	got := mergeDependencies(base, extra)
	if len(got) != 2 {
		t.Fatalf("want 2 nodes, got %d: %+v", len(got), got)
	}
	var a *sbom.Dependency
	for i := range got {
		if got[i].Ref == "a" {
			a = &got[i]
		}
	}
	if a == nil || len(a.DependsOn) != 2 || a.DependsOn[0] != "x" || a.DependsOn[1] != "y" {
		t.Fatalf("node a must union to [x y], got %+v", a)
	}
	// Nil/empty extra is a no-op.
	if out := mergeDependencies(base, nil); len(out) != len(base) {
		t.Fatalf("nil extra must be a no-op")
	}
}

// budgetExpiredSecretScanner fails the way the scan's own SYNAPSE_SCAN_TIMEOUT makes a late stage fail.
type budgetExpiredSecretScanner struct{}

func (budgetExpiredSecretScanner) Name() string { return "budget-expired-secret-scanner" }
func (budgetExpiredSecretScanner) ScanFiles(context.Context, string) (ports.SecretScanReport, error) {
	return ports.SecretScanReport{}, fmt.Errorf("secret scan: %w", context.DeadlineExceeded)
}

// A stage that runs out of the scan's time budget must not discard the scan. Before this, a 1.7 GB
// repository whose secret scan ran past the ten-minute default returned an error and nothing else, throwing
// away the SBOM, the vulnerabilities and the findings that were already computed.
func TestScanBudgetExpiryKeepsTheCompletedWorkAndWarns(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	svc.SetSecretScanner(budgetExpiredSecretScanner{})
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err != nil {
		t.Fatalf("a stage running out of budget must not fail the scan: %v", err)
	}
	found := false
	for _, w := range result.SourceWarnings {
		if strings.Contains(w, "secret scan did not finish within the scan time budget") {
			found = true
			if !strings.Contains(w, "gap in the scan") {
				t.Errorf("the warning must name the absence as a gap in the scan: %q", w)
			}
		}
	}
	if !found {
		t.Fatalf("the skipped stage must be recorded as a source warning, got %v", result.SourceWarnings)
	}
	if result.EngineCoverage.Status != scanrun.CoveragePartial {
		t.Fatalf("engine coverage = %+v, want partial", result.EngineCoverage)
	}
	secret, ok := result.engineOutcome("secrets")
	if !ok || secret.Execution != scanrun.EngineTimedOut || secret.Reason != scanrun.ReasonDeadlineExceeded {
		t.Fatalf("secret outcome = %+v, want timed_out/deadline_exceeded", secret)
	}
}

// cancelledSecretScanner reports the shape a CALLER cancellation produces.
type cancelledSecretScanner struct{}

func (cancelledSecretScanner) Name() string { return "cancelled-secret-scanner" }
func (cancelledSecretScanner) ScanFiles(context.Context, string) (ports.SecretScanReport, error) {
	return ports.SecretScanReport{}, fmt.Errorf("secret scan: %w", context.Canceled)
}

// A caller CANCELLATION still fails the scan: nobody is waiting for a partial answer, and silently returning
// one would report a truncated scan as a scan.
func TestScanCallerCancellationStillFails(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	svc.SetSecretScanner(cancelledSecretScanner{})
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
	if err == nil {
		t.Fatal("a cancelled scan must return an error, not a partial result")
	}
	if result == nil {
		t.Fatal("failed source scan discarded its structured attempt facts")
	}
	secret, ok := result.engineOutcome("secrets")
	if !ok || secret.Execution != scanrun.EngineCancelled || scanrun.ComputeEngineCoverage(result.EngineOutcomes).Status != scanrun.CoveragePartial {
		t.Fatalf("failed secret outcome=%+v coverage=%+v", secret, scanrun.ComputeEngineCoverage(result.EngineOutcomes))
	}
}

func TestEngineOutcomePlanDistinguishesDisabledUnavailableAndTargetCapabilities(t *testing.T) {
	lookup := func(t *testing.T, outcomes []scanrun.EngineOutcome, engine string) scanrun.EngineOutcome {
		t.Helper()
		outcome, ok := (&ScanResult{EngineOutcomes: outcomes}).engineOutcome(engine)
		if !ok {
			t.Fatalf("missing %s outcome", engine)
		}
		return outcome
	}
	svc := &Service{}
	disabled := lookup(t, svc.engineOutcomePlan(ScanOptions{Mode: ScanModeFull}, false, true), "sast")
	if disabled.Required || disabled.Reason != scanrun.ReasonNotSelected {
		t.Fatalf("disabled SAST=%+v", disabled)
	}
	svc.SetSourceEngineSelection(true, false, false)
	unavailable := lookup(t, svc.engineOutcomePlan(ScanOptions{Mode: ScanModeFull}, false, true), "sast")
	if !unavailable.Required || unavailable.Coverage != scanrun.CoverageUnknown || unavailable.Reason != scanrun.ReasonUnavailable {
		t.Fatalf("selected unavailable SAST=%+v", unavailable)
	}
	image := lookup(t, svc.engineOutcomePlan(ScanOptions{Mode: ScanModeFull}, false, false), "sast")
	if image.Required || image.Coverage != scanrun.CoverageNotApplicable {
		t.Fatalf("image SAST=%+v", image)
	}
	licenses := svc.engineOutcomePlan(ScanOptions{Mode: ScanModeLicenses}, false, true)
	for _, engine := range []string{"taint_go", "taint_python", "taint_javascript", "taint_java"} {
		outcome := lookup(t, licenses, engine)
		if outcome.Required || outcome.Coverage != scanrun.CoverageNotApplicable {
			t.Fatalf("license-only %s=%+v", engine, outcome)
		}
	}
	svc.SetSecretScanner(cancelledSecretScanner{})
	svc.SetSecretHistoryEnabled(true)
	history := lookup(t, svc.engineOutcomePlan(ScanOptions{Mode: ScanModeFull}, false, true), "secret_history")
	if !history.Required || history.Coverage != scanrun.CoverageUnknown || history.Reason != scanrun.ReasonUnavailable {
		t.Fatalf("history without scanner capability=%+v", history)
	}
}

// TestProjectAnalysisWithoutRecorderFailsJob (#1559 section 2): a Project analysis whose publication has
// no recorder must not succeed. The production worker ran every dispatched scan without one, so a Project
// scan reported success and published nothing.
func TestProjectAnalysisWithoutRecorderFailsJob(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Target: "myrepo", Kind: ports.TargetLocal, Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}

	svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: true}, job)

	final, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != ports.ScanFailed || !strings.Contains(final.Error, "project analysis publication is not configured") {
		t.Fatalf("status=%q err=%q, want a failed scan naming the missing publication", final.Status, final.Error)
	}
}

func (failingSourceArtifacts) Backend() string { return "local" }

func (*recordingSourceArtifacts) Backend() string { return "local" }

type storedReasonRuns struct {
	ports.ScanRunProvenanceStore
	run scanrun.ScanRun
}

func (s storedReasonRuns) GetScanRun(context.Context, shared.ID, string) (scanrun.ScanRun, error) {
	return s.run, nil
}

func TestStrandedScanReasonFromStoredRun(t *testing.T) {
	sealed := time.Unix(100, 0).UTC()
	license := scanrun.Lane{LaneKey: "license", Producer: "license", SealedAt: &sealed}
	sca := scanrun.Lane{LaneKey: "sca", Producer: "sca", SealedAt: &sealed}
	inventory := sca
	inventory.EngineOutcomes = []scanrun.EngineOutcome{{Engine: "inventory"}, {Engine: "dependency_resolution"}}
	required := []scanrun.EngineOutcome{{Engine: "sca", Required: true}}
	mixed := sca
	mixed.EngineOutcomes = required
	withOutcome := license
	withOutcome.EngineOutcomes = []scanrun.EngineOutcome{{Engine: "license", Required: true}}
	conflictingLicense := license
	conflictingLicense.EngineOutcomes = required
	record := func(lanes ...scanrun.Lane) scanrun.ScanRun {
		return scanrun.ScanRun{
			ID: "job", TenantID: "tenant", EngagementID: "engagement", SealedAt: &sealed,
			Provenance: scanrun.ProvenanceNative, TerminalStatus: scanrun.StatusPartial, Lanes: lanes,
		}
	}
	imported := ports.ScanJob{ID: "job", EngagementID: "engagement", Kind: importedSBOMKind}
	full := imported
	full.EngineOutcomes = required
	repo := imported
	repo.Kind = "repository"
	other := record(license)
	other.ID = "another-job"
	legacy := record(license)
	legacy.Provenance = scanrun.ProvenanceLegacy

	for _, tc := range []struct {
		name string
		job  ports.ScanJob
		run  scanrun.ScanRun
		want string
	}{
		{"license", imported, record(license), strandedScanReasonSealedRun},
		{"license with outcome", imported, record(withOutcome), strandedScanReasonSealedRun},
		{"license with inventory", imported, record(inventory, license), strandedScanReasonSealedRun},
		{"sca", imported, record(sca), strandedScanReasonSealedScanRun},
		{"mixed", imported, record(license, mixed), strandedScanReasonSealedScanRun},
		{"unknown sca outcomes", imported, record(sca, license), strandedScanReasonSealedScanRun},
		{"required sca plan", full, record(license), strandedScanReasonSealedScanRun},
		{"required sca in license lane", imported, record(conflictingLicense), strandedScanReasonSealedScanRun},
		{"missing lanes", imported, record(), strandedScanReasonSealedScanRun},
		{"inventory only", imported, record(inventory), strandedScanReasonSealedScanRun},
		{"duplicate license", imported, record(license, license), strandedScanReasonSealedScanRun},
		{"duplicate inventory", imported, record(license, inventory, inventory), strandedScanReasonSealedScanRun},
		{"unsealed lane", imported, record(scanrun.Lane{LaneKey: "license", Producer: "license"}), strandedScanReasonSealedScanRun},
		{"conflicting key", imported, record(scanrun.Lane{LaneKey: "sca", Producer: "license", SealedAt: &sealed}), strandedScanReasonSealedScanRun},
		{"repository", repo, record(license), strandedScanReasonSealedScanRun},
		{"other job", imported, other, strandedScanReasonDefault},
		{"legacy", imported, legacy, strandedScanReasonDefault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := Service{runProvenance: storedReasonRuns{run: tc.run}}
			if got := svc.strandedScanReason(t.Context(), "tenant", tc.job); got != tc.want {
				t.Errorf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}
