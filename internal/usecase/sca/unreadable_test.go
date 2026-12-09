package sca

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepackage"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type reportingSecrets struct{ report ports.SecretScanReport }

func (reportingSecrets) Name() string { return "reporting-secrets" }
func (s reportingSecrets) ScanFiles(context.Context, string) (ports.SecretScanReport, error) {
	return s.report, nil
}

type reportingMisconfig struct{ report ports.MisconfigScanReport }

func (reportingMisconfig) Name() string { return "reporting-misconfig" }
func (s reportingMisconfig) ScanConfigs(context.Context, string) ([]ports.MisconfigRawFinding, error) {
	return s.report.Findings, nil
}
func (s reportingMisconfig) ScanConfigsReport(context.Context, string) (ports.MisconfigScanReport, error) {
	return s.report, nil
}

// unreadableGap is what an engine reports after a walk that could not read three paths: it names the first
// two (a real report names up to ports.MaxUnreadablePaths) and counts all three.
var unreadableGap = ports.UnreadablePaths{Paths: []string{"k8s/private", "src/private"}, Total: 3}

// An engine that skipped paths it could not read completes with what it read and reports partial coverage
// with the reason secrets has always given (truncated), and a warning that names the paths. The same engine
// with nothing unreadable stays complete and silent. Before #1823 SAST and misconfig reported complete, and
// an unreadable directory failed the inventory outright.
func TestUnreadablePathsMakeEnginePartialAndNameThem(t *testing.T) {
	tests := []struct {
		engine  string
		warning string
		setup   func(*Service, ports.UnreadablePaths)
	}{
		{
			engine:  "sast",
			warning: "static analysis could not read 3 path(s)",
			setup: func(s *Service, gap ports.UnreadablePaths) {
				s.SetSASTAnalyzer(&reportingSAST{report: ports.SASTSourceReport{
					Findings:   []ports.SASTRawFinding{{File: "src/app.py", Line: 3, RuleID: "weak-hash-md5", Title: "MD5", Severity: shared.SeverityHigh}},
					Unreadable: gap, EntryCap: 1_000_000, SourceBudget: 64 << 20,
				}})
			},
		},
		{
			engine:  "secrets",
			warning: "the secret scan could not read 3 path(s)",
			setup: func(s *Service, gap ports.UnreadablePaths) {
				s.SetSecretScanner(reportingSecrets{report: ports.SecretScanReport{Unreadable: gap}})
			},
		},
		{
			engine:  "iac",
			warning: "the infrastructure-as-code scan could not read 3 path(s)",
			setup: func(s *Service, gap ports.UnreadablePaths) {
				s.SetMisconfigScanner(reportingMisconfig{report: ports.MisconfigScanReport{Unreadable: gap}})
			},
		},
		{
			engine:  "code_quality",
			warning: "code-quality analysis could not read 3 path(s)",
			setup: func(s *Service, gap ports.UnreadablePaths) {
				s.SetCodeQuality(&countingCodeQuality{report: codequality.Report{Unreadable: gap}})
			},
		},
	}
	for _, tc := range tests {
		for _, unreadable := range []bool{true, false} {
			name := tc.engine + "/readable"
			gap := ports.UnreadablePaths{}
			if unreadable {
				name, gap = tc.engine+"/unreadable", unreadableGap
			}
			t.Run(name, func(t *testing.T) {
				svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
				tc.setup(svc, gap)
				result, err := svc.ScanWithOptions(context.Background(), "operator", "e1",
					ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true})
				if err != nil {
					t.Fatalf("scan: %v", err)
				}
				outcome, ok := result.engineOutcome(tc.engine)
				if !ok || outcome.Execution != scanrun.EngineCompleted {
					t.Fatalf("%s outcome %+v, want completed", tc.engine, outcome)
				}
				warned := warningContaining(result.SourceWarnings, tc.warning)
				if !unreadable {
					if outcome.Coverage != scanrun.CoverageComplete || warned != "" {
						t.Fatalf("readable tree: %s outcome %+v, warning %q", tc.engine, outcome, warned)
					}
					return
				}
				if outcome.Coverage != scanrun.CoveragePartial || outcome.Reason != scanrun.ReasonTruncated {
					t.Fatalf("%s outcome %+v, want partial (truncated)", tc.engine, outcome)
				}
				if !strings.Contains(warned, "k8s/private, src/private, and 1 more") {
					t.Fatalf("warning must name the unreadable paths and count the rest: %q in %q", warned, result.SourceWarnings)
				}
				if warnings := reportWarningsFor(t, result); !slices.Contains(warnings, warned) {
					t.Fatalf("stored report omitted %q from %q", warned, warnings)
				}
				if result.EngineCoverage.Complete() {
					t.Fatalf("overall coverage %+v must not be complete", result.EngineCoverage)
				}
				if tc.engine == "sast" && len(result.Findings) == 0 {
					t.Fatalf("the finding SAST did read must still be reported")
				}
			})
		}
	}
}

// ReportInsight reloads the stored scan, just as a PDF, HTML or DOCX export does.
func reportWarningsFor(t *testing.T, result *ScanResult) []string {
	t.Helper()
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	svc := Service{results: staticScanResultStore{data: raw}}
	insight, err := svc.ReportInsight(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	return insight.CoverageWarnings
}

// The server records a scan run from the engine outcomes: one engine partial on an unreadable path makes the
// run partial even when nothing else, warnings included, says so. A clean SAST pass leaves it succeeded.
func TestUnreadablePathMakesTheScanRunPartial(t *testing.T) {
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	item, err := engdom.New("initial", "tenant", "Native upload", "", now)
	if err != nil {
		t.Fatal(err)
	}
	request := ports.AcquireRequest{Kind: ports.TargetUpload, Value: sourcepackage.TargetPrefix + strings.Repeat("a", 64)}
	for _, gap := range []ports.UnreadablePaths{{}, unreadableGap} {
		svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: now}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
		svc.SetSASTAnalyzer(&reportingSAST{report: ports.SASTSourceReport{Unreadable: gap, EntryCap: 1_000_000, SourceBudget: 64 << 20}})
		scanned, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		// Keep the engine outcomes and their server-derived plan; clear everything else that could make the run
		// partial on its own, warnings included.
		scanned.Target, scanned.ReproDigest, scanned.SourceWarnings = request.Value, strings.Repeat("b", 64), nil
		scanned.Completeness = ports.Completeness{Confident: true}
		scanned.Manifest.ToolVersions = map[string]string{"scanner": "1"}
		_, status, err := assessmentSCALane(item, "run", now, now.Add(time.Second), request, scanned, "")
		want := scanrun.StatusSucceeded
		if gap.Total > 0 {
			want = scanrun.StatusPartial
		}
		if err != nil || status != want {
			t.Errorf("unreadable=%d: lane status %s (err %v), want %s", gap.Total, status, err, want)
		}
	}
}

// An SBOM producer that skipped an unreadable directory keeps the components it read. The inventory is then
// partial (analysis_incomplete, as for an unreadable image root-filesystem entry), its confidence is cleared, the warning names the paths, and vulnerability matching
// still runs over what was read. Before #1823 the producer failed and SCA did not run at all.
func TestUnreadableInventoryKeepsComponentsAndIsPartial(t *testing.T) {
	doc := &sbom.SBOM{
		Source:     "ownsbom",
		Components: []sbom.Component{{Name: "django", Version: "2.2.0", PURL: "pkg:pypi/django@2.2.0"}},
		Unreadable: unreadableGap.Paths, UnreadableTotal: unreadableGap.Total,
	}
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{},
		fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, &fakeAcquirer{dir: t.TempDir()}, &fakeDetector{},
		staticSBOM{doc: doc}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	inventory, _ := result.engineOutcome("inventory")
	if inventory.Execution != scanrun.EngineCompleted || inventory.Coverage != scanrun.CoveragePartial || inventory.Reason != scanrun.ReasonAnalysisIncomplete {
		t.Fatalf("inventory outcome %+v, want completed partial (analysis_incomplete)", inventory)
	}
	if detection, _ := result.engineOutcome("sca"); detection.Execution != scanrun.EngineCompleted {
		t.Fatalf("sca outcome %+v: matching must run over the components that were read", detection)
	}
	if result.SBOM == nil || len(result.SBOM.Components) != 1 || result.SBOM.Components[0].Name != "django" {
		t.Fatalf("the readable component must be kept: %+v", result.SBOM)
	}
	if result.Completeness.Confident || !strings.Contains(result.Completeness.Warning, unreadableInventoryNote) || strings.Contains(result.Completeness.Warning, "k8s/private") {
		t.Fatalf("inventory summary must state the gap, keeping paths in structured warnings: %+v", result.Completeness)
	}
	warned := warningContaining(result.SourceWarnings, "the dependency inventory could not read 3 path(s)")
	if !strings.Contains(warned, "k8s/private, src/private, and 1 more") {
		t.Fatalf("inventory warning must name the paths: %q", result.SourceWarnings)
	}
	if result.EngineCoverage.Complete() {
		t.Fatalf("overall coverage %+v must not be complete", result.EngineCoverage)
	}
	if warnings := reportWarningsFor(t, result); !slices.Contains(warnings, warned) {
		t.Fatalf("stored report omitted %q from %q", warned, warnings)
	}
}

// A generation that skipped an unreadable path is a lower bound and is never written to the SBOM cache, even
// when the producer called the tree cacheable a moment earlier.
func TestUnreadableInventoryIsNeverCached(t *testing.T) {
	cache := newRecordingCache()
	gen := &unreadableIdentifiedGenerator{}
	if _, _, err := identityService(gen, cache).loadOrGenerateSBOM(context.Background(), "/ws"); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(cache.storeKey) != 0 {
		t.Fatalf("a partial inventory was cached under %q", cache.storeKey)
	}
}

// rootfsGap answers the workspace pass cleanly and reports an unreadable opt/blocked on the image root
// filesystem pass, which each engine runs as a second pass over ws.RootFS.
type rootfsGap struct{ rootfs string }

var rootfsUnreadable = ports.UnreadablePaths{Paths: []string{"opt/blocked"}, Total: 1}

func (g rootfsGap) gap(path string) ports.UnreadablePaths {
	if path == g.rootfs {
		return rootfsUnreadable
	}
	return ports.UnreadablePaths{}
}

func (g rootfsGap) Generate(_ context.Context, path string) (*sbom.SBOM, error) {
	u := g.gap(path)
	return &sbom.SBOM{Source: "ownsbom", Unreadable: u.Paths, UnreadableTotal: u.Total}, nil
}

type rootfsGapSecrets struct{ rootfsGap }

func (rootfsGapSecrets) Name() string { return "rootfs-gap-secrets" }
func (s rootfsGapSecrets) ScanFiles(_ context.Context, path string) (ports.SecretScanReport, error) {
	return ports.SecretScanReport{Unreadable: s.gap(path)}, nil
}

type rootfsGapMisconfig struct{ rootfsGap }

func (rootfsGapMisconfig) Name() string { return "rootfs-gap-misconfig" }
func (s rootfsGapMisconfig) ScanConfigs(ctx context.Context, path string) ([]ports.MisconfigRawFinding, error) {
	report, err := s.ScanConfigsReport(ctx, path)
	return report.Findings, err
}
func (s rootfsGapMisconfig) ScanConfigsReport(_ context.Context, path string) (ports.MisconfigScanReport, error) {
	return ports.MisconfigScanReport{Unreadable: s.gap(path)}, nil
}

// The image root filesystem is a second pass for the inventory, secrets and IaC. A path that pass could not
// read makes the engine partial and is named, even though the workspace pass over the image layout was clean.
func TestUnreadableImageFilesystemPassIsPartialAndNamed(t *testing.T) {
	rootfs := t.TempDir()
	gap := rootfsGap{rootfs: rootfs}
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{},
		fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: t.TempDir(), rootfs: rootfs, image: &sbom.ImageInfo{}}, &fakeDetector{},
		gap, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	svc.SetSecretScanner(rootfsGapSecrets{gap})
	svc.SetMisconfigScanner(rootfsGapMisconfig{gap})
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for engine, warning := range map[string]string{
		"inventory": "the image-filesystem dependency inventory could not read 1 path(s)",
		"secrets":   "the image-filesystem secret scan could not read 1 path(s)",
		"iac":       "the image-filesystem infrastructure-as-code scan could not read 1 path(s)",
	} {
		if outcome, _ := result.engineOutcome(engine); outcome.Coverage != scanrun.CoveragePartial {
			t.Errorf("%s outcome %+v, want partial", engine, outcome)
		}
		if w := warningContaining(reportWarningsFor(t, result), warning); !strings.Contains(w, "opt/blocked") {
			t.Errorf("stored report omitted %s coverage: %q", engine, w)
		}
		if w := warningContaining(result.SourceWarnings, warning); !strings.Contains(w, "opt/blocked") {
			t.Errorf("no warning %q naming opt/blocked in %q", warning, result.SourceWarnings)
		}
	}
}

type unreadableIdentifiedGenerator struct{}

func (unreadableIdentifiedGenerator) SBOMProducerIdentity(context.Context, string) (string, bool, error) {
	return "ownsbom/test", true, nil
}

func (unreadableIdentifiedGenerator) Generate(context.Context, string) (*sbom.SBOM, error) {
	return &sbom.SBOM{Source: "ownsbom", Unreadable: []string{"dist/locked"}, UnreadableTotal: 1}, nil
}

func warningContaining(warnings []string, part string) string {
	for _, w := range warnings {
		if strings.Contains(w, part) {
			return w
		}
	}
	return ""
}

func TestUnreadableDiagnosticsExcludePrivatePathsAndCredentials(t *testing.T) {
	const token = "private-test-value"
	var result ScanResult
	result.noteUnreadable("secrets", ports.UnreadablePaths{Total: 6, Paths: []string{
		"/internal/workspace", `C:\host\temp`, "../outside", "src/token=" + token, "src/blocked.py", "dir/a,b",
	}})
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{string(data), strings.Join(reportWarningsFor(t, &result), " ")} {
		for _, private := range []string{"internal/workspace", "host", "outside", token} {
			if strings.Contains(s, private) {
				t.Fatalf("private data %q in result", private)
			}
		}
		if !strings.Contains(s, "src/blocked.py") || !strings.Contains(s, "dir/a,b") {
			t.Fatalf("safe relative paths missing in %q", s)
		}
	}
}

func TestLegacyCodeQualityPathsReachExportsOnce(t *testing.T) {
	var result ScanResult
	if err := json.Unmarshal([]byte(`{"code_quality":{"truncated":true,"unreadable":{"total":1,"paths":["src/deferred.py"]}},"source_warnings":["private-tool-detail"]}`), &result); err != nil {
		t.Fatal(err)
	}
	if got := reportWarningsFor(t, &result); len(got) != 1 || !strings.Contains(got[0], "src/deferred.py") || strings.Contains(got[0], "private-tool-detail") {
		t.Fatalf("historical warnings %q", got)
	}
	result.noteUnreadable("code_quality", ports.UnreadablePaths{Paths: []string{"src/current.py"}, Total: 1})
	if got := reportWarningsFor(t, &result); len(got) != 1 || !strings.Contains(got[0], "src/current.py") || strings.Contains(got[0], "src/deferred.py") {
		t.Fatalf("current warnings %q", got)
	}
}

func TestUnreadablePathRepresentationSurvivesPersistence(t *testing.T) {
	const credential = "synthetic-sensitive-value"
	raw := []string{`"team"`, "src/" + strings.Repeat("x", 240) + ",\nmore-and-more-and-still-more.txt", "src/a,\n" + strings.Repeat("é", 200), "q/" + strings.Repeat("\x01", 200), `ops/token="synthetic-sensitive-value with spaces"/f`}
	var gap ports.UnreadablePaths
	for _, p := range raw {
		gap.Add(p)
	}
	var result ScanResult
	result.noteUnreadable("secrets", gap)
	if !slices.Equal(result.UnreadableCoverage[0].Paths, gap.Paths) {
		t.Fatalf("admission changed %q to %q", gap.Paths, result.UnreadableCoverage[0].Paths)
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), credential) {
		t.Fatal("credential in stored result")
	}
	report := reportWarningsFor(t, &result)
	if !slices.Equal(report, result.SourceWarnings) || len(report) != 1 || strings.Contains(report[0], credential) {
		t.Fatalf("different CLI and export warnings: %q / %q", result.SourceWarnings, report)
	}
	if gap.Paths[0] != `"\"team\""` {
		t.Fatalf("literal quotes lost: %q", gap.Paths[0])
	}
	for _, path := range gap.Paths[1:4] {
		if len(path) > 259 || !strings.HasSuffix(path, `..."`) {
			t.Fatalf("invalid bounded quoted path: %q (%d bytes)", path, len(path))
		}
		if _, err := strconv.Unquote(path); err != nil {
			t.Fatalf("invalid display name: %q", path)
		}
	}
	// Also normalize historical values directly at the report boundary.
	result.UnreadableCoverage[0].Paths = []string{`ops/token='synthetic-sensitive-value with spaces'/f`}
	if strings.Contains(strings.Join(reportWarningsFor(t, &result), ""), credential) {
		t.Fatal("historical credential in report")
	}
}

func TestLicensesRescanRegeneratesRetainedUnreadableWarnings(t *testing.T) {
	ctx := context.Background()
	previous := ScanResult{Findings: []finding.Finding{{ID: "retained", DedupKey: "sast:retained", Kind: finding.KindSAST}},
		UnreadableCoverage: []UnreadableCoverage{
			{Pass: "secrets", UnreadablePaths: ports.UnreadablePaths{Total: 5, Paths: []string{"src/secret-input.py", `{"outer":{"token":"private sample"}}`, "/private/cache-root", "config/snapshot?token=retained-private-value", "etc/--auth=retained-private-value"}}},
			{Pass: "inventory", UnreadablePaths: ports.UnreadablePaths{Total: 1, Paths: []string{"obsolete-inventory-path"}}},
			{Pass: "image_inventory", UnreadablePaths: ports.UnreadablePaths{Total: 1, Paths: []string{"image/etc/manifest"}}},
			{Pass: "unknown-pass", UnreadablePaths: ports.UnreadablePaths{Total: 1, Paths: []string{"unknown-private-name"}}},
		},
		CodeQuality: &codequality.Report{Truncated: true, Unreadable: ports.UnreadablePaths{Total: 2, Paths: []string{"src/quality-input.go", `configs/{"api_key":"private sample"}/f`}}},
		SourceWarnings: []string{
			"the secret scan could not read 3 path(s) below the scan root, so files there were not searched for secrets: stale-raw-name. Make them readable to the user running the scan",
			"code-quality analysis could not read 2 path(s) below the scan root, so files there were not analyzed and code-quality findings are a lower bound: obsolete-raw-name. Make them readable to the user running the scan",
			"static analysis could not read 1 path(s) below the scan root, so files there were not scanned and SAST findings are a lower bound: unproven-path. Make them readable to the user running the scan",
			"secret scan incomplete or truncated; secret findings are a lower bound",
			"other producer diagnostic",
		},
	}
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	svc.results = memory.NewScanResultStore()
	data, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.results.SaveResult(ctx, "e1", data); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		result, err := svc.ScanWithOptions(ctx, "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: ScanModeLicenses})
		if err != nil {
			t.Fatal(err)
		}
		if !result.IncludesPreviousResults || !slices.ContainsFunc(result.Findings, func(f finding.Finding) bool { return f.ID == "retained" }) {
			t.Fatal("cached finding was lost")
		}
		stored, err := svc.LatestResult(ctx, "e1")
		if err != nil {
			t.Fatal(err)
		}
		insight, err := svc.ReportInsight(ctx, "e1")
		if err != nil {
			t.Fatal(err)
		}
		for _, output := range []string{string(stored), strings.Join(result.SourceWarnings, "\n"), strings.Join(insight.CoverageWarnings, "\n")} {
			for _, private := range []string{"retained-private-value", "obsolete-inventory-path", "stale-raw-name", "obsolete-raw-name", "unproven-path", "unknown-private-name", "private sample", "/private/cache-root"} {
				if strings.Contains(output, private) {
					t.Fatalf("rescan %d retained private field %q", i, private)
				}
			}
			for _, relative := range []string{"src/secret-input.py", "src/quality-input.go", "image/etc/manifest"} {
				if !strings.Contains(output, relative) {
					t.Fatalf("rescan %d lost %q", i, relative)
				}
			}
		}
		for _, warning := range []string{"the secret scan could not read 5 path(s)", "code-quality analysis could not read 2 path(s)", "secret scan incomplete or truncated", "other producer diagnostic"} {
			if n := strings.Count(strings.Join(result.SourceWarnings, "\n"), warning); n != 1 {
				t.Fatalf("rescan %d: %q occurs %d times", i, warning, n)
			}
		}
	}

	// Selecting code quality refreshes only that pass. A later image inventory also replaces
	// its previously retained gap, independently of the workspace inventory.
	svc.SetCodeQuality(&countingCodeQuality{})
	req := ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}
	result, err := svc.ScanWithOptions(ctx, "operator", "e1", req, ScanOptions{Mode: ScanModeLicenses, CodeQuality: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasUnreadablePass(result.UnreadableCoverage, "code_quality") || !hasUnreadablePass(result.UnreadableCoverage, "image_inventory") {
		t.Fatalf("after code quality ran: %+v", result.UnreadableCoverage)
	}
	svc.acquirer = &fakeAcquirer{dir: t.TempDir(), rootfs: t.TempDir(), image: &sbom.ImageInfo{}}
	svc.sbomGen = rootfsGap{}
	result, err = svc.ScanWithOptions(ctx, "operator", "e1", req, ScanOptions{Mode: ScanModeLicenses})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.UnreadableCoverage) != 1 || result.UnreadableCoverage[0].Pass != "secrets" {
		t.Fatalf("after image inventory ran: %+v", result.UnreadableCoverage)
	}
}

func TestReportRebuildsHistoricalInventoryNoteWithoutExposingPath(t *testing.T) {
	// Older scans copied the rendered path list into their summary as well as their warning list.
	old := UnreadableCoverage{Pass: "inventory", UnreadablePaths: ports.UnreadablePaths{
		Total: 1, Paths: []string{"config/token=[redacted] private tail; still private"},
	}}
	result := ScanResult{
		Completeness:   ports.Completeness{Warning: "Some packages unresolved; " + old.warning()},
		SourceWarnings: []string{old.warning()}, UnreadableCoverage: []UnreadableCoverage{old},
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	svc := Service{results: staticScanResultStore{data: raw}}
	insight, err := svc.ReportInsight(t.Context(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(insight.CompletenessNote, "private") || insight.CompletenessNote != unreadableInventoryNote ||
		len(insight.CoverageWarnings) != 1 || !strings.Contains(insight.CoverageWarnings[0], "(path withheld)") {
		t.Fatalf("note=%q warnings=%q", insight.CompletenessNote, insight.CoverageWarnings)
	}
}
