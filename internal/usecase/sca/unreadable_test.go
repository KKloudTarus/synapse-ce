package sca

import (
	"context"
	"strings"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepackage"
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
	if result.Completeness.Confident {
		t.Fatalf("an inventory that missed paths must not be confident: %+v", result.Completeness)
	}
	warned := warningContaining(result.SourceWarnings, "the dependency inventory could not read 3 path(s)")
	if !strings.Contains(warned, "k8s/private, src/private, and 1 more") {
		t.Fatalf("inventory warning must name the paths: %q", result.SourceWarnings)
	}
	if result.EngineCoverage.Complete() {
		t.Fatalf("overall coverage %+v must not be complete", result.EngineCoverage)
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
