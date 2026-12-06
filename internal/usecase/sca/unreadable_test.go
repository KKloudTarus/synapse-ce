package sca

import (
	"context"
	"strings"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepackage"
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

func warningContaining(warnings []string, part string) string {
	for _, w := range warnings {
		if strings.Contains(w, part) {
			return w
		}
	}
	return ""
}
