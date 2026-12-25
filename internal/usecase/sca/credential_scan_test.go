package sca

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestCredentialScanNamesFilesWhoseHitsAreNotReported(t *testing.T) {
	raws := []ports.SecretRawFinding{
		{RuleID: "aws-access-key-id", File: "docker-compose.yml", Line: 6, Severity: shared.SeverityHigh},
		{RuleID: "aws-access-key-id", File: "deploy/examples/pod.yaml", Line: 6, Severity: shared.SeverityHigh},
		{RuleID: "generic-secret", File: "config/app.yaml", Line: 2, Severity: shared.SeverityLow},
		{RuleID: "generic-secret", File: "config/app.yaml", Line: 9, Severity: shared.SeverityLow},
	}
	if got := buildSecretFindings("eng", raws, time.Now(), shared.SeverityMedium, false); len(got) != 0 {
		t.Fatalf("findings=%d, want every hit filtered", len(got))
	}
	scan := &CredentialScan{Files: []string{}}
	// A complete scan without a hit differs from no scan.
	if got, err := json.Marshal(scan); err != nil || string(got) != `{"files":[]}` {
		t.Fatalf("empty credential scan=%s err=%v", got, err)
	}
	scan.add(secretFiles(raws)...)
	scan.add(credentialConfigurationFiles([]ports.MisconfigRawFinding{
		{RuleID: "kubernetes-secret-in-env", File: "k8s/env.yaml"}, {RuleID: "kubernetes-privileged", File: "k8s/pod.yaml"},
	})...)
	scan.add(credentialSASTFiles([]ports.SASTRawFinding{{CWE: "CWE-798", File: "app.properties"}, {CWE: "CWE-489", File: "debug.properties"}})...)
	scan.add(credentialQualityFiles([]finding.Finding{
		{CWE: "CWE-259", SourceLocation: &finding.SourceLocation{File: "web.xml", StartLine: 1, EndLine: 1}}, {CWE: "CWE-259"},
		{CWE: "CWE-1104", SourceLocation: &finding.SourceLocation{File: "pom.xml", StartLine: 1, EndLine: 1}},
	})...)
	if want := []string{"app.properties", "config/app.yaml", "deploy/examples/pod.yaml", "docker-compose.yml", "k8s/env.yaml", "web.xml"}; !slices.Equal(scan.Files, want) {
		t.Fatalf("files=%v, want %v", scan.Files, want)
	}
	var incomplete *CredentialScan
	incomplete.add("k8s/env.yaml")
	if incomplete != nil {
		t.Fatal("an incomplete scan became a credential scan")
	}
}

type reportSecretScanner struct {
	report ports.SecretScanReport
	err    error
}

func (reportSecretScanner) Name() string { return "report-secret-scanner" }
func (s reportSecretScanner) ScanFiles(context.Context, string) (ports.SecretScanReport, error) {
	return s.report, s.err
}

func TestScanRecordsCredentialFilesOnlyAfterACompleteSecretScan(t *testing.T) {
	hit := []ports.SecretRawFinding{{RuleID: "aws-access-key-id", Title: "AWS key", File: "docker-compose.yml", Line: 6, Severity: shared.SeverityHigh}}
	unreadable := ports.SecretScanReport{Findings: hit}
	unreadable.Unreadable.Add("private")
	for name, tc := range map[string]struct {
		scanner  ports.SecretScanner
		recorded bool
	}{
		"complete":   {reportSecretScanner{report: ports.SecretScanReport{Findings: hit}}, true},
		"truncated":  {reportSecretScanner{report: ports.SecretScanReport{Findings: hit, Truncated: true}}, false},
		"unreadable": {reportSecretScanner{report: unreadable}, false},
		"timed out":  {&deadlineUnsupportedHistorySecretScanner{}, false},
		"not run":    {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
			if tc.scanner != nil {
				svc.SetSecretScanner(tc.scanner)
			}
			svc.timeout = scanBudgetForDeadlineTests
			result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
			if err != nil {
				t.Fatal(err)
			}
			if got := result.CredentialScan; (got != nil) != tc.recorded || got != nil && !slices.Equal(got.Files, []string{"docker-compose.yml"}) {
				t.Fatalf("credential scan=%+v, want recorded=%t", got, tc.recorded)
			}
		})
	}
}

func TestScanRecordsNoCredentialFilesForAnImage(t *testing.T) {
	image := &fakeAcquirer{dir: t.TempDir(), rootfs: t.TempDir(), image: &sbom.ImageInfo{Reference: "registry.example/app:1"}}
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, image, &fakeAudit{}, &fakeDetector{})
	svc.SetSecretScanner(reportSecretScanner{})
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	if result.CredentialScan != nil {
		t.Fatalf("credential scan of an image=%+v, want none", result.CredentialScan)
	}
}

var credentialQualityReport = codequality.Report{Findings: []finding.Finding{{
	ID: "q", DedupKey: "quality:q:web.xml:1", Kind: finding.KindQuality, Severity: shared.SeverityLow, Status: finding.StatusOpen,
	CWE: "CWE-259", SourceLocation: &finding.SourceLocation{File: "web.xml", StartLine: 1, EndLine: 1},
}}}

type credentialConfigScanner struct{}

func (credentialConfigScanner) Name() string { return "credential-config-scanner" }
func (credentialConfigScanner) ScanConfigs(context.Context, string) ([]ports.MisconfigRawFinding, error) {
	return []ports.MisconfigRawFinding{{RuleID: "kubernetes-secret-in-manifest", Title: "Secret", File: "k8s/secret.yaml", Line: 5, Severity: shared.SeverityLow}}, nil
}

func TestScanRecordsTheCredentialHitsOfEachDetector(t *testing.T) {
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	svc.SetSecretScanner(reportSecretScanner{})
	svc.SetMisconfigScanner(credentialConfigScanner{})
	svc.SetSASTAnalyzer(staticSASTAnalyzer{findings: []ports.SASTRawFinding{{RuleID: "hardcoded", File: "app.properties", Line: 2, CWE: "CWE-798", Severity: shared.SeverityLow}}})
	svc.SetCodeQuality(&countingCodeQuality{report: credentialQualityReport})
	svc.minSeverity = shared.SeverityHigh
	result, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range result.Findings {
		if item.Kind == finding.KindMisconfig || item.Kind == finding.KindSAST {
			t.Errorf("%s passed the severity floor", item.DedupKey)
		}
	}
	if result.CredentialScan == nil || !slices.Equal(result.CredentialScan.Files, []string{"app.properties", "k8s/secret.yaml", "web.xml"}) {
		t.Fatalf("credential scan=%+v", result.CredentialScan)
	}
}
