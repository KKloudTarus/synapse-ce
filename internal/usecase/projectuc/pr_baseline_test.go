package projectuc

import (
	"context"
	"fmt"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestBaselineBranchForRecording(t *testing.T) {
	cases := []struct {
		name            string
		recordingBranch string
		ci              *projectanalysis.CIContext
		want            string
	}{
		{"no ci", "feature/x", nil, "feature/x"},
		{"non-pr ci", "main", &projectanalysis.CIContext{Branch: "main"}, "main"},
		{"pr uses target branch", "feature/x", &projectanalysis.CIContext{Branch: "feature/x", PullRequest: "42", TargetBranch: "main"}, "main"},
		{"pr target trimmed", "feature/x", &projectanalysis.CIContext{PullRequest: "42", TargetBranch: "  develop "}, "develop"},
		// A PR number without a target branch cannot re-base: keep the recording branch.
		{"pr without target", "feature/x", &projectanalysis.CIContext{PullRequest: "42"}, "feature/x"},
		// A target branch without a PR number is not a PR analysis: keep the recording branch.
		{"target without pr", "feature/x", &projectanalysis.CIContext{TargetBranch: "main"}, "feature/x"},
	}
	for _, c := range cases {
		if got := baselineBranchForRecording(c.recordingBranch, c.ci); got != c.want {
			t.Errorf("%s: baselineBranchForRecording(%q, %+v) = %q, want %q", c.name, c.recordingBranch, c.ci, got, c.want)
		}
	}
}

func prQualityFinding(dedupKey string) finding.Finding {
	return finding.Finding{DedupKey: dedupKey, RuleKey: "code-smell", Kind: finding.KindQuality, Severity: shared.SeverityMedium, Status: finding.StatusOpen}
}

func prQualityResult(commit string, dedupKeys ...string) *scauc.ScanResult {
	findings := make([]finding.Finding, 0, len(dedupKeys))
	for _, k := range dedupKeys {
		findings = append(findings, prQualityFinding(k))
	}
	return &scauc.ScanResult{
		Target: "/repo", SourceCommit: commit,
		CodeQuality: &codequality.Report{
			Inventory: measure.Inventory{Files: []measure.FileInventory{{Path: "src/a.go", Language: "go", CodeLines: 100}}},
			Findings:  findings,
		},
	}
}

// Until the target branch has an analysis, the lines the pull request changed are the only evidence of what it
// adds. The whole result is recorded either way.
func TestPullRequestWithoutATargetAnalysisCountsOnlyItsOwnFindingsAsNew(t *testing.T) {
	pr := projectanalysis.CIContext{Branch: "feature/x", PullRequest: "42", TargetBranch: "main"}
	changes := []projectanalysis.FileChange{{Status: projectanalysis.FileStatusModified, NewPath: "src/a.go", Added: []projectanalysis.LineRange{{Start: 5, End: 6}}}}
	for name, tc := range map[string]struct {
		ci            projectanalysis.CIContext
		changes       []projectanalysis.FileChange
		mainHasA      bool
		new, hotspots int
	}{
		"changed lines":               {ci: pr, changes: changes, new: 2, hotspots: 1},
		"changed lines not known":     {ci: pr, new: 4, hotspots: 2},
		"target branch analyzed":      {ci: pr, changes: changes, mainHasA: true, new: 3, hotspots: 2},
		"branch without pull request": {ci: projectanalysis.CIContext{Branch: "feature/x"}, changes: changes, new: 4, hotspots: 2},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			svc, analyses, _, _ := newImportService(t)
			svc.SetIssueStore(analyses)
			svc.SetRuleCatalog(projectRuleCatalog{rules: map[rule.Key]rule.Rule{"hot": {Key: "hot", Type: rule.TypeSecurityHotspot}}})
			if tc.mainHasA {
				base := prQualityResult("0123456789abcdef0123456789abcdef0123aaaa", "quality:code-smell:src/a.go:1")
				if _, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", CI: projectanalysis.CIContext{Branch: "main"}, Result: base}); err != nil {
					t.Fatal(err)
				}
			}
			result := prQualityResult("0123456789abcdef0123456789abcdef0123bbbb", "quality:code-smell:src/a.go:1", "quality:code-smell:src/a.go:5", "quality:code-smell:src/b.go:5")
			result.FileChanges = tc.changes
			result.Findings = append(result.Findings, finding.Finding{DedupKey: "vuln:CVE-2024-1:lodash:4.17.15", Kind: finding.KindSCA, Severity: shared.SeverityHigh, Status: finding.StatusOpen})
			for _, line := range []int{2, 6} {
				result.Findings = append(result.Findings, finding.Finding{DedupKey: fmt.Sprintf("sast:hot:src/a.go:%d", line), RuleKey: "hot", Kind: finding.KindSAST, Severity: shared.SeverityHigh, Status: finding.StatusOpen,
					SourceLocation: &finding.SourceLocation{File: "src/a.go", StartLine: line, EndLine: line}})
			}
			analysis, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", CI: tc.ci, Result: result})
			if err != nil {
				t.Fatal(err)
			}
			if analysis.Issues.Total != 4 || analysis.NewCode.Counts.Total != tc.new || analysis.NewHotspots.Total != tc.hotspots {
				t.Fatalf("issues=%d new=%d new hotspots=%d, want 4, %d and %d", analysis.Issues.Total, analysis.NewCode.Counts.Total, analysis.NewHotspots.Total, tc.new, tc.hotspots)
			}
			marked := 0
			for _, a := range analysis.Annotations {
				if a.New {
					marked++
				}
			}
			page, err := svc.ListIssues(ctx, "tenant", "project", analysis.Branch(), issue.ListFilter{Limit: 200})
			if err != nil {
				t.Fatal(err)
			}
			listedNew := 0
			for _, item := range page.Items {
				if item.IsNew {
					listedNew++
				}
			}
			if page.Summary.Total != 4 || listedNew != tc.new {
				t.Fatalf("branch issue list: total=%d new=%d, want 4 and %d", page.Summary.Total, listedNew, tc.new)
			}
			// Every new issue but the dependency has a line, and so does every new hotspot.
			if want := tc.new - 1 + tc.hotspots; marked != want {
				t.Fatalf("annotations marked new=%d, want %d: %+v", marked, want, analysis.Annotations)
			}
		})
	}
}

// TestImportPullRequestAnalysisBasesNewCodeOnTargetBranch proves the #1127 wiring end to end: a PR
// import lists its New-Code baseline from the target branch, so an issue already present on the target
// is not new, and only the issue the PR adds is counted as new.
func TestImportPullRequestAnalysisBasesNewCodeOnTargetBranch(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := newImportService(t)

	// Baseline on the target branch "main" already has issue X.
	main := prQualityResult("0123456789abcdef0123456789abcdef0123aaaa", "quality:code-smell:src/a.go:1")
	if _, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", CI: projectanalysis.CIContext{Branch: "main"}, Result: main}); err != nil {
		t.Fatal(err)
	}

	// A PR from feature/x targeting main carries X (unchanged) and adds Z.
	prCI := projectanalysis.CIContext{Branch: "feature/x", PullRequest: "42", TargetBranch: "main", RepoSlug: "acme/app", HeadSHA: "0123456789abcdef0123456789abcdef0123bbbb"}
	prResult := prQualityResult("0123456789abcdef0123456789abcdef0123bbbb", "quality:code-smell:src/a.go:1", "quality:code-smell:src/a.go:5")
	pr, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", CI: prCI, Result: prResult})
	if err != nil {
		t.Fatal(err)
	}
	if pr.NewCode.Counts.Total != 1 {
		t.Fatalf("PR new-code total = %d, want 1 (only the target-absent issue Z is new; X is already on main)", pr.NewCode.Counts.Total)
	}
}
