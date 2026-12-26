package projectuc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	qualitygatesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualitygates"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func newImportService(t *testing.T) (*Service, *memory.ProjectAnalysisStore, *memory.ScanJobStore, *memory.EngagementRepository) {
	t.Helper()
	return newImportServiceWithAudit(t, &captureAudit{})
}

func newImportServiceWithAudit(t *testing.T, audit *captureAudit) (*Service, *memory.ProjectAnalysisStore, *memory.ScanJobStore, *memory.EngagementRepository) {
	t.Helper()
	analyses := memory.NewProjectAnalysisStore()
	jobs := memory.NewScanJobStore()
	engagements := memory.NewEngagementRepository()
	// A real clock time and distinct ids: the recorder stamps issue timestamps from the clock, and the
	// import mints an analysis id that must not collide with the project's own id.
	svc := NewService(memory.NewProjectRepository(), engagements, fixedClock{now: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}, &sequentialIDs{}, audit, true)
	svc.SetAnalysisStore(analyses)
	svc.SetScanJobs(jobs)
	svc.SetRuleCatalog(projectRuleCatalog{rules: map[rule.Key]rule.Rule{
		"code-smell": {Key: "code-smell", Type: rule.TypeCodeSmell, Qualities: []rule.Quality{rule.QualityMaintainability}, RemediationEffort: 5},
	}})
	if _, err := svc.Create(context.Background(), CreateInput{TenantID: "tenant", CreatedBy: "alice", Name: "Project", Key: "project", SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: "/repo"}}); err != nil {
		t.Fatal(err)
	}
	return svc, analyses, jobs, engagements
}

func pipelineResult() *scauc.ScanResult {
	coupling, err := measure.NewCouplingReport(
		[]measure.CouplingModule{{ID: "go:main", Path: "src", Language: "go"}, {ID: "go:lib", Path: "lib", Language: "go"}},
		[]measure.CouplingEdge{{From: "go:main", To: "go:lib"}}, nil,
	)
	if err != nil {
		panic(err)
	}
	return &scauc.ScanResult{
		Target:       "/home/runner/work/app",
		SourceCommit: "0123456789abcdef0123456789abcdef01234567",
		Findings: []finding.Finding{
			{ID: "v1", DedupKey: "vuln:CVE-2024-1:lodash:4.17.15", Kind: finding.KindSCA, Severity: shared.SeverityHigh, Status: finding.StatusOpen, Title: "lodash"},
		},
		CodeQuality: &codequality.Report{
			Inventory: measure.Inventory{Files: []measure.FileInventory{{Path: "src/main.go", Language: "go", CodeLines: 100}}},
			Findings: []finding.Finding{
				{ID: "q1", DedupKey: "quality:code-smell:src/main.go:10", RuleKey: "code-smell", Kind: finding.KindQuality, Severity: shared.SeverityMedium, Status: finding.StatusOpen},
			},
			Coupling: &coupling,
		},
	}
}

// TestImportAnalysisRecordsAPipelineResult is the join the product lacked: a result produced by
// synapse-cli in a pipeline becomes a real analysis in the project's history, with the origin and the
// pipeline's own account of the run visible, and a scan-job record left behind so the status and job
// history show the run the way they show a server run.
func TestImportAnalysisRecordsAPipelineResult(t *testing.T) {
	ctx := context.Background()
	svc, analyses, jobs, engagements := newImportService(t)

	analysis, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{
		Actor: "ci-bot",
		CI: projectanalysis.CIContext{
			Provider: "github-actions", RunURL: "https://github.com/acme/app/actions/runs/42", RunID: "42", Branch: "main", Actor: "octocat",
		},
		Result: pipelineResult(),
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if analysis.Origin != projectanalysis.OriginCI {
		t.Errorf("origin = %q, want %q", analysis.Origin, projectanalysis.OriginCI)
	}
	if analysis.CI == nil || analysis.CI.Provider != "github-actions" || analysis.CI.RunID != "42" || analysis.CI.Branch != "main" {
		t.Errorf("ci context was not carried: %+v", analysis.CI)
	}
	if analysis.SourceRef != "main" {
		t.Errorf("source ref = %q, want the pipeline's branch", analysis.SourceRef)
	}
	if analysis.SourceCommit != "0123456789abcdef0123456789abcdef01234567" {
		t.Errorf("source commit = %q, want the pipeline's commit", analysis.SourceCommit)
	}
	if analysis.Issues.Total == 0 {
		t.Error("the imported findings did not become issues; the analysis is empty")
	}
	if analysis.Coupling == nil || analysis.Measures[qualitygate.MetricMaxEfferentCoupling] != 1 {
		t.Fatalf("coupling report/gate measure was not retained: %+v", analysis.Coupling)
	}

	// It is in the history, newest first, exactly like a server analysis.
	list, _, err := analyses.List(ctx, "tenant", shared.ID(analysis.ProjectID), "", 5, analysis.CreatedAt.Add(1), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != analysis.ID {
		t.Fatalf("history = %+v, want the imported analysis", list)
	}

	// A scan-job record exists and is already succeeded: the work happened in the pipeline.
	e, err := engagements.GetByProjectID(ctx, "tenant", shared.ID(analysis.ProjectID))
	if err != nil {
		t.Fatal(err)
	}
	job, err := jobs.LatestForEngagement(ctx, e.ID)
	if err != nil {
		t.Fatalf("latest job: %v", err)
	}
	if job.Status != ports.ScanSucceeded || job.Kind != "ci-import" || job.ID != analysis.ID {
		t.Errorf("job = %+v, want a succeeded ci-import job sharing the analysis id", job)
	}
}

// TestImportAnalysisMarksTheJobFailedWhenTheResultIsRejected: the job row is written before the
// recorder runs so the history shows the run. A payload the recorder refuses (here a duplicate
// canonical path in the inventory) must leave a failed job with a safe reason, never a succeeded
// ci-import job with no analysis behind it.
func TestImportAnalysisMarksTheJobFailedWhenTheResultIsRejected(t *testing.T) {
	ctx := context.Background()
	svc, analyses, jobs, engagements := newImportService(t)
	result := pipelineResult()
	result.CodeQuality.Inventory.Files = append(result.CodeQuality.Inventory.Files, measure.FileInventory{Path: "src/main.go", Language: "go", CodeLines: 1})

	_, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: result})
	if err == nil || !strings.Contains(err.Error(), "duplicate canonical file path") {
		t.Fatalf("import err = %v, want the recorder's rejection", err)
	}
	contexts, err := engagements.ListProjectEngagements(ctx, "tenant")
	if err != nil || len(contexts) != 1 {
		t.Fatalf("project contexts = %v, %v", contexts, err)
	}
	job, err := jobs.LatestForEngagement(ctx, contexts[0].ID)
	if err != nil {
		t.Fatalf("latest job: %v", err)
	}
	if job.Status != ports.ScanFailed || job.Stage != "import-rejected" || job.Error != "CI import analysis rejected" || job.FinishedAt == nil {
		t.Fatalf("job = %+v, want a failed ci-import job with a safe rejection reason and completion timestamp", job)
	}
	if list, _, err := analyses.List(ctx, "tenant", contexts[0].ProjectID, "", 5, time.Now().Add(time.Hour), ""); err != nil || len(list) != 0 {
		t.Fatalf("analyses = %v, %v; want none recorded", list, err)
	}
}

// TestImportAnalysisFailsWhenTheAuditCannotBeWritten: the import mutates project history, so a lost
// audit record is an error the pipeline sees, not a silent success.
func TestImportAnalysisFailsWhenTheAuditCannotBeWritten(t *testing.T) {
	ctx := context.Background()
	audit := &captureAudit{}
	svc, _, _, _ := newImportServiceWithAudit(t, audit)
	audit.fail = errors.New("audit chain sealed")

	_, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: pipelineResult()})
	if err == nil || !strings.Contains(err.Error(), "audit imported analysis") || !errors.Is(err, audit.fail) {
		t.Fatalf("import err = %v, want the audit failure", err)
	}
}

// TestImportAnalysisIgnoresThePayloadGate pins the trust boundary: a pipeline that could ship its
// own gate definition could ship a passing one, so the server's managed gate decides.
func TestImportAnalysisIgnoresThePayloadGate(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := newImportService(t)
	result := pipelineResult()
	// A gate with no conditions would pass trivially if the server honoured it.
	result.Gate = qualitygate.Gate{Key: "pipeline-says-pass", Name: "attacker gate"}

	analysis, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: result})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if analysis.GateInfo.Key == "pipeline-says-pass" {
		t.Fatalf("the payload's gate was honoured: %+v", analysis.GateInfo)
	}
}

// TestImportAnalysisRefusesBadInput covers the inputs that must not reach the recorder.
func TestImportAnalysisRefusesBadInput(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := newImportService(t)

	if _, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot"}); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("nil result err = %v, want validation", err)
	}
	if _, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "", Result: pipelineResult()}); err == nil {
		t.Error("an empty actor was accepted")
	}
	if _, err := svc.ImportAnalysis(ctx, "tenant", "missing", ImportAnalysisInput{Actor: "ci-bot", Result: pipelineResult()}); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("unknown project err = %v, want not found", err)
	}
	if _, err := svc.ImportAnalysis(ctx, "other-tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: pipelineResult()}); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("cross-tenant err = %v, want not found", err)
	}
	bad := ImportAnalysisInput{Actor: "ci-bot", Result: pipelineResult(), CI: projectanalysis.CIContext{RunURL: "javascript:alert(1)"}}
	if _, err := svc.ImportAnalysis(ctx, "tenant", "project", bad); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("non-http run url err = %v, want validation", err)
	}
	long := ImportAnalysisInput{Actor: "ci-bot", Result: pipelineResult(), CI: projectanalysis.CIContext{Branch: strings.Repeat("x", 600)}}
	if _, err := svc.ImportAnalysis(ctx, "tenant", "project", long); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("over-long branch err = %v, want validation", err)
	}
}

// TestServerAnalysisStaysOriginServer keeps the existing path unchanged: a server-recorded analysis
// reads as origin server, including when the origin field is absent on rows written before it existed.
func TestServerAnalysisStaysOriginServer(t *testing.T) {
	ctx := context.Background()
	svc, analyses, _, engagements := newImportService(t)
	e, err := engagements.GetByProjectID(ctx, "tenant", shared.ID(mustProjectID(t, svc)))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RecordProjectAnalysis(ctx, e.ID, "job-1", time.Date(2026, 9, 5, 12, 5, 0, 0, time.UTC), pipelineResult()); err != nil {
		t.Fatal(err)
	}
	got, err := analyses.Get(ctx, "tenant", shared.ID(e.ProjectID), "job-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Origin != projectanalysis.OriginServer || got.CI != nil {
		t.Errorf("server analysis origin = %q ci = %+v, want server and nil", got.Origin, got.CI)
	}
	// A legacy row with no origin decodes as server.
	legacy, err := projectanalysis.Build(projectanalysis.Input{ID: "legacy", TenantID: "tenant", ProjectID: "p", ProjectKey: "project", CreatedAt: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Origin != projectanalysis.OriginServer {
		t.Errorf("legacy origin = %q, want server", legacy.Origin)
	}
}

// sequentialIDs hands out distinct ids, so the project, its engagement and each imported analysis
// are separately addressable.
type sequentialIDs struct{ n int }

func (g *sequentialIDs) NewID() shared.ID {
	g.n++
	return shared.ID(fmt.Sprintf("id-%d", g.n))
}

func mustProjectID(t *testing.T, svc *Service) string {
	t.Helper()
	p, err := svc.Get(context.Background(), "tenant", "project")
	if err != nil {
		t.Fatal(err)
	}
	return p.ID.String()
}

// TestImportAnalysisIgnoresAClaimedSourceCapture: source reaches a CI analysis only through PublishSource,
// so a capture the payload claims (availability, manifest, backend) is dropped (#1559).
func TestImportAnalysisIgnoresAClaimedSourceCapture(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := newImportService(t)
	result := pipelineResult()
	result.SourceCapture = &projectanalysis.SourceCapture{
		Capabilities: projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}},
		Manifest:     projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: "main.go", Available: true, Digest: strings.Repeat("a", 64)}}},
		Backend:      "attacker-chosen",
	}
	analysis, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: result})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if analysis.Capabilities.Source.Available || analysis.SourceBackend != "" || len(analysis.SourceManifest.Files) != 0 {
		t.Fatalf("a claimed capture was recorded: capabilities=%+v backend=%q files=%d", analysis.Capabilities.Source, analysis.SourceBackend, len(analysis.SourceManifest.Files))
	}
}

// TestImportAnalysisDuplicationLimitNeedsAReport follows a CI import through the persisted record: a
// managed gate with only an overall duplication limit fails as unmeasured when the pipeline sent no
// duplication report, and passes on a measured 0 when it did. The stored analysis is read back through
// its JSON payload, the form the durable store keeps.
func TestImportAnalysisDuplicationLimitNeedsAReport(t *testing.T) {
	ctx := context.Background()
	svc, analyses, _, _ := newImportService(t)
	gates := memory.NewQualityGateStore()
	mutator := memory.NewQualityGateMutator(gates, svc.repo.(*memory.ProjectRepository), &captureAudit{})
	gateService := qualitygatesuc.NewService(gates, &captureAudit{}, fixedClock{})
	gateService.SetMutator(mutator)
	svc.SetQualityGates(gateService)
	svc.SetQualityGateMutator(mutator)
	limit := qualitygate.Condition{Metric: qualitygate.MetricDuplicationPct, Op: qualitygate.OpLE, Threshold: 3}
	if _, err := gateService.Create(ctx, "alice", "tenant", qualitygate.Gate{Key: "dup-limit", Name: "Duplication limit", Conditions: []qualitygate.Condition{limit}}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AssignGate(ctx, "alice", "tenant", "project", "dup-limit"); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		dup        *measure.DuplicationReport
		passed     bool
		unmeasured bool
	}{
		{name: "no report", passed: false, unmeasured: true},
		{name: "measured zero", dup: &measure.DuplicationReport{TotalLines: 100}, passed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := pipelineResult()
			result.CodeQuality.Duplication = tc.dup
			imported, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: result})
			if err != nil {
				t.Fatalf("import: %v", err)
			}
			list, _, err := analyses.List(ctx, "tenant", shared.ID(imported.ProjectID), "", 1, imported.CreatedAt.Add(time.Hour), "")
			if err != nil || len(list) == 0 || list[0].ID != imported.ID {
				t.Fatalf("history = %+v err=%v, want the imported analysis", list, err)
			}
			payload, err := json.Marshal(list[0])
			if err != nil {
				t.Fatal(err)
			}
			var stored projectanalysis.Analysis
			if err := json.Unmarshal(payload, &stored); err != nil {
				t.Fatal(err)
			}
			if stored.GateInfo.Key != "dup-limit" || len(stored.Gate.Results) != 1 {
				t.Fatalf("gate = %+v info=%+v, want the assigned duplication limit", stored.Gate, stored.GateInfo)
			}
			cr := stored.Gate.Results[0]
			if stored.Gate.Passed != tc.passed || cr.Passed != tc.passed || cr.Unmeasured != tc.unmeasured {
				t.Fatalf("gate passed=%v condition=%+v, want passed=%v unmeasured=%v", stored.Gate.Passed, cr, tc.passed, tc.unmeasured)
			}
			if _, present := stored.Measures[qualitygate.MetricDuplicationPct]; present == tc.unmeasured {
				t.Fatalf("measures = %+v, duplication_density present must be %v", stored.Measures, !tc.unmeasured)
			}
		})
	}
}

// A pipeline can send the text of a diff. The recorder applies the rule of the Code page to it, in the analysis
// and in the stored result, and keeps the line numbers.
func TestImportAnalysisStoresNoTextOfAChangeOutsideSourceCode(t *testing.T) {
	ctx := context.Background()
	svc, analyses, _, _ := newImportService(t)
	change := func(file string) projectanalysis.FileChange {
		return projectanalysis.FileChange{
			Status: projectanalysis.FileStatusModified, OldPath: file, NewPath: file, Added: []projectanalysis.LineRange{{Start: 1, End: 1}},
			Hunks: []projectanalysis.DiffHunk{{OldStart: 1, NewStart: 1, NewLines: 1, Rows: []projectanalysis.DiffRow{{Kind: projectanalysis.DiffRowAdded, NewLine: 1, Text: "text of " + file}}}},
		}
	}
	result := pipelineResult()
	result.LiteralDiffPaths = true
	result.FileChanges = []projectanalysis.FileChange{change("src/main.go"), change("k8s/env.yaml"), change(".env")}
	result.FileChanges[1].BaseMeasured = true
	analysis, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", CI: projectanalysis.CIContext{Provider: "github-actions", Branch: "main"}, Result: result})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.LiteralDiffPaths || analysis.FileChanges[1].BaseMeasured {
		t.Fatal("an import cannot certify how Git paths were resolved")
	}
	p, err := svc.Get(ctx, "tenant", "project")
	if err != nil {
		t.Fatal(err)
	}
	_, latest, err := analyses.LatestWithResult(ctx, "tenant", p.ID, "main")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := json.Marshal(analysis)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"analysis": string(stored), "result": string(latest)} {
		if !strings.Contains(data, "text of src/main.go") || strings.Contains(data, "text of k8s") || strings.Contains(data, "text of .env") {
			t.Errorf("%s=%s", name, data)
		}
	}
	for _, got := range analysis.FileChanges {
		if len(got.Added) != 1 || got.Hunks[0].Rows[0].NewLine != 1 || got.Validate() != nil {
			t.Errorf("the line numbers changed: %+v", got)
		}
	}
	if result.FileChanges[2].Hunks[0].Rows[0].Text == "" {
		t.Error("the recorder changed the result of the caller")
	}
}
