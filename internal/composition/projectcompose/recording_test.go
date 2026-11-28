package projectcompose

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/rulecatalog"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
	qualitygatesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualitygates"
	qualityprofilesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualityprofiles"
)

type discardAudit struct{}

func (discardAudit) Record(context.Context, ports.AuditEntry) error { return nil }

// analysisOnly hides the issue and hotspot projections of a store.
type analysisOnly struct{ ports.ProjectAnalysisStore }

func recording(t *testing.T) (*projectuc.Service, AnalysisRecording) {
	t.Helper()
	projects := memory.NewProjectRepository()
	gates := memory.NewQualityGateStore()
	mutator := memory.NewQualityGateMutator(gates, projects, discardAudit{})
	gateService := qualitygatesuc.NewService(gates, discardAudit{}, idgen.SystemClock{})
	gateService.SetMutator(mutator)
	catalog, err := rulecatalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	svc := projectuc.NewService(projects, memory.NewEngagementRepository(), idgen.SystemClock{}, idgen.RandomID{}, discardAudit{}, true)
	return svc, AnalysisRecording{
		Analyses: memory.NewProjectAnalysisStore(), Evidence: memory.NewEvidenceStore(), ScanJobs: memory.NewScanJobStore(),
		Findings: memory.NewFindingRepository(), QualityGates: gateService, QualityGateMutator: mutator, RuleCatalog: catalog,
		QualityProfiles: qualityprofilesuc.NewService(memory.NewQualityProfileStore(), catalog, projects, discardAudit{}, idgen.SystemClock{}),
	}
}

// TestConfigureAnalysisRecordingRefusesAPartialRecorder: the recorder is configured whole or not at all,
// so a binary cannot publish an analysis without its issue and hotspot projections or its quality gate.
func TestConfigureAnalysisRecordingRefusesAPartialRecorder(t *testing.T) {
	svc, complete := recording(t)
	if err := ConfigureAnalysisRecording(svc, complete); err != nil {
		t.Fatalf("complete recorder: %v", err)
	}
	for name, mutate := range map[string]func(*AnalysisRecording){
		"no analysis store": func(r *AnalysisRecording) { r.Analyses = nil },
		"no quality gates":  func(r *AnalysisRecording) { r.QualityGates = nil },
		"no scan jobs":      func(r *AnalysisRecording) { r.ScanJobs = nil },
		"no projections":    func(r *AnalysisRecording) { r.Analyses = analysisOnly{r.Analyses} },
	} {
		t.Run(name, func(t *testing.T) {
			svc, r := recording(t)
			mutate(&r)
			if err := ConfigureAnalysisRecording(svc, r); err == nil || !strings.Contains(err.Error(), "project analysis recording") {
				t.Fatalf("partial recorder accepted: %v", err)
			}
		})
	}
	if err := ConfigureAnalysisRecording(nil, complete); err == nil {
		t.Fatal("a nil project service must be refused")
	}
}

// TestConfiguredRecorderPublishesIssuesFromTheCatalog: a recorder configured here records an analysis and
// projects a code-quality finding into an issue through the rule catalog and issue store it was given.
// A configuration that dropped either would record no issue.
func TestConfiguredRecorderPublishesIssuesFromTheCatalog(t *testing.T) {
	ctx := context.Background()
	_, r := recording(t)
	engagements := memory.NewEngagementRepository()
	projects := memory.NewProjectRepository()
	svc := projectuc.NewService(projects, engagements, idgen.SystemClock{}, idgen.RandomID{}, discardAudit{}, true)
	if err := ConfigureAnalysisRecording(svc, r); err != nil {
		t.Fatal(err)
	}
	rules, err := r.RuleCatalog.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var smell rule.Rule
	for _, candidate := range rules {
		if candidate.Type == rule.TypeCodeSmell {
			smell = candidate
			break
		}
	}
	if smell.Key == "" {
		t.Fatal("the default catalog has no code-smell rule")
	}
	p, err := svc.Create(ctx, projectuc.CreateInput{TenantID: "tenant", CreatedBy: "alice", Name: "Project", Key: "project", SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: "/repo"}})
	if err != nil {
		t.Fatal(err)
	}
	e, err := engagements.GetByProjectID(ctx, p.TenantID, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	result := &scauc.ScanResult{CodeQuality: &codequality.Report{
		Inventory: measure.Inventory{Files: []measure.FileInventory{{Path: "src/main.go", Language: "go", CodeLines: 10}}},
		Findings: []finding.Finding{{ID: "q1", DedupKey: "quality:" + string(smell.Key) + ":src/main.go:3", RuleKey: string(smell.Key),
			Kind: finding.KindQuality, Severity: shared.SeverityMedium, Status: finding.StatusOpen}},
	}}
	if err := svc.RecordProjectAnalysis(ctx, e.ID, "job-1", time.Unix(1, 0).UTC(), result); err != nil {
		t.Fatal(err)
	}
	page, err := r.Analyses.(ports.ProjectIssueStore).ListIssues(ctx, p.TenantID, p.ID, issue.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("issues = %+v", page.Items)
	}
}
