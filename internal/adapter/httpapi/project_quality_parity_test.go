package httpapi

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/composition/scacompose"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/rulecatalog"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func python34Stored(t *testing.T, root string, report codequality.Report, want map[string]pythonMatch) {
	t.Helper()
	if os.Getenv("SYNAPSE_TEST_DB_DSN") == "" {
		t.Fatal("SYNAPSE_TEST_DB_DSN is required for Project persistence")
	}
	pool := ownershipHTTPPool(t)
	const tenant = shared.ID("python34")
	ctx := shared.WithTenant(t.Context(), tenant)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,'python34')`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	catalog, err := rulecatalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	engagements := postgres.NewEngagementRepository(pool)
	store := postgres.NewProjectAnalysisStore(pool)
	svc := projectuc.NewService(postgres.NewProjectRepository(pool), engagements, ownershipHTTPClock{}, &ownershipHTTPIDs{}, &fakeAudit{}, true)
	svc.SetAnalysisStore(store)
	svc.SetRuleCatalog(catalog)
	p, err := svc.Create(ctx, projectuc.CreateInput{
		TenantID: tenant, CreatedBy: "tester", Name: "Python", Key: "python34",
		SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: root},
	})
	if err != nil {
		t.Fatal(err)
	}
	e, err := engagements.GetByProjectID(ctx, tenant, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RecordProjectAnalysis(ctx, e.ID, "python34-analysis", time.Now().UTC(), &sca.ScanResult{CodeQuality: &report}); err != nil {
		t.Fatal(err)
	}
	analysis, raw, err := store.LatestWithResult(ctx, tenant, p.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	var result sca.ScanResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	saved := result.CodeQuality
	if saved == nil || saved.Truncated || saved.Unreadable.Total != 0 || len(saved.Inventory.Files) != 34 || len(analysis.Rating.Gaps) != 0 {
		t.Fatalf("incomplete saved analysis, gaps=%+v", analysis.Rating.Gaps)
	}
	got := make(map[string]pythonMatch)
	for _, f := range saved.Findings {
		if f.SourceLocation == nil {
			t.Fatalf("missing source location for %s", f.RuleKey)
		}
		got[f.SourceLocation.File] = pythonMatch{f.RuleKey, f.SourceLocation.StartLine}
	}
	if len(got) != len(saved.Findings) {
		t.Fatal("multiple Project findings on the same file")
	}
	annotations := make(map[string]pythonMatch)
	for _, a := range analysis.Annotations {
		annotations[a.Location.File] = pythonMatch{a.RuleKey, a.Location.StartLine}
	}
	if len(annotations) != len(analysis.Annotations) || !maps.Equal(annotations, got) {
		t.Fatalf("saved annotations %+v differ from findings %+v", analysis.Annotations, got)
	}
	checkPython34(t, "saved Project", saved.ASTCoverage, got, want)
}

// TestPython34ProjectParity is the opt-in live comparison for #2272. Once requested,
// missing binaries, an unavailable sandbox or a missing database are test failures.
// Use the binaries from TestPython34CLI, a ready Linux sandbox with resource limits,
// and SYNAPSE_TEST_DB_DSN pointing to a disposable PostgreSQL instance with permission
// to create databases and roles. Run from the repository root:
//
// SYNAPSE_TEST_PYTHON34=1 go test ./internal/adapter/httpapi -run '^TestPython34ProjectParity$' -count=1 -v
func TestPython34ProjectParity(t *testing.T) {
	if os.Getenv("SYNAPSE_TEST_PYTHON34") != "1" {
		t.Skip("Project quality #2272: set SYNAPSE_TEST_PYTHON34=1 for the confined comparison")
	}
	root, want := runPython34CLI(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	runner, err := sandbox.NewRunnerReady(ctx, time.Minute, 8<<20, 512<<20, 256, 250*time.Millisecond)
	if err != nil {
		t.Fatalf("confined Project runner: %v", err)
	}
	engine := scacompose.CodeQuality(config.Config{ASTBin: os.Getenv("SYNAPSE_AST_BIN")}, runner, nil)
	report, err := engine.BuildReport(t.Context(), root)
	if err != nil {
		t.Fatalf("Project report: %v (%+v)", err, report.ASTCoverage)
	}
	python34Stored(t, root, report, want)
}
