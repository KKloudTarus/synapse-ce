package projectuc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

type backendFixture struct {
	svc     *Service
	local   *sourceartifact.Store
	objects *sourceartifact.Objects
	p       *project.Project
	tree    string
}

func newBackendFixture(t *testing.T) backendFixture {
	t.Helper()
	ctx := context.Background()
	engagements := memory.NewEngagementRepository()
	svc := NewService(memory.NewProjectRepository(), engagements, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	svc.SetAnalysisStore(memory.NewProjectAnalysisStore())
	svc.SetRuleCatalog(projectRuleCatalog{rules: map[rule.Key]rule.Rule{}})
	local := sourceartifact.New(t.TempDir(), 0, 0, 0)
	objects, err := sourceartifact.NewObjects(blob.NewMemory(), "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	p, err := svc.Create(ctx, CreateInput{TenantID: "tenant", CreatedBy: "alice", Name: "Project", Key: "project", SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: "/repo"}})
	if err != nil {
		t.Fatal(err)
	}
	tree := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tree, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "src", "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return backendFixture{svc: svc, local: local, objects: objects, p: p, tree: tree}
}

// record captures the fixture tree with store and records analysisID with that capture.
func (f backendFixture) record(t *testing.T, store ports.ProjectSourceArtifactStore, analysisID string) {
	t.Helper()
	ctx := context.Background()
	capture, err := store.Capture(ctx, f.p.TenantID, f.p.ID, analysisID, f.tree)
	if err != nil {
		t.Fatal(err)
	}
	e, err := f.svc.engagements.GetByProjectID(ctx, f.p.TenantID, f.p.ID)
	if err != nil {
		t.Fatal(err)
	}
	result := &scauc.ScanResult{SourceCapture: &capture, CodeQuality: &codequality.Report{
		Inventory: measure.Inventory{Files: []measure.FileInventory{{Path: "src/main.go", Language: "go", CodeLines: 1}}},
	}}
	if err := f.svc.RecordProjectAnalysis(ctx, e.ID, analysisID, time.Unix(1, 0).UTC(), result); err != nil {
		t.Fatal(err)
	}
}

func (f backendFixture) read(analysisID string) (CodeFileView, error) {
	view, _, err := f.svc.ReadCodeFile(context.Background(), f.p.TenantID, f.p.Key, analysisID, "src/main.go", 1, 10)
	return view, err
}

// TestSourceIsReadFromTheBackendTheAnalysisRecords (#1559 section 3): an analysis records the backend
// that captured its source, and a reader serves it only from that backend, with no fallback.
func TestSourceIsReadFromTheBackendTheAnalysisRecords(t *testing.T) {
	f := newBackendFixture(t)
	f.svc.SetSourceArtifactStore(f.objects)
	f.svc.AddSourceArtifactReader(f.local)
	f.record(t, f.local, "local-analysis")
	f.record(t, f.objects, "object-analysis")

	for _, id := range []string{"local-analysis", "object-analysis"} {
		view, err := f.read(id)
		if err != nil || len(view.Lines) == 0 || !strings.Contains(view.Lines[0].Content, "package main") {
			t.Fatalf("%s: view=%+v err=%v", id, view, err)
		}
	}
	analysis, err := f.svc.GetAnalysis(context.Background(), f.p.TenantID, f.p.Key, "object-analysis")
	if err != nil || analysis.SourceBackend != projectanalysis.SourceBackendObject {
		t.Fatalf("recorded backend = %q, %v", analysis.SourceBackend, err)
	}
	// The object capture disappears; the local store holds nothing for it and must not be consulted.
	if err := f.objects.DeleteAnalysis(context.Background(), f.p.TenantID, f.p.ID, "object-analysis"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.local.Capture(context.Background(), f.p.TenantID, f.p.ID, "object-analysis", f.tree); err != nil {
		t.Fatal(err) // a decoy local copy that a fallback would serve
	}
	if _, err := f.read("object-analysis"); !errors.Is(err, projectanalysis.ErrSourceMissingFromStore) {
		t.Fatalf("missing object source = %v, want ErrSourceMissingFromStore with no fallback", err)
	}
}

// TestAnAnalysisWithAnUnreadBackendIsAConfigurationGap: a server that has no reader for the analysis's
// backend says the source is missing from its store, not that it was never retained.
func TestAnAnalysisWithAnUnreadBackendIsAConfigurationGap(t *testing.T) {
	f := newBackendFixture(t)
	f.svc.SetSourceArtifactStore(f.objects)
	f.record(t, f.objects, "object-analysis")
	// A decoy local copy: a reader that fell back to another backend would serve it.
	if _, err := f.local.Capture(context.Background(), f.p.TenantID, f.p.ID, "object-analysis", f.tree); err != nil {
		t.Fatal(err)
	}
	onlyLocal := NewService(f.svc.repo, f.svc.engagements, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	onlyLocal.SetAnalysisStore(f.svc.analyses)
	onlyLocal.SetRuleCatalog(projectRuleCatalog{rules: map[rule.Key]rule.Rule{}})
	onlyLocal.SetSourceArtifactStore(f.local)
	if _, _, err := onlyLocal.ReadCodeFile(context.Background(), f.p.TenantID, f.p.Key, "object-analysis", "src/main.go", 1, 10); !errors.Is(err, projectanalysis.ErrSourceMissingFromStore) {
		t.Fatalf("unread backend = %v", err)
	}
}

// TestDeletingAProjectRemovesItsSourceFromEveryBackend: a Project's captures are deleted wherever they live.
func TestDeletingAProjectRemovesItsSourceFromEveryBackend(t *testing.T) {
	f := newBackendFixture(t)
	f.svc.SetSourceArtifactStore(f.objects)
	f.svc.AddSourceArtifactReader(f.local)
	f.record(t, f.local, "local-analysis")
	f.record(t, f.objects, "object-analysis")
	if err := f.svc.Delete(context.Background(), "alice", f.p.TenantID, f.p.Key); err != nil {
		t.Fatal(err)
	}
	for _, store := range []ports.ProjectSourceArtifactStore{f.local, f.objects} {
		for _, id := range []string{"local-analysis", "object-analysis"} {
			if _, _, err := store.Load(context.Background(), f.p.TenantID, f.p.ID, id, "src/main.go"); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
				t.Fatalf("%s %s survived the project delete: %v", store.Backend(), id, err)
			}
		}
	}
}

type failingDelete struct{ *sourceartifact.Objects }

func (failingDelete) DeleteProject(context.Context, shared.ID, shared.ID) error {
	return errors.New("object store unavailable")
}

// TestAProjectDeleteThatFailsOnOneBackendStillClearsTheOthers: one unreachable backend does not stop
// the delete from removing the Project's source elsewhere, and the error names that backend.
func TestAProjectDeleteThatFailsOnOneBackendStillClearsTheOthers(t *testing.T) {
	f := newBackendFixture(t)
	f.svc.SetSourceArtifactStore(failingDelete{f.objects})
	f.svc.AddSourceArtifactReader(f.local)
	f.record(t, f.local, "local-analysis")
	err := f.svc.Delete(context.Background(), "alice", f.p.TenantID, f.p.Key)
	if err == nil || !strings.Contains(err.Error(), projectanalysis.SourceBackendObject) || !strings.Contains(err.Error(), "object store unavailable") {
		t.Fatalf("delete error = %v, want the object backend's failure", err)
	}
	if _, _, err := f.local.Load(context.Background(), f.p.TenantID, f.p.ID, "local-analysis", "src/main.go"); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
		t.Fatalf("local source survived a delete that failed on another backend: %v", err)
	}
}
