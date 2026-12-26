package projectcompose

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeinventory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitdiff"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

type clonedRepository struct{ workspace ports.Workspace }

func (c clonedRepository) Acquire(context.Context, ports.AcquireRequest) (*ports.Workspace, error) {
	workspace := c.workspace
	return &workspace, nil
}

type noDependencies struct{}

func (noDependencies) Detect(context.Context, string) ([]ports.DetectedLanguage, error) {
	return nil, nil
}
func (noDependencies) Scan(context.Context, *sbom.SBOM) ([]ports.LicenseFinding, error) {
	return nil, nil
}
func (noDependencies) Generate(context.Context, string) (*sbom.SBOM, error) { return &sbom.SBOM{}, nil }

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// A commit changes source code and files with a password. The inventory, Git and the artifact store are the real
// ones, so this shows that they agree on what the project keeps and serves.
func TestScannedCommitKeepsNoTextOutsideSourceCode(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	const hidden = "text that must stay in the repository"
	pod := func(value, image string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: web\n      image: " + image +
			"\n      env:\n        - name: DB_PASSWORD\n          value: " + value + "\n"
	}
	clean := func(image string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: web\n      image: " + image + "\n"
	}
	revisions := []map[string]string{
		{
			"infra/main.tf": "locals { replicas = 1 }\n", "infra/gone.tf": "locals { workers = 5 }\n",
			"config.yaml": "key: " + hidden + "\n",
			".env":        "DB_PASSWORD=" + hidden + "1\n", "main.go": "package main\n\nfunc main() {}\n", "gone.go": "package main\n\nvar gone = 1\n",
			"k8s/fixed.yaml": pod(hidden, "web:1"), "k8s/gone.yaml": "kind: Secret\nstringData:\n  token: " + hidden + "\n",
			// The modeline makes the inventory measure this one file as code.
			"k8s/template.yaml": "# vim: set ft=ruby :\nputs 1\n",
		},
		{
			"infra/main.tf": "locals { replicas = 2 }\n",
			"config.yaml":   "# vim: set ft=ruby :\nputs 123\n",
			".env":          "DB_PASSWORD=" + hidden + "2\n", "main.go": "package main\n\nfunc main() { println(1) }\n",
			"k8s/fixed.yaml": clean("web:1"), "k8s/template.yaml": "# vim: set ft=ruby :\nputs 2\n",
			// Git reports this one as a copy of k8s/fixed.yaml, whose old version has the password.
			"x/fixed.yaml": "# vim: set ft=ruby :\n" + clean("web:1"),
		},
	}
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	var commits []string
	for i, files := range revisions {
		gitIn(t, dir, "rm", "-rqf", "--ignore-unmatch", ".")
		for name, text := range files {
			file := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		gitIn(t, dir, "add", "-A", "-f")
		// A submodule: its commit is not in this repository.
		gitIn(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat(string(rune('1'+i)), 40)+",chart.js")
		gitIn(t, dir, "commit", "-qm", "test: change")
		commits = append(commits, gitIn(t, dir, "rev-parse", "HEAD"))
	}

	ctx := context.Background()
	engagements := memory.NewEngagementRepository()
	_, recorder := recording(t)
	projects := projectuc.NewService(memory.NewProjectRepository(), engagements, idgen.SystemClock{}, idgen.RandomID{}, discardAudit{}, true)
	if err := ConfigureAnalysisRecording(projects, recorder); err != nil {
		t.Fatal(err)
	}
	artifactRoot := t.TempDir()
	artifacts := sourceartifact.New(artifactRoot, 1<<20, 100, 1<<24)
	projects.SetSourceArtifactStore(artifacts)
	const url = "https://git.example.com/acme/web.git"
	p, err := projects.Create(ctx, projectuc.CreateInput{TenantID: "tenant", CreatedBy: "alice", Name: "Web", Key: "web", SourceBinding: project.SourceBinding{Kind: project.SourceGit, Value: url}})
	if err != nil {
		t.Fatal(err)
	}
	engagement, err := engagements.GetByProjectID(ctx, p.TenantID, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	workspace := ports.Workspace{Dir: dir, Commit: commits[1], BaseCommit: commits[0], MergeBase: commits[0]}
	scanner := scauc.NewService(engagements, nil, nil, nil, nil, nil, nil, idgen.RandomID{}, ports.Provenance{}, idgen.SystemClock{}, discardAudit{},
		shared.SeverityInfo, 0, clonedRepository{workspace}, noDependencies{}, noDependencies{}, nil, nil, noDependencies{}, nil)
	scanner.SetCodeQuality(codequality.New(codeanalysis.New(), codequality.WithInventory(codeinventory.New())))
	scanner.SetProjectSourceArtifactStore(artifacts)
	scanner.SetProjectComparisonSource(&gitdiff.ComparisonSource{})
	result, err := scanner.ScanWithOptions(ctx, "alice", engagement.ID, ports.AcquireRequest{Kind: ports.TargetGit, Value: url},
		scauc.ScanOptions{Mode: scauc.ScanModeFull, CodeQuality: true, ProjectAnalysis: true, ProjectAnalysisID: "scan"})
	if err != nil {
		t.Fatal(err)
	}
	if err := projects.RecordProjectAnalysis(ctx, engagement.ID, "scan", time.Now(), result); err != nil {
		t.Fatal(err)
	}
	analysis, err := recorder.Analyses.Get(ctx, p.TenantID, p.ID, "scan")
	if err != nil {
		t.Fatal(err)
	}
	if !analysis.LiteralDiffPaths {
		t.Fatal("missing literal path capture evidence")
	}
	if stored, err := json.Marshal(analysis); err != nil || strings.Contains(string(stored), hidden) {
		t.Fatalf("the analysis stores the hidden text (err=%v)", err)
	}
	if latest, err := projects.LatestAnalysis(ctx, p.TenantID, p.Key, ""); err != nil || strings.Contains(string(latest.Result), hidden) {
		t.Fatalf("the stored result holds the hidden text (err=%v)", err)
	}

	for file, shown := range map[string]bool{
		"infra/main.tf": true, "infra/gone.tf": true, "config.yaml": false,
		".env": false, "main.go": true, "gone.go": true, "k8s/template.yaml": true, "k8s/fixed.yaml": false, "k8s/gone.yaml": false, "x/fixed.yaml": false,
	} {
		view, _, err := projects.ReadCodeDiff(ctx, p.TenantID, p.Key, "scan", file, "unified", 3)
		if shown && (err != nil || len(view.Change.Hunks) == 0) || !shown && !errors.Is(err, projectanalysis.ErrSourceWithheld) {
			t.Errorf("diff of %s: hunks=%d err=%v, want shown=%v", file, len(view.Change.Hunks), err, shown)
		}
	}
	files, _, err := projects.ListCodeFilesWithFilter(ctx, p.TenantID, p.Key, "scan", projectuc.CodeFileFilter{IncludeWithheld: true})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, file := range files {
		if file.Status == projectanalysis.FileStatusDeleted.String() {
			reasons[file.Path] = string(file.SourceReason)
		}
	}
	if len(reasons) != 3 || reasons["infra/gone.tf"] != "" || reasons["gone.go"] != "" || reasons["k8s/gone.yaml"] != string(projectanalysis.UnavailableWithheld) {
		t.Errorf("deleted files=%v", reasons)
	}
	var kept []string
	for _, file := range analysis.Comparison.BaseManifest.Files {
		kept = append(kept, file.Path)
	}
	if want := []string{"gone.go", "infra/gone.tf", "infra/main.tf", "k8s/template.yaml", "main.go"}; !slices.Equal(kept, want) {
		t.Errorf("stored old versions=%v, want %v", kept, want)
	}
}
