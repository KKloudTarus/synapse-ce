package cspm_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/cloudposture"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/cspm"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcestore"
)

func sourceUnavailable(gaps []cloudposture.CoverageIssue, path string) bool {
	for _, gap := range gaps {
		if gap.Code == "source_unavailable" && gap.Scope == path {
			return true
		}
	}
	return false
}

// TestExpectationsReadSourceFromTheRecordedBackend (#1559 section 3): drift expectations read an
// analysis's Terraform from the backend it records, never another, and only bytes the analysis recorded.
func TestExpectationsReadSourceFromTheRecordedBackend(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant")
	engagements := memory.NewEngagementRepository()
	eng, _ := engagement.New("eng", "tenant", "cloud", "client", time.Unix(1, 0))
	eng.AssessmentProjectID = "project"
	if err := engagements.Create(ctx, eng); err != nil {
		t.Fatal(err)
	}
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "main.tf"), []byte("resource \"aws_s3_bucket\" \"logs\" {\n  bucket = \"logs\"\n  acl    = \"private\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	local := sourceartifact.New(t.TempDir(), 0, 0, 0)
	objects, err := sourceartifact.NewObjects(blob.NewMemory(), "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	capture, err := objects.Capture(ctx, "tenant", "project", "analysis", tree)
	if err != nil {
		t.Fatal(err)
	}
	save := func(analyses *memory.ProjectAnalysisStore, manifest projectanalysis.SourceManifest) {
		analysis := projectanalysis.Analysis{ID: "analysis", TenantID: "tenant", ProjectID: "project", CreatedAt: time.Unix(2, 0),
			SourceManifest: manifest, SourceBackend: projectanalysis.SourceBackendObject}
		if err := analyses.SaveWithResult(ctx, analysis, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	analyses := memory.NewProjectAnalysisStore()
	save(analyses, capture.Manifest)
	both, err := cspm.NewExpectationSource(engagements, analyses, sourcestore.New(local, objects))
	if err != nil {
		t.Fatal(err)
	}
	if expectations, gaps, err := both.Expectations(ctx, "tenant", "eng"); err != nil || len(expectations) == 0 || sourceUnavailable(gaps, "main.tf") {
		t.Fatalf("read from the recorded backend: expectations=%+v gaps=%+v err=%v", expectations, gaps, err)
	}
	// Only a local reader, holding a decoy copy: the object analysis must not be served from it.
	if _, err := local.Capture(ctx, "tenant", "project", "analysis", tree); err != nil {
		t.Fatal(err)
	}
	onlyLocal, err := cspm.NewExpectationSource(engagements, analyses, sourcestore.New(local))
	if err != nil {
		t.Fatal(err)
	}
	if _, gaps, _ := onlyLocal.Expectations(ctx, "tenant", "eng"); !sourceUnavailable(gaps, "main.tf") {
		t.Fatalf("an object analysis was read from the local backend: gaps=%+v", gaps)
	}
	// Bytes that differ from what the analysis recorded are refused.
	tampered := capture.Manifest
	tampered.Files = append([]projectanalysis.SourceFile(nil), capture.Manifest.Files...)
	tampered.Files[0].Digest = "0000000000000000000000000000000000000000000000000000000000000000"
	tamperedAnalyses := memory.NewProjectAnalysisStore()
	save(tamperedAnalyses, tampered)
	tamperedSource, err := cspm.NewExpectationSource(engagements, tamperedAnalyses, sourcestore.New(local, objects))
	if err != nil {
		t.Fatal(err)
	}
	if expectations, gaps, _ := tamperedSource.Expectations(ctx, "tenant", "eng"); len(expectations) != 0 || !sourceUnavailable(gaps, "main.tf") {
		t.Fatalf("source that differs from the analysis record was used: gaps=%+v", gaps)
	}
}
