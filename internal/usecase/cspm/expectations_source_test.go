package cspm_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/cspm"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcestore"
)

// TestExpectationsFollowTheAssessmentProject: a visible cloud engagement reaches its Project's Terraform
// through AssessmentProjectID. ProjectID only marks the hidden analysis context, which engagement reads
// by ID never return, so keying drift on it left every visible engagement without expectations.
func TestExpectationsFollowTheAssessmentProject(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant")
	engagements := memory.NewEngagementRepository()
	visible, err := engagement.New("cloud", "tenant", "cloud", "client", time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	visible.AssessmentProjectID = "project"
	if err := engagements.Create(ctx, visible); err != nil {
		t.Fatal(err)
	}
	unlinked, err := engagement.New("unlinked", "tenant", "unlinked", "client", time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := engagements.Create(ctx, unlinked); err != nil {
		t.Fatal(err)
	}
	tree := t.TempDir()
	terraform := "resource \"aws_s3_bucket\" \"logs\" {\n  bucket = \"prod-logs\"\n  acl = \"private\"\n}\n"
	if err := os.WriteFile(filepath.Join(tree, "main.tf"), []byte(terraform), 0o600); err != nil {
		t.Fatal(err)
	}
	artifacts := sourceartifact.New(t.TempDir(), 0, 0, 0)
	capture, err := artifacts.Capture(ctx, "tenant", "project", "analysis", tree)
	if err != nil {
		t.Fatal(err)
	}
	analyses := memory.NewProjectAnalysisStore()
	analysis := projectanalysis.Analysis{ID: "analysis", TenantID: "tenant", ProjectID: "project", CreatedAt: time.Unix(2, 0), SourceManifest: capture.Manifest}
	if err := analyses.SaveWithResult(ctx, analysis, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	source, err := cspm.NewExpectationSource(engagements, analyses, sourcestore.New(artifacts))
	if err != nil {
		t.Fatal(err)
	}
	expectations, gaps, err := source.Expectations(ctx, "tenant", "cloud")
	if err != nil || len(gaps) != 0 || len(expectations) == 0 {
		t.Fatalf("linked engagement: expectations=%+v gaps=%+v err=%v", expectations, gaps, err)
	}
	for _, expectation := range expectations {
		if expectation.ResourceID != "arn:aws:s3:::prod-logs" || expectation.AnalysisID != "analysis" {
			t.Fatalf("expectation %+v", expectation)
		}
	}
	if expectations, gaps, err := source.Expectations(ctx, "tenant", "unlinked"); err != nil || len(expectations) != 0 || len(gaps) != 0 {
		t.Fatalf("unlinked engagement: expectations=%+v gaps=%+v err=%v", expectations, gaps, err)
	}
	if _, _, err := source.Expectations(ctx, "other-tenant", "cloud"); err == nil {
		t.Fatal("another tenant read the engagement's expectations")
	}
}
