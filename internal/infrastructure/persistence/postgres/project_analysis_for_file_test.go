package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestProjectAnalysisStoreGetForFileKeepsWhatTheFileNeeds(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	suffix := uuid.NewString()
	tenantID, otherTenant, projectID := shared.ID("tenant-file-"+suffix), shared.ID("tenant-file-other-"+suffix), shared.ID("project-file-"+suffix)
	for _, id := range []shared.ID{tenantID, otherTenant} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'file-test')`, id.String()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, tenant_id, name, key, source_binding) VALUES ($1,$2,'file-test',$3,'{}'::jsonb)`, projectID.String(), tenantID.String(), "file-"+suffix); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM project_analyses WHERE project_id=$1`, projectID.String())
		_, _ = pool.Exec(bg, `DELETE FROM projects WHERE id=$1`, projectID.String())
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id=ANY($1)`, []string{tenantID.String(), otherTenant.String()})
	})

	// A path is data in the query, whatever it holds.
	const odd = `src/a "b" $path'; [x].go`
	at := func(key, file string) projectanalysis.Annotation {
		return projectanalysis.Annotation{FindingKey: key, Kind: finding.KindSAST, Location: finding.SourceLocation{File: file, StartLine: 2, EndLine: 2}}
	}
	full := projectanalysis.Analysis{
		ID: "file-" + suffix, TenantID: tenantID.String(), ProjectID: projectID.String(), ProjectKey: "k", CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
		SourceRef: "main", SourceCommit: "head", SourceBackend: projectanalysis.SourceBackendLocal,
		SourceRevision:     projectanalysis.SourceRevision{Head: "head"},
		Capabilities:       projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}},
		SourceManifest:     projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: "main.go", Digest: "1", Lines: 3, Available: true}, {Path: odd, Digest: "2", Lines: 4, Available: true}}},
		Comparison:         projectanalysis.Comparison{Available: true, BaseRef: "main", BaseManifest: projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: "gone.go", Digest: "3", Available: true}}}},
		ConfigurationFiles: []string{"pod.yaml"},
		FileChanges: []projectanalysis.FileChange{
			{Status: projectanalysis.FileStatusModified, OldPath: "main.go", NewPath: "main.go", Added: []projectanalysis.LineRange{{Start: 1, End: 2}}},
			{Status: projectanalysis.FileStatusDeleted, OldPath: "gone.go"},
		},
		Annotations: []projectanalysis.Annotation{at("a", "main.go"), at("b", odd), at("c", "main.go"), at("d", "pod.yaml")},
		Coverage:    &measure.CoverageReport{TotalLines: 9, Lines: measure.LineCoverage{"main.go": {1: true, 2: false}, odd: {4: true}}},
		Duplication: measure.DuplicationReport{Blocks: []measure.DuplicationBlock{
			{Tokens: 1, Occurrences: []measure.CodeRange{{File: "main.go", StartLine: 1, EndLine: 2}, {File: odd, StartLine: 1, EndLine: 2}}},
			{Tokens: 2, Occurrences: []measure.CodeRange{{File: "main.go", StartLine: 3, EndLine: 3}}},
		}},
		Snapshot: measure.Snapshot{Nodes: []measure.Node{{Kind: measure.NodeProject}, {Path: "main.go", Kind: measure.NodeFile, Language: "Go"}, {Path: odd, Kind: measure.NodeFile, Language: "Go"}}},
	}
	store := NewProjectAnalysisStore(pool)
	if err := store.SaveWithResult(ctx, full, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]struct{ annotations, changes, nodes, blocks, covered int }{
		"main.go":    {2, 1, 1, 2, 2},
		odd:          {1, 0, 1, 1, 1},
		"gone.go":    {0, 1, 0, 0, 0},
		"pod.yaml":   {1, 0, 0, 0, 0},
		"missing.go": {},
	} {
		got, err := store.GetForFile(ctx, tenantID, projectID, shared.ID(full.ID), path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		covered := 0
		if got.Coverage != nil {
			covered = len(got.Coverage.Lines[path])
		}
		if len(got.Annotations) != want.annotations || len(got.FileChanges) != want.changes || len(got.Snapshot.Nodes) != want.nodes || len(got.Duplication.Blocks) != want.blocks || covered != want.covered {
			t.Errorf("%s: annotations=%d changes=%d nodes=%d blocks=%d covered=%d, want %+v", path, len(got.Annotations), len(got.FileChanges), len(got.Snapshot.Nodes), len(got.Duplication.Blocks), covered, want)
		}
		whole, err := store.Get(ctx, tenantID, projectID, shared.ID(full.ID))
		if err != nil {
			t.Fatal(err)
		}
		// The rest is what Get returns.
		for _, a := range []*projectanalysis.Analysis{&got, &whole} {
			a.Annotations, a.FileChanges, a.Snapshot, a.Duplication, a.Coverage, a.InternalIssues = nil, nil, measure.Snapshot{}, measure.DuplicationReport{}, nil, nil
		}
		if !reflect.DeepEqual(got, whole) {
			left, _ := json.Marshal(got)
			right, _ := json.Marshal(whole)
			t.Errorf("%s: other fields differ:\n got %s\nwant %s", path, left, right)
		}
	}
	if _, err := store.GetForFile(ctx, otherTenant, projectID, shared.ID(full.ID), "main.go"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant: error=%v, want not found", err)
	}
	if _, err := store.GetForFile(ctx, "", projectID, shared.ID(full.ID), "main.go"); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no tenant: error=%v, want a refusal", err)
	}
}
