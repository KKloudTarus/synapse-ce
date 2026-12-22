package projectuc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
)

// TestCreateRefusesACallerNamedArchivePath pins #1701: an archive source is a path on the server's
// disk, so only the upload path may create one. Before the fix a tenant could bind a project to any
// readable file on the host, including another tenant's stored upload.
func TestCreateRefusesACallerNamedArchivePath(t *testing.T) {
	svc := NewService(memory.NewProjectRepository(), memory.NewEngagementRepository(), fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	_, err := svc.Create(context.Background(), CreateInput{
		TenantID: "default", CreatedBy: "op", Name: "Other upload", Key: "other-upload",
		SourceBinding: project.SourceBinding{Kind: project.SourceArchive, Value: "/var/lib/synapse/projects/p-other/src.zip"},
	})
	if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "uploading the archive") {
		t.Fatalf("err = %v, want the archive binding refused", err)
	}
}

// TestAnalysisRefusesAnArchiveBindingToAnotherProjectsUpload covers bindings stored before #1701,
// when Create accepted any archive path: only this project's own upload may be acquired.
func TestAnalysisRefusesAnArchiveBindingToAnotherProjectsUpload(t *testing.T) {
	svc := NewService(memory.NewProjectRepository(), memory.NewEngagementRepository(), fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	cases := []struct {
		value   string
		refused bool
	}{
		{value: "/var/lib/synapse/project-uploads/p-mine.zip"},
		{value: "/var/lib/synapse/project-uploads/p-mine.tar.gz"},
		{value: "/var/lib/synapse/project-uploads/p-other.zip", refused: true},
		{value: "/var/lib/synapse/project-uploads/p-mine.zip.bak", refused: true},
		{value: "/etc/passwd", refused: true},
	}
	for _, tc := range cases {
		p := &project.Project{ID: "p-mine", SourceBinding: project.SourceBinding{Kind: project.SourceArchive, Value: tc.value}}
		_, err := svc.projectAcquireRequest(context.Background(), p)
		if tc.refused != (err != nil) {
			t.Fatalf("binding %q: err = %v, refused want %v", tc.value, err, tc.refused)
		}
		if tc.refused && !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("binding %q refused for the wrong reason: %v", tc.value, err)
		}
	}
}

func TestCreateRefusesAnArchiveKindPaddedWithWhitespace(t *testing.T) {
	svc := NewService(memory.NewProjectRepository(), memory.NewEngagementRepository(), fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	for _, kind := range []string{" archive", "archive ", "\tarchive"} {
		_, err := svc.Create(context.Background(), CreateInput{
			TenantID: "default", CreatedBy: "op", Name: "Padded", Key: "padded",
			SourceBinding: project.SourceBinding{Kind: kind, Value: "/var/lib/synapse/projects/p-other.zip"},
		})
		if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "uploading the archive") {
			t.Fatalf("kind %q: err = %v, want the archive binding refused", kind, err)
		}
	}
}

type recordingArchives struct {
	saved, deleted []string
}

func (r *recordingArchives) Save(_ context.Context, tenantID, projectID shared.ID, filename string, src io.Reader) (string, error) {
	if _, err := io.Copy(io.Discard, src); err != nil {
		return "", err
	}
	r.saved = append(r.saved, tenantID.String()+"/"+projectID.String())
	return "/var/lib/synapse/project-uploads/" + projectID.String() + ".zip", nil
}

func (r *recordingArchives) Delete(_ context.Context, tenantID, projectID shared.ID) error {
	r.deleted = append(r.deleted, tenantID.String()+"/"+projectID.String())
	return nil
}

// An uploaded archive may be copied to object storage under its tenant, so the store must learn
// the tenant on upload, and deleting the Project must remove the copy it no longer needs.
func TestArchiveProjectPassesItsTenantToTheStoreAndDeletesTheArchive(t *testing.T) {
	ctx := context.Background()
	archives := &recordingArchives{}
	svc := NewService(memory.NewProjectRepository(), memory.NewEngagementRepository(), fixedClock{}, fixedIDs{}, &captureAudit{}, false)
	svc.SetArchiveStore(archives)
	p, err := svc.CreateFromArchive(ctx, CreateInput{TenantID: "tenant-a", CreatedBy: "alice", Name: "Upload", Key: "upload"}, "src.zip", bytes.NewBufferString("zip"))
	if err != nil {
		t.Fatal(err)
	}
	if len(archives.saved) != 1 || archives.saved[0] != "tenant-a/"+p.ID.String() {
		t.Fatalf("saved = %v, want the tenant and project", archives.saved)
	}
	if err := svc.Delete(ctx, "alice", "tenant-a", "upload"); err != nil {
		t.Fatal(err)
	}
	if len(archives.deleted) != 1 || archives.deleted[0] != "tenant-a/"+p.ID.String() {
		t.Fatalf("deleted = %v, want the project's archive removed", archives.deleted)
	}
}
