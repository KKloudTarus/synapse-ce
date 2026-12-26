// Package projectarchive lets a worker on another host read an uploaded Project archive.
//
// The API writes each upload to SYNAPSE_PROJECT_UPLOAD_DIR and records that path in the Project's
// source binding. Store also copies the archive to object storage under a key derived from the
// tenant and the Project. Acquirer runs on the analysing host: when the recorded path is missing
// there, it fetches the copy for the tenant in the request context into its own upload directory,
// and the acquisition floor then judges that local file as it judges any stored archive.
package projectarchive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// maxArchiveBytes matches the cap the upload directory store applies to a single archive.
const maxArchiveBytes = int64(512 << 20)

var archiveExtensions = []string{".tar.gz", ".tgz", ".zip"}

// projectIDPattern bounds what a file name may carry as a Project ID before it reaches an object key.
var projectIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Key is the object key of a Project archive copy. Both IDs are hashed so neither can shape the key.
func Key(tenantID, projectID shared.ID, ext string) string {
	return "project-archives/v1/" + digest(tenantID) + "/" + digest(projectID) + ext
}

func digest(id shared.ID) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// archiveName splits <projectID><ext>, the only file name the upload store writes.
func archiveName(base string) (shared.ID, string, bool) {
	for _, ext := range archiveExtensions {
		if id, ok := strings.CutSuffix(base, ext); ok && projectIDPattern.MatchString(id) {
			return shared.ID(id), ext, true
		}
	}
	return "", "", false
}

// Store keeps an upload in the API's directory and, when objects is set, a copy workers can fetch.
type Store struct {
	local   ports.ProjectArchiveStore
	objects ports.ObjectStore
}

// NewStore wraps the upload directory store. A nil objects keeps uploads on this host only, which
// is correct when every worker mounts SYNAPSE_PROJECT_UPLOAD_DIR.
func NewStore(local ports.ProjectArchiveStore, objects ports.ObjectStore) (*Store, error) {
	if local == nil {
		return nil, errors.New("project archive store: upload directory store is required")
	}
	return &Store{local: local, objects: objects}, nil
}

var _ ports.ProjectArchiveStore = (*Store)(nil)

// Save writes the archive locally, then copies it to object storage. A failed copy removes the
// local file too, so the Project is never created with an archive only one host can read.
func (s *Store) Save(ctx context.Context, tenantID, projectID shared.ID, filename string, src io.Reader) (string, error) {
	path, err := s.local.Save(ctx, tenantID, projectID, filename, src)
	if err != nil || s.objects == nil {
		return path, err
	}
	if tenantID.IsZero() {
		_ = s.local.Delete(context.WithoutCancel(ctx), tenantID, projectID)
		return "", fmt.Errorf("%w: project archive tenant is required", shared.ErrValidation)
	}
	if err := s.copyToObjects(ctx, tenantID, projectID, path); err != nil {
		_ = s.local.Delete(context.WithoutCancel(ctx), tenantID, projectID)
		return "", err
	}
	return path, nil
}

func (s *Store) copyToObjects(ctx context.Context, tenantID, projectID shared.ID, path string) error {
	_, ext, ok := archiveName(filepath.Base(path))
	if !ok {
		return fmt.Errorf("%w: stored project archive has an unexpected name", shared.ErrValidation)
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open project archive for object storage: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat project archive for object storage: %w", err)
	}
	if err := s.objects.PutObject(ctx, Key(tenantID, projectID, ext), file, info.Size()); err != nil {
		return fmt.Errorf("copy project archive to object storage: %w", err)
	}
	return nil
}

// Delete removes the local archive and every possible object copy. Each is attempted.
func (s *Store) Delete(ctx context.Context, tenantID, projectID shared.ID) error {
	errs := []error{s.local.Delete(ctx, tenantID, projectID)}
	if s.objects != nil && !tenantID.IsZero() {
		for _, ext := range archiveExtensions {
			if err := s.objects.DeleteObject(ctx, Key(tenantID, projectID, ext)); err != nil && !errors.Is(err, shared.ErrNotFound) {
				errs = append(errs, fmt.Errorf("delete project archive object: %w", err))
			}
		}
	}
	return errors.Join(errs...)
}

// Acquirer fetches a Project archive the analysing host does not have. It must sit outside
// acquire.GuardPaths so the floor checks the fetched file, which lives in this host's upload
// directory.
type Acquirer struct {
	next     ports.Acquirer
	objects  ports.ObjectStore
	dir      string
	maxBytes int64
}

// NewAcquirer takes dir, the host's SYNAPSE_PROJECT_UPLOAD_DIR. A nil objects only replaces the
// floor's error for a missing upload with one that names the settings.
func NewAcquirer(next ports.Acquirer, objects ports.ObjectStore, dir string, maxBytes int64) (*Acquirer, error) {
	if next == nil {
		return nil, errors.New("project archive acquirer: next acquirer is required")
	}
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("project archive acquirer: SYNAPSE_PROJECT_UPLOAD_DIR is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("project archive acquirer: resolve SYNAPSE_PROJECT_UPLOAD_DIR: %w", err)
	}
	if maxBytes <= 0 || maxBytes > maxArchiveBytes {
		maxBytes = maxArchiveBytes
	}
	return &Acquirer{next: next, objects: objects, dir: abs, maxBytes: maxBytes}, nil
}

var _ ports.Acquirer = (*Acquirer)(nil)

// Acquire passes every request through unchanged except an archive whose recorded path is missing
// on this host and whose name is a Project upload. That one is read from object storage, scoped to
// the tenant in ctx, so a tenant can only ever receive its own Project's archive.
func (a *Acquirer) Acquire(ctx context.Context, request ports.AcquireRequest) (*ports.Workspace, error) {
	if request.Kind != ports.TargetArchive || request.ProjectSource != nil {
		return a.next.Acquire(ctx, request)
	}
	clean := filepath.Clean(strings.TrimSpace(request.Value))
	if !filepath.IsAbs(clean) {
		return a.next.Acquire(ctx, request)
	}
	if _, err := os.Lstat(clean); !errors.Is(err, os.ErrNotExist) {
		return a.next.Acquire(ctx, request)
	}
	projectID, ext, ok := archiveName(filepath.Base(clean))
	if !ok {
		return a.next.Acquire(ctx, request)
	}
	if a.objects == nil {
		return nil, fmt.Errorf("%w: the uploaded project archive is not on this host; mount SYNAPSE_PROJECT_UPLOAD_DIR from shared storage on the API and every worker, or configure object storage with SYNAPSE_BLOB_ENDPOINT", shared.ErrValidation)
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok || tenantID.IsZero() {
		return nil, fmt.Errorf("%w: tenant context is required to read an uploaded project archive", shared.ErrValidation)
	}
	path, cleanup, err := a.fetch(ctx, tenantID, projectID, ext)
	if err != nil {
		return nil, err
	}
	request.Value = path
	workspace, err := a.next.Acquire(ctx, request)
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	cleanupWorkspace := workspace.Cleanup
	workspace.Cleanup = func() error {
		var workspaceErr error
		if cleanupWorkspace != nil {
			workspaceErr = cleanupWorkspace()
		}
		return errors.Join(workspaceErr, cleanup())
	}
	return workspace, nil
}

func (a *Acquirer) fetch(ctx context.Context, tenantID, projectID shared.ID, ext string) (string, func() error, error) {
	reader, err := a.objects.OpenObject(ctx, Key(tenantID, projectID, ext))
	if errors.Is(err, shared.ErrNotFound) {
		return "", nil, fmt.Errorf("%w: the uploaded project archive is neither on this host nor in object storage; upload the archive again, or mount SYNAPSE_PROJECT_UPLOAD_DIR from shared storage on the API and every worker", shared.ErrValidation)
	}
	if err != nil {
		return "", nil, fmt.Errorf("open project archive in object storage: %w", err)
	}
	defer func() { _ = reader.Close() }()
	// The floor resolves its archive roots on every check, so the directory must exist before the
	// fetched file is handed on.
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		return "", nil, fmt.Errorf("create SYNAPSE_PROJECT_UPLOAD_DIR for a fetched project archive: %w", err)
	}
	tmp, err := os.CreateTemp(a.dir, ".fetch-*"+ext)
	if err != nil {
		return "", nil, fmt.Errorf("create fetched project archive: %w", err)
	}
	path := tmp.Name()
	cleanup := func() error {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	written, copyErr := io.Copy(tmp, io.LimitReader(reader, a.maxBytes+1))
	closeErr := tmp.Close()
	switch {
	case copyErr != nil:
		_ = cleanup()
		return "", nil, fmt.Errorf("fetch project archive: %w", copyErr)
	case closeErr != nil:
		_ = cleanup()
		return "", nil, fmt.Errorf("close fetched project archive: %w", closeErr)
	case written > a.maxBytes:
		_ = cleanup()
		return "", nil, fmt.Errorf("%w: project archive in object storage exceeds %d bytes", shared.ErrValidation, a.maxBytes)
	}
	return path, cleanup, nil
}
