package sourceartifact

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// maxManifestBytes bounds a manifest read; a manifest lists at most maxFiles entries.
const maxManifestBytes = int64(64 << 20)

// Objects keeps captured Project source in an object store (#1559 section 3), so a worker that captures
// the source and the API that serves it no longer share a filesystem. It applies the same retention
// policy as the local Store and keeps the same layout under a key prefix:
//
//	<prefix>/v2/t-<sha256(tenant)>/p-<sha256(project)>/a-<sha256(analysis)>/manifest.json
//	                                                                  .../blobs/<digest>.gz
//	                                                                  .../base/manifest.json
//	                                                                  .../base/blobs/<digest>.gz
//
// Blobs are written first and the manifest last, so a reader never sees a manifest whose blobs are
// missing; a manifest that already exists means the analysis is already retained.
type Objects struct {
	objects   ports.ObjectStore
	lister    ports.ObjectLister
	creator   ports.ObjectCreator
	prefix    string
	limits    limits
	retention time.Duration
}

var _ ports.ProjectSourceArtifactStore = (*Objects)(nil)

// NewObjects builds an object-backed source store. The store must list, because deleting or expiring an
// analysis removes every object under its prefix, and must create-if-absent, because the manifest is the
// publication's single claim.
func NewObjects(objects ports.ObjectStore, prefix string, maxFileBytes int64, maxFiles int, maxBytes int64) (*Objects, error) {
	lister, listOK := objects.(ports.ObjectLister)
	creator, createOK := objects.(ports.ObjectCreator)
	if objects == nil || !listOK || !createOK {
		return nil, fmt.Errorf("%w: source artifact object store must support listing and create-if-absent", shared.ErrValidation)
	}
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	if prefix == "" || path.Clean(prefix) != prefix || strings.HasPrefix(prefix, ".") {
		return nil, fmt.Errorf("%w: source artifact object prefix is invalid", shared.ErrValidation)
	}
	return &Objects{objects: objects, lister: lister, creator: creator, prefix: prefix, limits: newLimits(maxFileBytes, maxFiles, maxBytes)}, nil
}

// SetRetention expires captures older than retention on each write. Non-positive disables it.
func (o *Objects) SetRetention(retention time.Duration) {
	if retention < 0 {
		retention = 0
	}
	o.retention = retention
}

func (o *Objects) root() string { return o.prefix + "/v2/" }

func (o *Objects) projectKey(tenantID, projectID shared.ID) string {
	return o.root() + "t-" + hashID(tenantID.String()) + "/p-" + hashID(projectID.String()) + "/"
}

func (o *Objects) analysisKey(tenantID, projectID shared.ID, analysisID, side string) string {
	key := o.projectKey(tenantID, projectID) + "a-" + hashID(analysisID) + "/"
	if side != "" {
		key += side + "/"
	}
	return key
}

func validAnalysis(projectID shared.ID, analysisID string) error {
	if projectID.IsZero() || strings.TrimSpace(analysisID) == "" {
		return fmt.Errorf("%w: source capture context is required", shared.ErrValidation)
	}
	return nil
}

func (o *Objects) beforeWrite(ctx context.Context) error {
	if o.retention <= 0 {
		return nil
	}
	if err := o.CleanupExpired(ctx, time.Now().Add(-o.retention)); err != nil {
		return fmt.Errorf("clean expired source artifacts: %w", err)
	}
	return nil
}

// publish writes the blobs collect produces, then claims the capture by creating its manifest. Blobs are
// content-addressed and created only if absent, so a publication deletes on failure only the blobs it
// created itself, and when another publication won the manifest, only those the winner does not list.
func (o *Objects) publish(ctx context.Context, base string, collect func(put func(string, []byte) error) (projectanalysis.SourceManifest, error)) (projectanalysis.SourceManifest, error) {
	manifestKey := base + "manifest.json"
	if exists, err := o.exists(ctx, manifestKey); err != nil {
		return projectanalysis.SourceManifest{}, err
	} else if exists {
		return projectanalysis.SourceManifest{}, shared.ErrConflict
	}
	seen := map[string]bool{}
	created := map[string]bool{}
	cleanup := func(keep map[string]bool) {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		for key := range created {
			if !keep[key] {
				_ = o.objects.DeleteObject(cleanupCtx, key)
			}
		}
	}
	manifest, err := collect(func(digest string, data []byte) error {
		key := base + "blobs/" + digest + ".gz"
		if seen[key] {
			return nil
		}
		seen[key] = true
		compressed, err := gzipBytes(data)
		if err != nil {
			return err
		}
		switch err := o.creator.CreateObject(ctx, key, bytes.NewReader(compressed), int64(len(compressed))); {
		case err == nil:
			created[key] = true
		case errors.Is(err, shared.ErrConflict):
		default:
			return fmt.Errorf("put source blob: %w", err)
		}
		return nil
	})
	if err != nil {
		cleanup(nil)
		return projectanalysis.SourceManifest{}, err
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		cleanup(nil)
		return projectanalysis.SourceManifest{}, fmt.Errorf("marshal source manifest: %w", err)
	}
	if err := o.creator.CreateObject(ctx, manifestKey, bytes.NewReader(data), int64(len(data))); err != nil {
		if errors.Is(err, shared.ErrConflict) {
			if keep, known := o.blobKeysOf(ctx, base); known {
				cleanup(keep)
			}
			return projectanalysis.SourceManifest{}, shared.ErrConflict
		}
		cleanup(nil)
		return projectanalysis.SourceManifest{}, fmt.Errorf("put source manifest: %w", err)
	}
	return manifest, nil
}

// blobKeysOf lists the blob keys the stored manifest under base references. known is false when the
// manifest cannot be read, and the caller then deletes nothing it cannot prove unused.
func (o *Objects) blobKeysOf(ctx context.Context, base string) (map[string]bool, bool) {
	data, err := o.read(ctx, base+"manifest.json", maxManifestBytes)
	var manifest projectanalysis.SourceManifest
	if err != nil || json.Unmarshal(data, &manifest) != nil {
		return nil, false
	}
	keep := map[string]bool{}
	for _, file := range manifest.Files {
		if file.Available {
			keep[base+"blobs/"+file.Digest+".gz"] = true
		}
	}
	return keep, true
}

// Capture retains the analyzed source tree.
func (o *Objects) Capture(ctx context.Context, tenantID, projectID shared.ID, analysisID, sourceDir string) (projectanalysis.SourceCapture, error) {
	unavailable := func(reason projectanalysis.UnavailableReason) projectanalysis.SourceCapture {
		return projectanalysis.SourceCapture{Capabilities: unavailableCapabilities(reason)}
	}
	if err := validAnalysis(projectID, analysisID); err != nil || strings.TrimSpace(sourceDir) == "" {
		return unavailable(projectanalysis.UnavailableCaptureFailed), fmt.Errorf("%w: source capture context is required", shared.ErrValidation)
	}
	if err := o.beforeWrite(ctx); err != nil {
		return unavailable(projectanalysis.UnavailableCaptureFailed), err
	}
	manifest, err := o.publish(ctx, o.analysisKey(tenantID, projectID, analysisID, ""), func(put func(string, []byte) error) (projectanalysis.SourceManifest, error) {
		return o.limits.collectTree(ctx, sourceDir, put)
	})
	if errors.Is(err, shared.ErrConflict) {
		return unavailable(projectanalysis.UnavailableAlreadyRetained), shared.ErrConflict
	}
	if err != nil {
		return unavailable(projectanalysis.UnavailableCaptureFailed), fmt.Errorf("capture project source: %w", err)
	}
	return projectanalysis.SourceCapture{Capabilities: availableCapabilities(), Manifest: manifest}, nil
}

// CaptureBase retains the base-side files of a comparison.
func (o *Objects) CaptureBase(ctx context.Context, tenantID, projectID shared.ID, analysisID string, files map[string][]byte) (projectanalysis.SourceManifest, error) {
	if err := validAnalysis(projectID, analysisID); err != nil {
		return projectanalysis.SourceManifest{}, err
	}
	if err := o.beforeWrite(ctx); err != nil {
		return projectanalysis.SourceManifest{}, err
	}
	probe, err := o.limits.collectFiles(ctx, files, func(string, []byte) error { return nil })
	if err != nil {
		return projectanalysis.SourceManifest{}, err
	}
	if len(probe.Files) == 0 && !probe.Truncated {
		return probe, nil
	}
	return o.publish(ctx, o.analysisKey(tenantID, projectID, analysisID, "base"), func(put func(string, []byte) error) (projectanalysis.SourceManifest, error) {
		return o.limits.collectFiles(ctx, files, put)
	})
}

// Load returns one retained head-side file after verifying its digest and size.
func (o *Objects) Load(ctx context.Context, tenantID, projectID shared.ID, analysisID, filePath string) ([]byte, projectanalysis.SourceFile, error) {
	return o.load(ctx, tenantID, projectID, analysisID, "", filePath)
}

// LoadBase returns one retained base-side file.
func (o *Objects) LoadBase(ctx context.Context, tenantID, projectID shared.ID, analysisID, filePath string) ([]byte, projectanalysis.SourceFile, error) {
	return o.load(ctx, tenantID, projectID, analysisID, "base", filePath)
}

func (o *Objects) load(ctx context.Context, tenantID, projectID shared.ID, analysisID, side, filePath string) ([]byte, projectanalysis.SourceFile, error) {
	if err := validAnalysis(projectID, analysisID); err != nil {
		return nil, projectanalysis.SourceFile{}, err
	}
	canonical, err := measure.CanonicalPath(filePath)
	if err != nil || canonical == "" || canonical != filePath {
		return nil, projectanalysis.SourceFile{}, fmt.Errorf("%w: source path is invalid", shared.ErrValidation)
	}
	base := o.analysisKey(tenantID, projectID, analysisID, side)
	manifestData, err := o.read(ctx, base+"manifest.json", maxManifestBytes)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, projectanalysis.SourceFile{}, ErrNotRetained
	}
	if err != nil {
		return nil, projectanalysis.SourceFile{}, err
	}
	var manifest projectanalysis.SourceManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return nil, projectanalysis.SourceFile{}, projectanalysis.ErrSourceIntegrity
	}
	if manifest.Digest != "" && manifest.Digest != manifest.ArtifactDigest() {
		return nil, projectanalysis.SourceFile{}, projectanalysis.ErrSourceIntegrity
	}
	for _, file := range manifest.Files {
		if file.Path != canonical {
			continue
		}
		if !file.Available {
			switch file.Reason {
			case projectanalysis.UnavailableBinary, projectanalysis.UnavailableNonUTF8:
				return nil, file, projectanalysis.ErrSourceUnsupported
			case projectanalysis.UnavailableLimitExceeded:
				return nil, file, projectanalysis.ErrSourceLimit
			default:
				return nil, file, ErrNotRetained
			}
		}
		if !validDigest(file.Digest) {
			return nil, projectanalysis.SourceFile{}, projectanalysis.ErrSourceIntegrity
		}
		compressed, err := o.read(ctx, base+"blobs/"+file.Digest+".gz", o.limits.maxFileBytes*2+(1<<20))
		if errors.Is(err, shared.ErrNotFound) {
			return nil, projectanalysis.SourceFile{}, projectanalysis.ErrSourceIntegrity
		}
		if err != nil {
			return nil, projectanalysis.SourceFile{}, err
		}
		data, err := gunzipBytes(compressed, o.limits.maxFileBytes)
		if err != nil {
			return nil, projectanalysis.SourceFile{}, projectanalysis.ErrSourceIntegrity
		}
		digest := sha256.Sum256(data)
		if hex.EncodeToString(digest[:]) != file.Digest || int64(len(data)) != file.Bytes {
			return nil, projectanalysis.SourceFile{}, ErrIntegrity
		}
		return data, file, nil
	}
	return nil, projectanalysis.SourceFile{}, ErrNotRetained
}

// DeleteAnalysis removes every object of one analysis capture.
func (o *Objects) DeleteAnalysis(ctx context.Context, tenantID, projectID shared.ID, analysisID string) error {
	if err := validAnalysis(projectID, analysisID); err != nil {
		return err
	}
	return o.deletePrefix(ctx, o.analysisKey(tenantID, projectID, analysisID, ""))
}

// DeleteProject removes every capture of a Project.
func (o *Objects) DeleteProject(ctx context.Context, tenantID, projectID shared.ID) error {
	if projectID.IsZero() {
		return fmt.Errorf("%w: source capture context is required", shared.ErrValidation)
	}
	return o.deletePrefix(ctx, o.projectKey(tenantID, projectID))
}

// CleanupExpired removes each analysis capture whose newest object is older than before. A capture that
// died before its manifest was written is removed the same way once it is old enough.
func (o *Objects) CleanupExpired(ctx context.Context, before time.Time) error {
	objects, err := o.lister.ListObjects(ctx, o.root())
	if err != nil {
		return fmt.Errorf("list source artifacts: %w", err)
	}
	newest := map[string]time.Time{}
	for _, object := range objects {
		analysis := analysisPrefix(o.root(), object.Key)
		if analysis == "" {
			continue
		}
		if object.Modified.After(newest[analysis]) {
			newest[analysis] = object.Modified
		}
	}
	for analysis, at := range newest {
		if at.Before(before) {
			if err := o.deletePrefix(ctx, analysis); err != nil {
				return err
			}
		}
	}
	return nil
}

// analysisPrefix returns "<root>t-x/p-y/a-z/" for a key below one analysis, or "".
func analysisPrefix(root, key string) string {
	rest, ok := strings.CutPrefix(key, root)
	if !ok {
		return ""
	}
	parts := strings.SplitN(rest, "/", 4)
	if len(parts) < 4 || !strings.HasPrefix(parts[0], "t-") || !strings.HasPrefix(parts[1], "p-") || !strings.HasPrefix(parts[2], "a-") {
		return ""
	}
	return root + parts[0] + "/" + parts[1] + "/" + parts[2] + "/"
}

func (o *Objects) deletePrefix(ctx context.Context, prefix string) error {
	objects, err := o.lister.ListObjects(ctx, prefix)
	if err != nil {
		return fmt.Errorf("list source artifacts: %w", err)
	}
	// The manifests go first, so a reader racing the delete sees the capture as not retained rather
	// than as a manifest whose blobs are vanishing.
	for pass := 0; pass < 2; pass++ {
		for _, object := range objects {
			if strings.HasSuffix(object.Key, "manifest.json") != (pass == 0) {
				continue
			}
			if err := o.objects.DeleteObject(ctx, object.Key); err != nil && !errors.Is(err, shared.ErrNotFound) {
				return fmt.Errorf("delete source artifact: %w", err)
			}
		}
	}
	return nil
}

func (o *Objects) exists(ctx context.Context, key string) (bool, error) {
	reader, err := o.objects.OpenObject(ctx, key)
	if errors.Is(err, shared.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, projectanalysis.ErrSourceTransient
	}
	_ = reader.Close()
	return true, nil
}

func (o *Objects) read(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	reader, err := o.objects.OpenObject(ctx, key)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, projectanalysis.ErrSourceTransient
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, projectanalysis.ErrSourceTransient
	}
	if int64(len(data)) > maxBytes {
		return nil, projectanalysis.ErrSourceIntegrity
	}
	return data, nil
}

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(data); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gunzipBytes(data []byte, maxBytes int64) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	out, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > maxBytes {
		return nil, projectanalysis.ErrSourceIntegrity
	}
	return out, nil
}

var _ ports.ProjectSourceArtifactPublisher = (*Objects)(nil)

// PublishArchive consumes an untrusted tar stream of a CI analysis's source into the object store under
// the same policy as the local store. The manifest is written last; an existing manifest refuses the
// publication.
func (o *Objects) PublishArchive(ctx context.Context, tenantID, projectID shared.ID, analysisID string, writer projectanalysis.SourceWriter, allowedPaths []string, src io.Reader) (projectanalysis.SourceCapture, error) {
	unavailable := func(reason projectanalysis.UnavailableReason) projectanalysis.SourceCapture {
		return projectanalysis.SourceCapture{Capabilities: unavailableCapabilities(reason)}
	}
	if err := validAnalysis(projectID, analysisID); err != nil {
		return unavailable(projectanalysis.UnavailableCaptureFailed), err
	}
	if err := o.beforeWrite(ctx); err != nil {
		return unavailable(projectanalysis.UnavailableCaptureFailed), err
	}
	if err := writer.Validate(); err != nil {
		return unavailable(projectanalysis.UnavailableCaptureFailed), fmt.Errorf("%w: %v", shared.ErrValidation, err)
	}
	if src == nil {
		return unavailable(projectanalysis.UnavailableCaptureFailed), fmt.Errorf("%w: source archive is required", shared.ErrValidation)
	}
	allowed, err := allowedArchivePaths(allowedPaths)
	if err != nil {
		return unavailable(projectanalysis.UnavailableCaptureFailed), err
	}
	if len(allowed) == 0 {
		return unavailable(projectanalysis.UnavailableNotRetained), fmt.Errorf("%w: analysis has no retainable source files", shared.ErrValidation)
	}
	reason := projectanalysis.UnavailableCaptureFailed
	manifest, err := o.publish(ctx, o.analysisKey(tenantID, projectID, analysisID, ""), func(put func(string, []byte) error) (projectanalysis.SourceManifest, error) {
		manifest, why, err := o.limits.collectArchive(ctx, writer, allowed, src, put)
		if err != nil {
			reason = why
			return projectanalysis.SourceManifest{}, err
		}
		manifest.SetArtifactDigest()
		return manifest, nil
	})
	if errors.Is(err, shared.ErrConflict) {
		return unavailable(projectanalysis.UnavailableAlreadyRetained), shared.ErrConflict
	}
	if err != nil {
		return unavailable(reason), err
	}
	return projectanalysis.SourceCapture{Capabilities: availableCapabilities(), Manifest: manifest}, nil
}

// DiscardPublished removes a capture claimed by PublishArchive, the compensation for a failed
// analysis-and-audit commit.
func (o *Objects) DiscardPublished(ctx context.Context, tenantID, projectID shared.ID, analysisID string) error {
	if err := validAnalysis(projectID, analysisID); err != nil {
		return err
	}
	return o.deletePrefix(ctx, o.analysisKey(tenantID, projectID, analysisID, ""))
}
