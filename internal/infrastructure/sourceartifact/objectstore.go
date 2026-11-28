package sourceartifact

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// errBlobMissing is the integrity failure of a manifest whose blob is absent, distinguished so a relocation
// rerun can write it again.
var errBlobMissing = fmt.Errorf("%w: source blob is missing", projectanalysis.ErrSourceIntegrity)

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
	cleanupMu   sync.Mutex
	lastCleanup time.Time
	objects     ports.ObjectStore
	lister      ports.ObjectLister
	creator     ports.ObjectCreator
	prefix      string
	limits      limits
	retention   time.Duration
	// sweepFailed receives the error of a background retention sweep; nil drops it.
	sweepFailed func(error)
	// sweepCursor is where the next sweep resumes, after the last capture a sweep settled; guarded by
	// cleanupMu. Empty starts from the beginning.
	sweepCursor string
}

var _ ports.ProjectSourceArtifactStore = (*Objects)(nil)

// Backend reports that this store holds captures in an object store.
func (o *Objects) Backend() string { return projectanalysis.SourceBackendObject }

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

// SetSweepErrorHandler receives the error of each failed background retention sweep, which no caller
// waits for. The composition root logs it.
func (o *Objects) SetSweepErrorHandler(handle func(error)) { o.sweepFailed = handle }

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

// cleanupInterval bounds how often a process sweeps expired captures from its write path: a sweep lists
// every capture of every tenant, so running it on each write would let one tenant's publications load the
// object store for all.
const cleanupInterval = time.Hour

// beforeWrite expires old captures at most once per cleanupInterval. A failed sweep never fails the write;
// the next interval retries it.
func (o *Objects) beforeWrite(ctx context.Context) error {
	if o.retention <= 0 {
		return nil
	}
	o.cleanupMu.Lock()
	due := time.Since(o.lastCleanup) >= cleanupInterval
	if due {
		o.lastCleanup = time.Now()
	}
	o.cleanupMu.Unlock()
	if due {
		// The sweep lists every capture of every tenant, so it runs in the background and never holds up
		// the write that triggered it.
		go func() {
			sweepCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
			defer cancel()
			if err := o.CleanupExpired(sweepCtx, time.Now().Add(-o.retention)); err != nil && o.sweepFailed != nil {
				o.sweepFailed(err)
			}
		}()
	}
	return nil
}

// publish writes the blobs collect produces, then claims the capture by creating its manifest. It never
// deletes a blob: blobs are content-addressed under the analysis, so a blob this attempt created may be
// the one a concurrent publication's manifest lists, and no attempt can tell. Blobs of an attempt that
// never wrote its manifest stay until retention expires the analysis prefix.
func (o *Objects) publish(ctx context.Context, base string, collect func(put func(string, []byte) error) (projectanalysis.SourceManifest, error)) (projectanalysis.SourceManifest, error) {
	manifestKey := base + "manifest.json"
	if exists, err := o.exists(ctx, manifestKey); err != nil {
		return projectanalysis.SourceManifest{}, err
	} else if exists {
		return projectanalysis.SourceManifest{}, shared.ErrConflict
	}
	seen := map[string]bool{}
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
		if err := o.creator.CreateObject(ctx, key, bytes.NewReader(compressed), int64(len(compressed))); err != nil && !errors.Is(err, shared.ErrConflict) {
			return fmt.Errorf("put source blob: %w", err)
		}
		return nil
	})
	if err != nil {
		return projectanalysis.SourceManifest{}, err
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		return projectanalysis.SourceManifest{}, fmt.Errorf("marshal source manifest: %w", err)
	}
	if err := o.creator.CreateObject(ctx, manifestKey, bytes.NewReader(data), int64(len(data))); err != nil {
		if errors.Is(err, shared.ErrConflict) {
			return projectanalysis.SourceManifest{}, shared.ErrConflict
		}
		return projectanalysis.SourceManifest{}, fmt.Errorf("put source manifest: %w", err)
	}
	return manifest, nil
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
	base := o.analysisKey(tenantID, projectID, analysisID, "")
	manifest, err := o.publish(ctx, base, func(put func(string, []byte) error) (projectanalysis.SourceManifest, error) {
		return o.limits.collectTree(ctx, sourceDir, put)
	})
	if errors.Is(err, shared.ErrConflict) {
		// Captures are create-only, as in the local store: a redelivered job may capture a tree that
		// changed, and must not be told the earlier bytes are its source.
		return unavailable(projectanalysis.UnavailableAlreadyRetained), shared.ErrConflict
	}
	if err != nil {
		return unavailable(projectanalysis.UnavailableCaptureFailed), fmt.Errorf("capture project source: %w", err)
	}
	return projectanalysis.SourceCapture{Capabilities: availableCapabilities(), Manifest: manifest, Backend: projectanalysis.SourceBackendObject}, nil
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
	base := o.analysisKey(tenantID, projectID, analysisID, "base")
	return o.publish(ctx, base, func(put func(string, []byte) error) (projectanalysis.SourceManifest, error) {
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
		data, err := o.readBlob(ctx, base, file)
		if err != nil {
			return nil, projectanalysis.SourceFile{}, err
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

// CleanupExpired removes each analysis capture whose newest object is older than before, or, for a
// capture the backfill relocated, whose source was first retained before it. A capture that died before
// its manifest was written is removed the same way once it is old enough.
//
// The objects of one capture are contiguous in key order, so the sweep streams the listing and settles
// each capture when its prefix ends: memory stays O(1) in the store's size. A sweep cut short by its
// context resumes after the last capture it settled, so a store too large for one sweep is still covered
// across several.
func (o *Objects) CleanupExpired(ctx context.Context, before time.Time) error {
	o.cleanupMu.Lock()
	startAfter := o.sweepCursor
	o.cleanupMu.Unlock()
	var (
		group      captureAge
		deleteErrs []error
	)
	// settle decides the capture whose objects just ended. A capture that cannot be deleted is reported
	// and passed over, so one stuck capture never stops the sweep; the next full pass tries it again.
	settle := func() {
		if group.prefix == "" {
			return
		}
		if group.expiredBefore(before) {
			if err := o.deletePrefix(ctx, group.prefix); err != nil {
				deleteErrs = append(deleteErrs, err)
			}
		}
		o.cleanupMu.Lock()
		o.sweepCursor = afterPrefix(group.prefix)
		o.cleanupMu.Unlock()
		group = captureAge{}
	}
	err := o.walk(ctx, o.root(), startAfter, func(object ports.ObjectInfo) error {
		analysis := analysisPrefix(o.root(), object.Key)
		if analysis == "" {
			return nil
		}
		if analysis != group.prefix {
			settle()
			if err := ctx.Err(); err != nil {
				return err
			}
			group.prefix = analysis
		}
		group.add(object)
		return nil
	})
	if err != nil {
		return fmt.Errorf("sweep source artifacts: %w", errors.Join(append(deleteErrs, err)...))
	}
	settle()
	o.cleanupMu.Lock()
	o.sweepCursor = "" // a complete pass: the next one starts over, retrying what failed
	o.cleanupMu.Unlock()
	if err := errors.Join(deleteErrs...); err != nil {
		return fmt.Errorf("sweep source artifacts: %w", err)
	}
	return nil
}

// captureAge accumulates one capture's objects. newest ignores the retained-from marker; the marker
// records its original time and when it was written. A relocated capture ages from its original time
// only while nothing in it is newer than its marker, so a write after the relocation ages it normally.
type captureAge struct {
	prefix          string
	newest          time.Time
	hasObject       bool
	hasMarker       bool
	markerOriginal  time.Time
	markerWrittenAt time.Time
}

func (c *captureAge) add(object ports.ObjectInfo) {
	if original, ok := retainedFromKey(c.prefix, object.Key); ok {
		if !c.hasMarker || object.Modified.After(c.markerWrittenAt) {
			c.hasMarker, c.markerOriginal, c.markerWrittenAt = true, original, object.Modified
		}
		return
	}
	if !c.hasObject || object.Modified.After(c.newest) {
		c.hasObject, c.newest = true, object.Modified
	}
}

func (c captureAge) expiredBefore(before time.Time) bool {
	at := c.newest
	if !c.hasObject {
		at = c.markerWrittenAt // a capture left with only its marker
	}
	if c.hasMarker && !at.After(c.markerWrittenAt) && c.markerOriginal.Before(at) {
		at = c.markerOriginal
	}
	return at.Before(before)
}

// afterPrefix is the smallest key greater than every key under prefix, which ends in "/": a walk that
// starts after it skips the whole capture.
func afterPrefix(prefix string) string {
	return prefix[:len(prefix)-1] + string(rune('/'+1))
}

// walk streams the objects under prefix after startAfter in key order: natively when the store can,
// otherwise from one listing.
func (o *Objects) walk(ctx context.Context, prefix, startAfter string, fn func(ports.ObjectInfo) error) error {
	if walker, ok := o.objects.(ports.ObjectWalker); ok {
		return walker.WalkObjects(ctx, prefix, startAfter, fn)
	}
	objects, err := o.lister.ListObjects(ctx, prefix)
	if err != nil {
		return err
	}
	sort.Slice(objects, func(i, j int) bool { return objects[i].Key < objects[j].Key })
	for _, object := range objects {
		if object.Key <= startAfter {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(object); err != nil {
			return err
		}
	}
	return nil
}

// analysisPrefix returns "<root>t-x/p-y/a-z/" for a key below one analysis, or "".
func analysisPrefix(root, key string) string {
	if !strings.HasPrefix(key, root) {
		return ""
	}
	end := len(root)
	for _, want := range []string{"t-", "p-", "a-"} {
		if !strings.HasPrefix(key[end:], want) {
			return ""
		}
		slash := strings.IndexByte(key[end:], '/')
		if slash < 0 {
			return ""
		}
		end += slash + 1
	}
	return key[:end]
}

func (o *Objects) deletePrefix(ctx context.Context, prefix string) error {
	objects, err := o.lister.ListObjects(ctx, prefix)
	if err != nil {
		return fmt.Errorf("list source artifacts: %w", err)
	}
	// The manifests go first, so a reader racing the delete sees the capture as not retained rather
	// than as a manifest whose blobs are vanishing.
	if batch, ok := o.objects.(ports.ObjectBatchDeleter); ok {
		var manifests, rest []string
		for _, object := range objects {
			if strings.HasSuffix(object.Key, "manifest.json") {
				manifests = append(manifests, object.Key)
			} else {
				rest = append(rest, object.Key)
			}
		}
		for _, keys := range [][]string{manifests, rest} {
			if len(keys) == 0 {
				continue
			}
			if err := batch.DeleteObjects(ctx, keys); err != nil {
				return fmt.Errorf("delete source artifacts: %w", err)
			}
		}
		return nil
	}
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

// readBlob reads the blob of one available file under base and checks it against the file's digest and
// size.
func (o *Objects) readBlob(ctx context.Context, base string, file projectanalysis.SourceFile) ([]byte, error) {
	if !validDigest(file.Digest) {
		return nil, projectanalysis.ErrSourceIntegrity
	}
	compressed, err := o.read(ctx, base+"blobs/"+file.Digest+".gz", o.limits.maxFileBytes*2+(1<<20))
	if errors.Is(err, shared.ErrNotFound) {
		return nil, errBlobMissing
	}
	if err != nil {
		return nil, err
	}
	data, err := gunzipBytes(compressed, o.limits.maxFileBytes)
	if err != nil {
		return nil, projectanalysis.ErrSourceIntegrity
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != file.Digest || int64(len(data)) != file.Bytes {
		return nil, ErrIntegrity
	}
	return data, nil
}

func (o *Objects) exists(ctx context.Context, key string) (bool, error) {
	reader, err := o.objects.OpenObject(ctx, key)
	if errors.Is(err, shared.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: %v", projectanalysis.ErrSourceTransient, err)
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
		return nil, fmt.Errorf("%w: %v", projectanalysis.ErrSourceTransient, err)
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", projectanalysis.ErrSourceTransient, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, projectanalysis.ErrSourceIntegrity
	}
	return data, nil
}

// gzipWriters reuses compressors: a new gzip.Writer allocates about a megabyte of tables, once per blob.
var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	writer := gzipWriters.Get().(*gzip.Writer)
	defer gzipWriters.Put(writer)
	writer.Reset(&buf)
	if _, err := writer.Write(data); err != nil {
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
	return projectanalysis.SourceCapture{Capabilities: availableCapabilities(), Manifest: manifest, Backend: projectanalysis.SourceBackendObject}, nil
}

// DiscardPublished removes a capture claimed by PublishArchive, the compensation for a failed
// analysis-and-audit commit.
func (o *Objects) DiscardPublished(ctx context.Context, tenantID, projectID shared.ID, analysisID, manifestDigest string) error {
	if err := validAnalysis(projectID, analysisID); err != nil {
		return err
	}
	base := o.analysisKey(tenantID, projectID, analysisID, "")
	data, err := o.read(ctx, base+"manifest.json", maxManifestBytes)
	if errors.Is(err, shared.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var stored projectanalysis.SourceManifest
	if json.Unmarshal(data, &stored) != nil || stored.Digest != manifestDigest {
		return nil // another publication's capture: not ours to discard
	}
	return o.deletePrefix(ctx, base)
}

// VerifyCreateIfAbsent proves the object store refuses a second create of one key. A capture's manifest
// is its only claim, so a store that silently overwrites (an S3-compatible server that ignores
// If-None-Match) would let two publications both believe they won and one discard the other's bytes.
func (o *Objects) VerifyCreateIfAbsent(ctx context.Context) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	key := o.prefix + "/probe/" + hex.EncodeToString(nonce[:])
	defer func() { _ = o.objects.DeleteObject(context.WithoutCancel(ctx), key) }()
	if err := o.creator.CreateObject(ctx, key, bytes.NewReader([]byte("1")), 1); err != nil {
		return fmt.Errorf("probe create-if-absent: %w", err)
	}
	if err := o.creator.CreateObject(ctx, key, bytes.NewReader([]byte("2")), 1); !errors.Is(err, shared.ErrConflict) {
		return fmt.Errorf("object store does not refuse a second create of one key (got %v); it cannot hold Project source", err)
	}
	return nil
}
