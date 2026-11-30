package sourceartifact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// retainedFromDir holds one empty object per relocated capture, named by the Unix second its source
// was first retained. CleanupExpired ages the capture by it while no other object of the capture is newer
// than the marker, so a copy never outlives the original and a later write is aged normally.
const retainedFromDir = "retained-from/"

// DefaultRelocationConcurrency bounds the blobs one copy reads and writes at once.
const DefaultRelocationConcurrency = 16

// Relocator copies captures from the local store into the object store for the backfill of #1559
// section 3. It never deletes or changes the local capture: the local bytes stay for the rollback window.
type Relocator struct {
	local       *Store
	objects     *Objects
	concurrency int
}

var _ ports.ProjectSourceCopier = (*Relocator)(nil)

// NewRelocator builds a copier that moves at most concurrency blobs at once (DefaultRelocationConcurrency
// when non-positive). Memory is bounded by concurrency times the per-file limit.
func NewRelocator(local *Store, objects *Objects, concurrency int) (*Relocator, error) {
	if local == nil || objects == nil {
		return nil, fmt.Errorf("%w: source relocation needs the local and the object store", shared.ErrValidation)
	}
	if concurrency <= 0 {
		concurrency = DefaultRelocationConcurrency
	}
	return &Relocator{local: local, objects: objects, concurrency: concurrency}, nil
}

// CopyToObjects writes the head and base manifests the analysis records, after the blobs they list read
// from the local store, then reads every blob back from the object store. Each local blob is checked
// against the recorded digest and size before it is written, so a copy can only hold what the analysis
// references. A side that lists no file has no bytes to move and is skipped. Every blob is written again
// on a rerun, so a copy that lost a blob is repaired.
func (r *Relocator) CopyToObjects(ctx context.Context, tenantID, projectID shared.ID, analysisID string, head, base projectanalysis.SourceManifest, retainedFrom time.Time) error {
	if tenantID.IsZero() {
		return fmt.Errorf("%w: source relocation needs a tenant", shared.ErrValidation)
	}
	if err := validAnalysis(projectID, analysisID); err != nil {
		return err
	}
	if retainedFrom.IsZero() {
		return fmt.Errorf("%w: relocation needs the time the source was first retained", shared.ErrValidation)
	}
	copied := false
	for _, side := range []struct {
		name     string
		manifest projectanalysis.SourceManifest
	}{{"", head}, {"base", base}} {
		if len(side.manifest.Files) == 0 {
			continue
		}
		localRoot, err := r.local.sideRoot(tenantID, projectID, analysisID, side.name)
		if err != nil {
			return fmt.Errorf("copy %s source: %w", sideName(side.name), err)
		}
		objectBase := r.objects.analysisKey(tenantID, projectID, analysisID, side.name)
		if err := r.copySide(ctx, localRoot, objectBase, side.manifest); err != nil {
			return fmt.Errorf("copy %s source: %w", sideName(side.name), err)
		}
		copied = true
	}
	if !copied {
		return nil
	}
	// The marker goes last and is rewritten on every copy, so it is never older than the blobs it ages.
	marker := r.objects.analysisKey(tenantID, projectID, analysisID, "") + retainedFromDir + strconv.FormatInt(retainedFrom.Unix(), 10)
	if err := r.objects.objects.DeleteObject(ctx, marker); err != nil && !errors.Is(err, shared.ErrNotFound) {
		return fmt.Errorf("refresh relocated source retention: %w", err)
	}
	if err := r.objects.creator.CreateObject(ctx, marker, bytes.NewReader(nil), 0); err != nil && !errors.Is(err, shared.ErrConflict) {
		return fmt.Errorf("mark relocated source retention: %w", err)
	}
	return nil
}

// copySide writes the blobs of manifest, then the manifest itself, then reads every blob back. A manifest
// already stored there must be identical; any other one is a conflict and nothing more is written. On a
// rerun over an identical manifest it verifies first and writes only the blobs that fail.
func (r *Relocator) copySide(ctx context.Context, localRoot, objectBase string, manifest projectanalysis.SourceManifest) error {
	if manifest.Digest != "" && manifest.Digest != manifest.ArtifactDigest() {
		return projectanalysis.ErrSourceIntegrity
	}
	manifestKey := objectBase + "manifest.json"
	existing, err := r.objects.read(ctx, manifestKey, maxManifestBytes)
	switch {
	case err == nil:
		if err := sameManifest(existing, manifest); err != nil {
			return err
		}
		missing, err := r.unverified(ctx, objectBase, manifest)
		if err != nil || len(missing.Files) == 0 {
			return err
		}
		manifest = missing // write and verify only what failed
	case !errors.Is(err, shared.ErrNotFound):
		return err
	}
	put := func(file projectanalysis.SourceFile) error {
		content, err := r.local.readBlob(localRoot, file)
		if err != nil {
			return fmt.Errorf("read local source: %w", err)
		}
		compressed, err := gzipBytes(content)
		if err != nil {
			return err
		}
		if err := r.objects.creator.CreateObject(ctx, objectBase+"blobs/"+file.Digest+".gz", bytes.NewReader(compressed), int64(len(compressed))); err != nil && !errors.Is(err, shared.ErrConflict) {
			return fmt.Errorf("put source blob: %w", err)
		}
		return nil
	}
	if err := r.eachAvailable(ctx, manifest, put); err != nil {
		return err
	}
	if existing == nil {
		data, err := json.Marshal(manifest)
		if err != nil {
			return fmt.Errorf("marshal source manifest: %w", err)
		}
		if err := r.objects.creator.CreateObject(ctx, manifestKey, bytes.NewReader(data), int64(len(data))); err != nil {
			if !errors.Is(err, shared.ErrConflict) {
				return fmt.Errorf("put source manifest: %w", err)
			}
			stored, readErr := r.objects.read(ctx, manifestKey, maxManifestBytes)
			if readErr != nil {
				return readErr
			}
			if err := sameManifest(stored, manifest); err != nil {
				return err
			}
		}
	}
	// The stored manifest is the recorded one, so each blob is checked against the record directly.
	return r.eachAvailable(ctx, manifest, func(file projectanalysis.SourceFile) error {
		if _, err := r.objects.readBlob(ctx, objectBase, file); err != nil {
			return fmt.Errorf("verify copied source: %w", err)
		}
		return nil
	})
}

// unverified returns the available files of manifest whose stored blob is missing. A blob that is present
// but wrong cannot be replaced by create-if-absent, so it fails the copy instead.
func (r *Relocator) unverified(ctx context.Context, objectBase string, manifest projectanalysis.SourceManifest) (projectanalysis.SourceManifest, error) {
	var (
		mu      sync.Mutex
		missing projectanalysis.SourceManifest
	)
	err := r.eachAvailable(ctx, manifest, func(file projectanalysis.SourceFile) error {
		_, err := r.objects.readBlob(ctx, objectBase, file)
		if err == nil {
			return nil
		}
		if errors.Is(err, errBlobMissing) {
			mu.Lock()
			missing.Files = append(missing.Files, file)
			mu.Unlock()
			return nil
		}
		return fmt.Errorf("verify copied source: %w", err)
	})
	return missing, err
}

// eachAvailable runs fn for every available file of manifest on at most r.concurrency goroutines and
// returns the first error; after an error no new file starts.
func (r *Relocator) eachAvailable(ctx context.Context, manifest projectanalysis.SourceManifest, fn func(projectanalysis.SourceFile) error) error {
	return eachAvailableFile(ctx, r.concurrency, manifest, fn)
}

// eachAvailableFile runs fn for every available file of manifest on at most concurrency goroutines and
// returns the first error; after an error no new file starts. A file whose digest is malformed stops the
// walk with projectanalysis.ErrSourceIntegrity.
func eachAvailableFile(ctx context.Context, concurrency int, manifest projectanalysis.SourceManifest, fn func(projectanalysis.SourceFile) error) error {
	if concurrency <= 0 {
		concurrency = DefaultRelocationConcurrency
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	files := make(chan projectanalysis.SourceFile)
	var (
		wait     sync.WaitGroup
		once     sync.Once
		firstErr error
	)
	for range concurrency {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for file := range files {
				if err := fn(file); err != nil {
					once.Do(func() { firstErr = err; cancel() })
				}
			}
		}()
	}
	for _, file := range manifest.Files {
		if !file.Available {
			continue
		}
		if !validDigest(file.Digest) {
			once.Do(func() { firstErr = projectanalysis.ErrSourceIntegrity; cancel() })
			break
		}
		select {
		case files <- file:
			continue
		case <-ctx.Done():
		}
		break
	}
	close(files)
	wait.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// DiscardCopy removes every object of one analysis. The caller uses it only after the analysis row is
// gone, so nothing can reference the copy.
func (r *Relocator) DiscardCopy(ctx context.Context, tenantID, projectID shared.ID, analysisID string) error {
	return r.objects.DeleteAnalysis(ctx, tenantID, projectID, analysisID)
}

func sideName(side string) string {
	if side == "" {
		return "head"
	}
	return side
}

func sameManifest(stored []byte, want projectanalysis.SourceManifest) error {
	var got projectanalysis.SourceManifest
	if err := json.Unmarshal(stored, &got); err != nil {
		return projectanalysis.ErrSourceIntegrity
	}
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(want)
	if !bytes.Equal(gotJSON, wantJSON) {
		return fmt.Errorf("%w: a different source manifest is already stored", shared.ErrConflict)
	}
	return nil
}

// retainedFromKey parses "<analysis prefix>retained-from/<unix>" into the time it names, without
// allocating: the sweep calls it for every object in the store.
func retainedFromKey(analysis, key string) (time.Time, bool) {
	if len(key) <= len(analysis) || !strings.HasPrefix(key[len(analysis):], retainedFromDir) {
		return time.Time{}, false
	}
	seconds, err := strconv.ParseInt(key[len(analysis)+len(retainedFromDir):], 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}
