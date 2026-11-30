package sourceartifact

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ObjectVerifier reads captures back from the object store after a restore (#1559 section 7). It reads
// with the same manifest and blob reads Objects.Load uses for the API, and applies the API's own check:
// the stored entry of each file must equal the entry the analysis records.
type ObjectVerifier struct {
	objects     *Objects
	concurrency int
}

var _ ports.ProjectSourceObjectVerifier = (*ObjectVerifier)(nil)

// NewObjectVerifier builds a verifier that reads at most concurrency blobs at once
// (DefaultRelocationConcurrency when non-positive). Memory is bounded by concurrency times the per-file
// limit. It never writes.
func NewObjectVerifier(objects *Objects, concurrency int) (*ObjectVerifier, error) {
	if objects == nil {
		return nil, fmt.Errorf("%w: source verification needs the object store", shared.ErrValidation)
	}
	if concurrency <= 0 {
		concurrency = DefaultRelocationConcurrency
	}
	return &ObjectVerifier{objects: objects, concurrency: concurrency}, nil
}

// VerifyObjects reads one manifest per side that lists an available file, then every available file's
// blob. A missing manifest counts once and its blobs are not read; a manifest that does not decode, whose
// digest does not match its content, or that lacks a recorded file's entry counts as mismatched.
func (v *ObjectVerifier) VerifyObjects(ctx context.Context, tenantID, projectID shared.ID, analysisID string, head, base projectanalysis.SourceManifest) (ports.SourceObjectCheck, error) {
	var check ports.SourceObjectCheck
	if tenantID.IsZero() {
		return check, fmt.Errorf("%w: source verification needs a tenant", shared.ErrValidation)
	}
	if err := validAnalysis(projectID, analysisID); err != nil {
		return check, err
	}
	for _, side := range []struct {
		name     string
		manifest projectanalysis.SourceManifest
	}{{"", head}, {"base", base}} {
		if !anyAvailable(side.manifest) {
			continue
		}
		objectBase := v.objects.analysisKey(tenantID, projectID, analysisID, side.name)
		stored, err := v.storedEntries(ctx, objectBase)
		switch {
		case errors.Is(err, shared.ErrNotFound):
			check.Missing++
			continue
		case errors.Is(err, projectanalysis.ErrSourceIntegrity):
			check.Mismatched++
			continue
		case err != nil:
			return check, fmt.Errorf("verify %s source: %w", sideName(side.name), err)
		}
		var mu sync.Mutex
		count := func(field *int) {
			mu.Lock()
			*field++
			mu.Unlock()
		}
		err = eachAvailableFile(ctx, v.concurrency, withValidDigests(side.manifest, func() { count(&check.Mismatched) }), func(file projectanalysis.SourceFile) error {
			count(&check.Checked)
			if entry, ok := stored[file.Path]; !ok || entry != file {
				count(&check.Mismatched)
				return nil
			}
			_, err := v.objects.readBlob(ctx, objectBase, file)
			switch {
			case err == nil:
			case errors.Is(err, errBlobMissing):
				count(&check.Missing)
			case errors.Is(err, projectanalysis.ErrSourceIntegrity):
				count(&check.Mismatched)
			default:
				return err
			}
			return nil
		})
		if err != nil {
			return check, fmt.Errorf("verify %s source: %w", sideName(side.name), err)
		}
	}
	return check, nil
}

// storedEntries reads the stored manifest at objectBase, as Objects.load does, and indexes its files by
// path. It returns shared.ErrNotFound when no manifest is stored.
func (v *ObjectVerifier) storedEntries(ctx context.Context, objectBase string) (map[string]projectanalysis.SourceFile, error) {
	data, err := v.objects.read(ctx, objectBase+"manifest.json", maxManifestBytes)
	if err != nil {
		return nil, err
	}
	var manifest projectanalysis.SourceManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, projectanalysis.ErrSourceIntegrity
	}
	if manifest.Digest != "" && manifest.Digest != manifest.ArtifactDigest() {
		return nil, projectanalysis.ErrSourceIntegrity
	}
	entries := make(map[string]projectanalysis.SourceFile, len(manifest.Files))
	for _, file := range manifest.Files {
		entries[file.Path] = file
	}
	return entries, nil
}

// LocalChecker reads captures in the local store without changing them, so an operator can tell a lost
// capture from an intact one before retiring it.
type LocalChecker struct {
	local       *Store
	concurrency int
}

var _ ports.ProjectSourceLocalChecker = (*LocalChecker)(nil)

// NewLocalChecker builds a checker that reads at most concurrency blobs at once
// (DefaultRelocationConcurrency when non-positive).
func NewLocalChecker(local *Store, concurrency int) (*LocalChecker, error) {
	if local == nil {
		return nil, fmt.Errorf("%w: a local source check needs the local store", shared.ErrValidation)
	}
	if concurrency <= 0 {
		concurrency = DefaultRelocationConcurrency
	}
	return &LocalChecker{local: local, concurrency: concurrency}, nil
}

// CheckLocal applies the rule CopyToObjects applies, so the two never disagree on whether a capture can move:
// every side that lists a file must have its local manifest, and every available file must read back.
func (c *LocalChecker) CheckLocal(ctx context.Context, tenantID, projectID shared.ID, analysisID string, head, base projectanalysis.SourceManifest) error {
	if tenantID.IsZero() {
		return fmt.Errorf("%w: a local source check needs a tenant", shared.ErrValidation)
	}
	if err := validAnalysis(projectID, analysisID); err != nil {
		return err
	}
	for _, side := range []struct {
		name     string
		manifest projectanalysis.SourceManifest
	}{{"", head}, {"base", base}} {
		if len(side.manifest.Files) == 0 {
			continue
		}
		root, err := c.local.sideRoot(tenantID, projectID, analysisID, side.name)
		if err != nil {
			return fmt.Errorf("check %s source: %w", sideName(side.name), err)
		}
		if err := eachAvailableFile(ctx, c.concurrency, side.manifest, func(file projectanalysis.SourceFile) error {
			_, err := c.local.readBlob(root, file)
			return err
		}); err != nil {
			return fmt.Errorf("check %s source: %w", sideName(side.name), err)
		}
	}
	return nil
}

func anyAvailable(manifest projectanalysis.SourceManifest) bool {
	for _, file := range manifest.Files {
		if file.Available {
			return true
		}
	}
	return false
}

// withValidDigests returns manifest without the available files whose digest is malformed, calling bad
// once for each: such an entry names no object, so it is a mismatch rather than a reason to stop.
func withValidDigests(manifest projectanalysis.SourceManifest, bad func()) projectanalysis.SourceManifest {
	out := projectanalysis.SourceManifest{Files: make([]projectanalysis.SourceFile, 0, len(manifest.Files))}
	for _, file := range manifest.Files {
		if file.Available && !validDigest(file.Digest) {
			bad()
			continue
		}
		out.Files = append(out.Files, file)
	}
	return out
}
