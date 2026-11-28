package sourceartifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepolicy"
)

// limits is the retention policy every backend applies: which files are kept, how many, and how large.
// Both the local store and the object store collect through it, so an analysis retains the same source
// whichever backend holds it.
type limits struct {
	maxFileBytes int64
	maxFiles     int
	maxBytes     int64
}

func newLimits(maxFileBytes int64, maxFiles int, maxBytes int64) limits {
	if maxFileBytes <= 0 {
		maxFileBytes = defaultMaxFileBytes
	}
	if maxFiles <= 0 {
		maxFiles = defaultMaxFiles
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	return limits{maxFileBytes: maxFileBytes, maxFiles: maxFiles, maxBytes: maxBytes}
}

// collectTree walks sourceDir under the policy and calls put once per retained text file with its
// SHA-256 hex digest. Symlinks and .git are skipped. The manifest is sorted by path.
func (l limits) collectTree(ctx context.Context, sourceDir string, put func(digest string, data []byte) error) (projectanalysis.SourceManifest, error) {
	manifest := projectanalysis.SourceManifest{}
	var total int64
	walkErr := filepath.WalkDir(sourceDir, func(full string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if full == sourceDir {
			return nil
		}
		if entry.IsDir() && entry.Name() == ".git" {
			return filepath.SkipDir
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(sourceDir, full)
		if err != nil {
			return err
		}
		path, err := measure.CanonicalPath(filepath.ToSlash(rel))
		if err != nil || path == "" {
			return fmt.Errorf("invalid source path: %w", err)
		}
		if !sourcepolicy.RetainPath(path) {
			return nil
		}
		if len(manifest.Files) >= l.maxFiles {
			manifest.Truncated = true
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() > l.maxFileBytes || total+info.Size() > l.maxBytes {
			manifest.Files = append(manifest.Files, unavailableFile(path, info.Size(), projectanalysis.UnavailableLimitExceeded))
			manifest.Truncated = true
			return nil
		}
		data, err := os.ReadFile(full) // #nosec G304 -- full is enumerated below the acquired workspace root
		if err != nil {
			return err
		}
		file, retained, err := l.retain(path, data, put)
		if err != nil {
			return err
		}
		manifest.Files = append(manifest.Files, file)
		if retained {
			total += int64(len(data))
		}
		return nil
	})
	if walkErr != nil {
		return projectanalysis.SourceManifest{}, walkErr
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	manifest.SetArtifactDigest()
	return manifest, nil
}

// collectFiles applies the policy to the base-side files of a comparison, in path order.
func (l limits) collectFiles(ctx context.Context, files map[string][]byte, put func(digest string, data []byte) error) (projectanalysis.SourceManifest, error) {
	manifest := projectanalysis.SourceManifest{}
	paths := make([]string, 0, len(files))
	for path := range files {
		canonical, err := measure.CanonicalPath(path)
		if err != nil || canonical == "" || canonical != path {
			return projectanalysis.SourceManifest{}, fmt.Errorf("%w: base source path is invalid", shared.ErrValidation)
		}
		if sourcepolicy.RetainPath(path) {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	var total int64
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return projectanalysis.SourceManifest{}, err
		}
		if len(manifest.Files) >= l.maxFiles {
			manifest.Truncated = true
			break
		}
		data := files[path]
		if int64(len(data)) > l.maxFileBytes || total+int64(len(data)) > l.maxBytes {
			manifest.Files = append(manifest.Files, unavailableFile(path, int64(len(data)), projectanalysis.UnavailableLimitExceeded))
			manifest.Truncated = true
			continue
		}
		file, retained, err := l.retain(path, data, put)
		if err != nil {
			return projectanalysis.SourceManifest{}, err
		}
		manifest.Files = append(manifest.Files, file)
		if retained {
			total += int64(len(data))
		}
	}
	manifest.SetArtifactDigest()
	return manifest, nil
}

// retain records a binary or non-UTF-8 file as unavailable, and hands a text file to put.
func (l limits) retain(path string, data []byte, put func(digest string, data []byte) error) (projectanalysis.SourceFile, bool, error) {
	if !utf8.Valid(data) || bytesContainNUL(data) {
		return unavailableFile(path, int64(len(data)), binaryReason(data)), false, nil
	}
	digest := sha256.Sum256(data)
	digestHex := hex.EncodeToString(digest[:])
	if err := put(digestHex, data); err != nil {
		return projectanalysis.SourceFile{}, false, err
	}
	return projectanalysis.SourceFile{Path: path, Digest: digestHex, Bytes: int64(len(data)), Lines: lineCount(data), Generated: isGenerated(path, data), Available: true}, true, nil
}
