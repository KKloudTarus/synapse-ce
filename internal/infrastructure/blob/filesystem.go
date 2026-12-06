package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Filesystem retains immutable uploaded objects on a volume shared by API and
// workers. Root-relative operations confine every object path, including symlinks.
type Filesystem struct{ root *os.Root }

var _ ports.ObjectStore = (*Filesystem)(nil)
var _ ports.ObjectLister = (*Filesystem)(nil)
var _ ports.ObjectCreator = (*Filesystem)(nil)

// CreateObject is PutObject: a filesystem object is already create-only.
func (s *Filesystem) CreateObject(ctx context.Context, key string, src io.Reader, size int64) error {
	return s.PutObject(ctx, key, src, size)
}

func NewFilesystem(directory string) (*Filesystem, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) == string(filepath.Separator) {
		return nil, fmt.Errorf("object directory must be an absolute, non-root path")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create object directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("object directory must be a real directory")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open object directory: %w", err)
	}
	return &Filesystem{root: root}, nil
}

func (s *Filesystem) Close() error { return s.root.Close() }

func validateObjectKey(key string) error {
	if key == "" || len(key) > 1024 || path.IsAbs(key) || path.Clean(key) != key || key == "." || key == ".." || strings.HasPrefix(key, "../") || strings.ContainsAny(key, "\\\x00\r\n") {
		return fmt.Errorf("%w: invalid object key", shared.ErrValidation)
	}
	for _, part := range strings.Split(key, "/") {
		if strings.HasPrefix(part, ".") {
			return fmt.Errorf("%w: hidden object paths are reserved", shared.ErrValidation)
		}
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	src io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}

func (s *Filesystem) PutObject(ctx context.Context, key string, src io.Reader, size int64) error {
	if err := validateObjectKey(key); err != nil {
		return err
	}
	if src == nil || size < 0 || size == math.MaxInt64 {
		return fmt.Errorf("%w: invalid object stream size", shared.ErrValidation)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := path.Dir(key)
	var (
		staging string
		file    *os.File
	)
	for attempt := 1; ; attempt++ {
		err := s.root.MkdirAll(dir, 0o700)
		if err != nil {
			err = fmt.Errorf("create object path: %w", err)
		} else {
			staging = path.Join(dir, ".upload-"+idgen.RandomID{}.NewID().String())
			file, err = s.root.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err == nil {
				break
			}
			err = fmt.Errorf("stage object: %w", err)
		}
		// A delete that empties a directory removes it, and may remove the one just made, before the
		// staging file exists in it: the directory is gone (not exist), or on Windows it is pending
		// deletion and refuses access until the delete completes. Once the staging file exists, the
		// directory cannot be removed.
		if !transientDirectoryError(err) || attempt >= maxStageAttempts {
			return err
		}
		time.Sleep(time.Duration(attempt) * time.Millisecond)
	}
	defer func() { _ = s.root.Remove(staging) }()
	written, copyErr := io.Copy(file, io.LimitReader(contextReader{ctx: ctx, src: src}, size+1))
	if copyErr == nil && written != size {
		copyErr = fmt.Errorf("%w: object size mismatch", shared.ErrValidation)
	}
	if copyErr == nil {
		copyErr = ctx.Err()
	}
	if copyErr == nil {
		copyErr = file.Sync()
	}
	if err := errors.Join(copyErr, file.Close()); err != nil {
		return err
	}
	// Link is atomic and create-only: concurrent uploads never replace the
	// published bytes, and no reader can observe a partial staging file.
	if err := s.root.Link(staging, key); err != nil {
		if errors.Is(err, os.ErrExist) {
			return shared.ErrConflict
		}
		return fmt.Errorf("publish object: %w", err)
	}
	directory, err := s.root.Open(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil // published, then deleted and its directory pruned before the sync: nothing to make durable
	}
	if err != nil {
		return err
	}
	return errors.Join(syncDirectory(directory), directory.Close())
}

// maxStageAttempts bounds how often PutObject recreates a directory that a concurrent delete pruned. The
// waits between attempts add up to under 50 ms, and a permanent error, such as a directory the process
// cannot write, is returned after them unchanged.
const maxStageAttempts = 10

// transientDirectoryError reports an error a directory that is being pruned can cause.
//   - Not exist: the directory is gone.
//   - Exist: seen on Linux as `mkdirat: file exists`, when the directory was there for mkdir and gone when
//     MkdirAll looked again.
//   - Permission: seen on Windows as "Access is denied" from mkdirat and openat while a concurrent delete
//     was removing the directory.
//
// A staging name is random, so trying again after an exist error cannot collide.
func transientDirectoryError(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrExist)
}

func (s *Filesystem) OpenObject(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := validateObjectKey(key); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := s.root.Lstat(key)
	if errors.Is(err, os.ErrNotExist) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: object is not a regular file", shared.ErrValidation)
	}
	return s.root.Open(key)
}

func (s *Filesystem) DeleteObject(ctx context.Context, key string) error {
	if err := validateObjectKey(key); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := s.root.Lstat(key)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: object is not a regular file", shared.ErrValidation)
	}
	if err := s.root.Remove(key); err != nil {
		return err
	}
	s.pruneEmptyDirs(path.Dir(key))
	return nil
}

// pruneEmptyDirs removes dir, then each parent left empty, and never the root. A directory that holds
// anything, such as a sibling object or the staging file of an upload that has just started, is kept:
// Remove refuses it, and that ends the pruning. Without this a capture the retention sweep deletes leaves
// its directories behind, and every later sweep reads them.
//
// Only a real directory is removed. Remove unlinks a symlink whatever its target holds, so pruning stops
// at a symlinked directory an operator placed inside the root.
func (s *Filesystem) pruneEmptyDirs(dir string) {
	for dir != "." && dir != "" && dir != "/" {
		info, err := s.root.Lstat(dir)
		if err == nil {
			if !info.IsDir() {
				return
			}
			err = s.root.Remove(dir)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return
		}
		dir = path.Dir(dir)
	}
}

// ListObjects returns the published objects whose keys start with prefix, in key order. Staging files
// (hidden names) are never listed.
func (s *Filesystem) ListObjects(ctx context.Context, prefix string) ([]ports.ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir := "."
	if i := strings.LastIndex(prefix, "/"); i > 0 {
		dir = prefix[:i]
		if err := validateObjectKey(dir); err != nil {
			return nil, err
		}
	}
	out, err := listObjects(ctx, s.root.FS(), dir, prefix)
	if err != nil {
		return nil, fmt.Errorf("list objects: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// listObjects collects the regular files below dir whose keys start with prefix, skipping hidden names.
// A directory removed while it lists is passed over, as WalkObjects passes it over: a delete prunes the
// directories it empties, so a listing that a concurrent delete overtakes can find a directory gone
// between reading its parent and reading it.
func listObjects(ctx context.Context, fsys fs.FS, dir, prefix string) ([]ports.ObjectInfo, error) {
	out := make([]ports.ObjectInfo, 0)
	err := fs.WalkDir(fsys, dir, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, fs.ErrNotExist) {
				if name == dir {
					return fs.SkipAll
				}
				return nil
			}
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if strings.HasPrefix(entry.Name(), ".") && name != "." {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !strings.HasPrefix(name, prefix) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		out = append(out, ports.ObjectInfo{Key: name, Size: info.Size(), Modified: info.ModTime().UTC()})
		return nil
	})
	return out, err
}

var _ ports.ObjectWalker = (*Filesystem)(nil)

// WalkObjects streams the published objects whose keys start with prefix and sort after startAfter, in
// byte-wise key order as S3 lists them, holding only the directories on the current path in memory. It
// returns the objects ListObjects returns: staging files (hidden names) and anything that is not a
// regular file are never listed. An object or directory removed while the walk runs, as a retention
// sweep removes the captures it has settled, is passed over.
func (s *Filesystem) WalkObjects(ctx context.Context, prefix, startAfter string, fn func(ports.ObjectInfo) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := "."
	if i := strings.LastIndex(prefix, "/"); i > 0 {
		dir = prefix[:i]
		if err := validateObjectKey(dir); err != nil {
			return err
		}
	}
	info, err := fs.Stat(s.root.FS(), dir)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.IsDir()) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list objects: %w", err)
	}
	if err := walkObjects(ctx, s.root.FS(), dir, prefix, startAfter, fn); err != nil {
		return err
	}
	// A cancel during the last object's callback still reports the walk as unfinished, as MinIO does.
	return ctx.Err()
}

// walkObjects visits one directory's entries in key order. A directory sorts as its name and "/", the
// start of every key below it, so "a-b" and "a.txt" come before "a/x". A subtree is read only when some
// key below it can start with prefix and sort after startAfter.
func walkObjects(ctx context.Context, fsys fs.FS, dir, prefix, startAfter string, fn func(ports.ObjectInfo) error) error {
	entries, err := fs.ReadDir(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list objects: %w", err)
	}
	type child struct {
		key, order string
		entry      fs.DirEntry
	}
	children := make([]child, 0, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			continue
		}
		key := entry.Name()
		if dir != "." {
			key = dir + "/" + key
		}
		order := key
		if entry.IsDir() {
			order += "/"
		}
		children = append(children, child{key: key, order: order, entry: entry})
	}
	sort.Slice(children, func(i, j int) bool { return children[i].order < children[j].order })
	for _, c := range children {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.entry.IsDir() {
			// c.order starts every key below c: skip it when none of them can start with prefix, or when
			// all of them sort at or before startAfter.
			if !strings.HasPrefix(c.order, prefix) && !strings.HasPrefix(prefix, c.order) {
				continue
			}
			if c.order < startAfter && !strings.HasPrefix(startAfter, c.order) {
				continue
			}
			if err := walkObjects(ctx, fsys, c.key, prefix, startAfter, fn); err != nil {
				return err
			}
			continue
		}
		if !strings.HasPrefix(c.key, prefix) || c.key <= startAfter {
			continue
		}
		info, err := c.entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("list objects: %w", err)
		}
		if err := fn(ports.ObjectInfo{Key: c.key, Size: info.Size(), Modified: info.ModTime().UTC()}); err != nil {
			return err
		}
	}
	return nil
}
