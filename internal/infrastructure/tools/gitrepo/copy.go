package gitrepo

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	// maxCopied limits what one scan copies. The index of a work tree with a million files has about half of it.
	maxCopied = 256 << 20
	// maxSmall limits files that are read into memory, such as config.
	maxSmall = 1 << 20
)

// readSmall reads a regular file of a moderate size.
func readSmall(path string) ([]byte, error) {
	if !isFile(path) {
		return nil, fs.ErrNotExist
	}
	file, err := os.Open(path) // #nosec G304 -- a regular file in the scanned git folder
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxSmall+1))
	if err == nil && len(data) > maxSmall {
		err = errors.New("file is too large")
	}
	return data, err
}

// copier copies data into the private folder until the limit is reached or the context ends. It takes regular files
// only and ignores anything else, a missing file included.
type copier struct {
	ctx  context.Context
	left int64
	from io.Reader
}

func (c *copier) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.from.Read(p)
	if limit := c.take(int64(n)); limit != nil {
		return n, limit
	}
	return n, err // as it is, because callers compare it with io.EOF
}

func (c *copier) take(size int64) error {
	if c.left -= size; c.left < 0 {
		return fmt.Errorf("the git folder has more than %d MiB of references and index", maxCopied>>20)
	}
	return nil
}

func (c *copier) file(from, to string) error {
	info, err := os.Lstat(from)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	if info.Size() > c.left {
		return c.take(info.Size())
	}
	in, err := os.Open(from) // #nosec G304 -- a regular file in the scanned git folder
	if err != nil {
		return fmt.Errorf("read git folder: %w", err)
	}
	defer func() { _ = in.Close() }()
	c.from = in
	if err := write(to, c); err != nil {
		return err
	}
	// Git compares the time of the index with the times of the files to find edits made in the same instant.
	if err := os.Chtimes(to, info.ModTime(), info.ModTime()); err != nil {
		return fmt.Errorf("write private git folder: %w", err)
	}
	return nil
}

func write(to string, from io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return fmt.Errorf("write private git folder: %w", err)
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- inside the private folder
	if err != nil {
		return fmt.Errorf("write private git folder: %w", err)
	}
	_, err = io.Copy(out, from)
	if err = errors.Join(err, out.Close()); err != nil {
		return fmt.Errorf("copy git data: %w", err)
	}
	return nil
}

// index copies the index and, for a split one, the part it shares.
func (c *copier) index(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return fmt.Errorf("read git folder: %w", err)
	}
	for _, entry := range entries {
		if name := entry.Name(); name == "index" || strings.HasPrefix(name, "sharedindex.") {
			if err := c.file(filepath.Join(from, name), filepath.Join(to, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// refs copies what git needs to resolve a revision. With pack it folds the loose references into packed-refs, because
// a repository can have very many of them.
func (c *copier) refs(from, to string, pack, reflogs bool) error {
	for _, name := range []string{"HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "BISECT_HEAD", "AUTO_MERGE", "shallow"} {
		if err := c.file(filepath.Join(from, name), filepath.Join(to, name)); err != nil {
			return err
		}
	}
	folders := []string{"refs", "reftable"}
	if reflogs {
		folders = append(folders, "logs")
	}
	loose := map[string]string{}
	for _, folder := range folders {
		err := filepath.WalkDir(filepath.Join(from, folder), func(path string, entry fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil || entry.IsDir() {
				return errors.Join(err, c.ctx.Err())
			}
			rel, err := filepath.Rel(from, path)
			if err != nil {
				return err
			}
			if name := filepath.ToSlash(rel); pack && folder == "refs" && packable(name) {
				if data, err := readSmall(path); err == nil && isHash(strings.TrimSpace(string(data))) {
					loose[name] = strings.TrimSpace(string(data))
					return errors.Join(c.ctx.Err(), c.take(int64(len(name)+len(data))))
				}
			}
			return c.file(path, filepath.Join(to, rel))
		})
		if err != nil {
			return fmt.Errorf("copy git references: %w", err)
		}
	}
	if len(loose) == 0 {
		return c.file(filepath.Join(from, "packed-refs"), filepath.Join(to, "packed-refs"))
	}
	return c.packRefs(loose, filepath.Join(from, "packed-refs"), filepath.Join(to, "packed-refs"))
}

// packRefs writes the packed references without those that a loose one replaces, and then the loose ones. Without the
// header git expects neither an order nor the lines with ^, which only save it work.
func (c *copier) packRefs(loose map[string]string, from, to string) error {
	var packed strings.Builder
	if isFile(from) {
		in, err := os.Open(from) // #nosec G304 -- a regular file in the scanned git folder
		if err != nil {
			return fmt.Errorf("read git folder: %w", err)
		}
		defer func() { _ = in.Close() }()
		info, err := in.Stat()
		if err != nil {
			return fmt.Errorf("read git folder: %w", err)
		}
		if info.Size() > c.left {
			return c.take(info.Size())
		}
		c.from = in
		lines := bufio.NewScanner(c)
		for lines.Scan() {
			line := lines.Text()
			if _, name, ok := strings.Cut(line, " "); ok && line[0] != '#' && loose[name] == "" {
				packed.WriteString(line + "\n")
			}
		}
		if err := lines.Err(); err != nil {
			return fmt.Errorf("copy git references: %w", err)
		}
	}
	for name, id := range loose {
		packed.WriteString(id + " " + name + "\n")
	}
	return write(to, strings.NewReader(packed.String()))
}

// packable reports whether git looks for the reference in packed-refs. Some belong to one worktree and stay loose.
func packable(name string) bool {
	for _, own := range []string{"refs/bisect/", "refs/worktree/", "refs/rewritten/"} {
		if strings.HasPrefix(name, own) {
			return false
		}
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' })
}

func isHash(value string) bool {
	id, err := hex.DecodeString(value)
	return err == nil && (len(id) == 20 || len(id) == 32)
}
