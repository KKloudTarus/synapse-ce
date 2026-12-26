// Package pkgmentions finds the packages that a tree names outside its dependency manifests: in a container command, in
// a script, in a setting. Such a package can run although no source file imports it. The package reads bytes and runs
// nothing.
package pkgmentions

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type limits struct {
	entries int   // directory entries the walk visits
	bytes   int64 // of text in all files
}

// Reader implements ports.PackageMentions.
type Reader struct{ limits limits }

var _ ports.PackageMentions = Reader{}

// New returns a reader with production bounds.
func New() Reader { return Reader{limits{entries: 500_000, bytes: 512 << 20}} }

// environments are the usual names of a virtual environment, which has a pyvenv.cfg.
var environments = map[string]bool{"venv": true, ".venv": true, "env": true, ".env": true, "virtualenv": true}

// installed hold dependencies or version control data.
var installed = map[string]bool{"node_modules": true, "vendor": true, ".git": true, ".hg": true, ".svn": true}

// caches hold copies of installed packages, or files that tools generate from them.
var caches = map[string]bool{
	"bower_components": true, "jspm_packages": true, "__pycache__": true, "site-packages": true, ".tox": true, ".nox": true,
	".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true, ".bundle": true, ".yarn": true, ".pnpm-store": true,
}

// SkipsDir reports whether the search leaves out the directory dir of the tree at root.
func SkipsDir(root *os.Root, dir string) bool {
	name := path.Base(dir)
	return installed[name] || caches[name] || environments[name] && isEnvironment(root, dir)
}

// Reads reports whether the search reads a file called p in a directory that it enters.
func Reads(p string) bool { return kindOf(p) != skipped }

// Mentioned returns the keys of names of which the tree at dir mentions a name. complete is false when a part of the
// tree was not read.
func (r Reader) Mentioned(ctx context.Context, dir string, names map[string][]string) (mentioned map[string]bool, complete bool, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = root.Close() }()
	s := &search{keys: map[string][]string{}, mentioned: map[string]bool{}, remaining: r.limits.bytes}
	for key, list := range names {
		for _, name := range list {
			s.add(name, key)
		}
	}
	complete = true
	entries := 0
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			complete = false
			return fs.SkipDir
		}
		if entries++; entries > r.limits.entries {
			complete = false
			return fs.SkipAll
		}
		if d.IsDir() {
			if p != "." && SkipsDir(root, p) {
				return fs.SkipDir
			}
			return nil
		}
		kind := kindOf(p)
		if kind == skipped {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			complete = complete && reads(root, p)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := s.readFile(ctx, root, p, kind); errors.Is(err, errBudget) {
			complete = false
			return fs.SkipAll
		} else if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			complete = false
		}
		if len(s.keys) == 0 || len(s.mentioned) == len(names) {
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return s.mentioned, complete, nil
}

// reads reports whether the walk reads what the link at p leads to, under its own name.
func reads(root *os.Root, p string) bool {
	if _, err := root.Stat(p); errors.Is(err, fs.ErrNotExist) {
		return true // there is nothing to read
	} else if err != nil {
		return false // it is outside the tree
	}
	target, err := root.Readlink(p)
	if err != nil {
		return false
	}
	target = path.Join(path.Dir(p), filepath.ToSlash(target))
	if kindOf(target) != kindOf(p) || manifests[strings.ToLower(path.Base(target))] != nil {
		return false
	}
	for element := range strings.SplitSeq(target, "/") {
		if installed[element] || caches[element] || environments[element] {
			return false
		}
	}
	info, err := root.Lstat(target)
	return err == nil && info.Mode().IsRegular()
}

func isEnvironment(root *os.Root, dir string) bool {
	info, err := root.Lstat(path.Join(dir, "pyvenv.cfg"))
	return err == nil && info.Mode().IsRegular()
}

var errBudget = errors.New("the byte budget is used up")

// maxSpecialBytes bounds a manifest that is read as a whole.
const maxSpecialBytes = 4 << 20

type budgetReader struct {
	ctx       context.Context
	reader    io.Reader
	remaining *int64
}

func (r budgetReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > *r.remaining {
		p = p[:min(int64(len(p)), *r.remaining+1)]
	}
	n, err := r.reader.Read(p)
	*r.remaining -= int64(n)
	if *r.remaining < 0 {
		return 0, errBudget
	}
	return n, err
}

func (s *search) readFile(ctx context.Context, root *os.Root, p string, kind kind) error {
	f, err := root.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return errors.Join(err, errors.New("not a regular file"))
	}
	input := budgetReader{ctx: ctx, reader: f, remaining: &s.remaining}
	if filter := manifests[strings.ToLower(path.Base(p))]; filter != nil {
		content, err := io.ReadAll(io.LimitReader(input, maxSpecialBytes+1))
		if err != nil || len(content) > maxSpecialBytes {
			return errors.Join(err, errors.New("the manifest is too large"))
		}
		if err := checkText(content); err != nil {
			return err
		}
		return s.read(ctx, strings.NewReader(filter(content)), config)
	}
	if kind == record {
		content, err := io.ReadAll(io.LimitReader(input, maxSpecialBytes+1))
		if err != nil || len(content) > maxSpecialBytes {
			return errors.Join(err, errors.New("the record is too large"))
		}
		if err := checkText(content); err != nil {
			return err
		}
		if !hasScript(content) {
			return nil
		}
		return s.readDocument(bytes.NewReader(content), config)
	}
	reader := bufio.NewReaderSize(input, 64<<10)
	head, err := reader.Peek(8 << 10)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if isUTF16(head) {
		return errUTF16
	}
	if zeros := bytes.Count(head, []byte{0}); zeros > 0 {
		// Every second byte is 0 in UTF-16 text, and nearly none of the others is.
		odd := 0
		for i := 1; i < len(head); i += 2 {
			if head[i] == 0 {
				odd++
			}
		}
		if zeros > len(head)/3 && (odd < zeros/20 || odd > zeros-zeros/20-1) {
			return errUTF16
		}
		if isText(p) {
			return errNull
		}
		return nil // no text
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".html", ".htm", ".md", ".svg":
		return s.readDocument(reader, config)
	}
	if kind == style {
		return s.readDocument(reader, style)
	}
	if isText(p) {
		return s.read(ctx, textReader{reader}, kind)
	}
	return s.read(ctx, reader, kind)
}

var (
	errUTF16 = errors.New("the text is in UTF-16")
	errNull  = errors.New("the text has a null character")
)

func isUTF16(head []byte) bool {
	return bytes.HasPrefix(head, []byte{0xff, 0xfe}) || bytes.HasPrefix(head, []byte{0xfe, 0xff})
}

func checkText(content []byte) error {
	if isUTF16(content) {
		return errUTF16
	}
	if bytes.IndexByte(content, 0) >= 0 {
		return errNull
	}
	return nil
}

// textReader fails at a null character, wherever it is.
type textReader struct{ reader io.Reader }

func (r textReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if bytes.IndexByte(p[:n], 0) >= 0 {
		return 0, errNull
	}
	return n, err
}
