// Package gitrepo runs git on a repository that Synapse did not create.
//
// Git starts programs that the configuration of a repository names: filters, hooks, signature checkers, file
// monitors, pagers, credential helpers and network transports. The repository also chooses the names of filters and
// diff drivers, so a list of settings to turn off can never be complete. Open therefore gives git a private folder
// with a configuration of its own. Only data comes from the scanned repository: references, objects, the index and
// the work tree. Its config files, hooks and info/attributes are never read by git.
package gitrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// ErrNotRepository means that no git repository contains the folder.
	ErrNotRepository = errors.New("not a git repository")
	// ErrForeign means that the repository takes its data from a place that is not its own.
	ErrForeign = errors.New("git data belongs to another repository")
)

// AcquireArgs come before the subcommand of every git step on a workspace that Synapse itself clones. Those steps
// need the network and the configuration that git wrote for the clone, so they cannot use Open. git must run without
// system and global configuration there.
var AcquireArgs = []string{
	"-c", "protocol.ext.allow=never",
	// Only a connector-provided askpass can authenticate, never an ambient credential helper.
	"-c", "credential.helper=",
	// git calls the askpass again for a redirect target, which would hand the token to another host.
	"-c", "http.followRedirects=false",
	"-c", "core.hooksPath=" + os.DevNull,
	"-c", "core.fsmonitor=false",
	"-c", "submodule.recurse=false",
	"-c", "fetch.recurseSubmodules=false",
}

// Repository is a scanned repository behind a private git folder.
type Repository struct {
	// Partial is true for a partial clone. Its missing objects stay missing, because the remote to fetch them from is
	// chosen by the repository.
	Partial bool

	dir     string // where git starts; relative output refers to it
	private string // the private folder, removed by Close
	env     []string
	paths   []string
}

// Open prepares the repository that contains dir. It refuses one that borrows data from another place, since that can
// be the repository of somebody else on this host.
func Open(ctx context.Context, dir string) (*Repository, error) { return open(ctx, dir, false) }

// OpenForOperator is Open for a command that a person runs on their own checkout. It also accepts a git folder
// kept elsewhere and objects borrowed from a reference clone, knows reflogs and upstream branches, and applies the line-ending and file-mode settings of
// that person.
func OpenForOperator(ctx context.Context, dir string) (*Repository, error) {
	return open(ctx, dir, true)
}

// Close removes the private folder.
func (r *Repository) Close() error { return os.RemoveAll(r.private) }

// Args returns the arguments of git for a subcommand. A command that looks at the work tree needs
// --ignore-submodules=dirty, because git otherwise starts itself in each submodule with the configuration found there.
func (r *Repository) Args(args ...string) []string { return append([]string{"-C", r.dir}, args...) }

// Env returns the variables that git needs, for a runner that starts from a clean environment.
func (r *Repository) Env() []string { return slices.Clone(r.env) }

// ReadOnlyPaths returns every folder git reads, for a sandbox.
func (r *Repository) ReadOnlyPaths() []string { return slices.Clone(r.paths) }

// Command returns git for a direct start.
func (r *Repository) Command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", r.Args(args...)...) // #nosec G204 -- argv only, no shell
	cmd.Env = append(environWithoutGit(), r.env...)
	return cmd
}

// environWithoutGit drops variables such as GIT_DIR, which point git at other data or name programs.
func environWithoutGit() []string {
	return slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(strings.ToUpper(entry), "GIT_")
	})
}

func open(ctx context.Context, dir string, operator bool) (_ *Repository, err error) {
	start, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve git folder: %w", err)
	}
	if start, err = filepath.EvalSymlinks(start); err != nil {
		return nil, fmt.Errorf("resolve git folder: %w", err)
	}
	found, err := discover(start, operator)
	if err != nil {
		return nil, err
	}
	if data, rerr := os.ReadFile(filepath.Join(found.objects, "info", "alternates")); rerr == nil && len(bytes.TrimSpace(data)) > 0 && !operator {
		return nil, fmt.Errorf("%w: it borrows objects", ErrForeign)
	}
	private, err := os.MkdirTemp("", "synapse-git-")
	if err != nil {
		return nil, fmt.Errorf("create private git folder: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(private)
		}
	}()
	if private, err = filepath.Abs(private); err != nil {
		return nil, fmt.Errorf("resolve private git folder: %w", err)
	}
	repo := &Repository{dir: start, private: private, paths: []string{found.top, private}}
	for _, folder := range []string{found.gitDir, found.commonDir} {
		if !within(found.top, folder) && !slices.Contains(repo.paths, folder) {
			repo.paths = append(repo.paths, folder)
		}
	}

	for _, folder := range []string{"refs", "objects"} { // git expects both
		if err := os.MkdirAll(filepath.Join(private, folder), 0o700); err != nil {
			return nil, fmt.Errorf("write private git folder: %w", err)
		}
	}
	if err := copyRefs(ctx, found.commonDir, private, operator); err != nil {
		return nil, err
	}
	// Each linked worktree has a HEAD of its own beside the shared references. "All references" includes them.
	gitDir := private
	worktrees, _ := filepath.Glob(filepath.Join(globEscape(found.commonDir), "worktrees", "*"))
	if found.gitDir != found.commonDir {
		gitDir = filepath.Join(private, "worktrees", filepath.Base(found.gitDir))
		if !slices.Contains(worktrees, found.gitDir) {
			worktrees = append(worktrees, found.gitDir)
		}
	}
	for _, worktree := range worktrees {
		if !isFile(filepath.Join(worktree, "HEAD")) {
			continue
		}
		to := filepath.Join(private, "worktrees", filepath.Base(worktree))
		if err := copyRefs(ctx, worktree, to, operator); err != nil {
			return nil, err
		}
		if err := copyFile(filepath.Join(worktree, "gitdir"), filepath.Join(to, "gitdir")); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(to, "commondir"), []byte("../..\n"), 0o600); err != nil {
			return nil, fmt.Errorf("write private git folder: %w", err)
		}
	}

	settings := readConfig(filepath.Join(found.commonDir, "config"))
	if last(settings, "extensions.worktreeconfig") == "true" {
		settings = append(settings, readConfig(filepath.Join(found.gitDir, "config.worktree"))...)
	}
	config := "[core]\n\trepositoryformatversion = 1\n\tbare = " + strconv.FormatBool(found.bare) + "\n[protocol]\n\tallow = never\n[extensions]\n"
	for name, known := range map[string][]string{"objectformat": {"sha1", "sha256"}, "refstorage": {"files", "reftable"}} {
		if value := strings.ToLower(last(settings, "extensions."+name)); slices.Contains(known, value) {
			config += "\t" + name + " = " + value + "\n"
		} else if value != "" {
			return nil, fmt.Errorf("unsupported git repository: extensions.%s", name)
		}
	}
	if last(settings, "extensions.partialclone") != "" || slices.ContainsFunc(settings, func(s setting) bool {
		return strings.HasPrefix(s.key, "remote.") && strings.HasSuffix(s.key, ".promisor")
	}) {
		repo.Partial = true
		config += "\tpartialClone = none\n" // tells git that objects may be missing; no such remote exists
	}
	if err := os.WriteFile(filepath.Join(private, "config"), []byte(config), 0o600); err != nil {
		return nil, fmt.Errorf("write private git folder: %w", err)
	}

	if operator {
		own, err := operatorConfig(ctx, private)
		if err != nil {
			return nil, err
		}
		settings = append(own, settings...)
	}
	repo.env = []string{
		"GIT_DIR=" + gitDir, "GIT_OBJECT_DIRECTORY=" + found.objects,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0", "GIT_ALLOW_PROTOCOL=none",
		"GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never", "GIT_ASKPASS=", "GIT_PAGER=cat",
	}
	if !found.bare {
		repo.env = append(repo.env, "GIT_WORK_TREE="+found.top, "GIT_INDEX_FILE="+filepath.Join(found.gitDir, "index"))
	}
	count := 0
	for _, s := range settings {
		if inert(s.key, operator) {
			repo.env = append(repo.env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", count, s.key), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", count, s.value))
			count++
		}
	}
	repo.env = append(repo.env, "GIT_CONFIG_COUNT="+strconv.Itoa(count))
	return repo, nil
}

type location struct {
	top                        string // the work tree, or the repository itself when bare
	gitDir, commonDir, objects string
	bare                       bool
}

// discover finds the repository around start the way git does, and checks that its parts belong together.
func discover(start string, operator bool) (location, error) {
	for top := start; ; top = filepath.Dir(top) {
		entry := filepath.Join(top, ".git")
		if isDir(entry) && (isFile(filepath.Join(entry, "HEAD")) || isFile(filepath.Join(entry, "commondir"))) {
			return resolve(location{top: top, gitDir: entry}, operator)
		}
		if isFile(entry) {
			data, err := os.ReadFile(entry) // #nosec G304 -- a regular file named .git
			target, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
			if err != nil || !ok {
				return location{}, fmt.Errorf("%w: unreadable .git file", ErrNotRepository)
			}
			return resolve(location{top: top, gitDir: from(top, strings.TrimSpace(target))}, operator)
		}
		if top == start && isFile(filepath.Join(top, "HEAD")) && isDir(filepath.Join(top, "refs")) && isDir(filepath.Join(top, "objects")) {
			return resolve(location{top: top, gitDir: top, bare: true}, operator)
		}
		if filepath.Dir(top) == top {
			return location{}, ErrNotRepository
		}
	}
}

func resolve(l location, operator bool) (location, error) {
	var err error
	if l.gitDir, err = filepath.EvalSymlinks(l.gitDir); err != nil {
		return l, fmt.Errorf("%w: %w", ErrNotRepository, err)
	}
	// Git records the folder of a linked worktree or submodule in the repository it belongs to. A .git file that points
	// to a repository without that record was not written by git for this folder.
	own := within(l.top, l.gitDir)
	if !operator && !own && !pointsBack(l.gitDir, l.top) {
		return l, fmt.Errorf("%w: its .git entry leads outside the folder", ErrForeign)
	}
	l.commonDir = l.gitDir
	if data, err := os.ReadFile(filepath.Join(l.gitDir, "commondir")); err == nil {
		if l.commonDir, err = filepath.EvalSymlinks(from(l.gitDir, strings.TrimSpace(string(data)))); err != nil {
			return l, fmt.Errorf("%w: %w", ErrNotRepository, err)
		}
	}
	if l.objects, err = filepath.EvalSymlinks(filepath.Join(l.commonDir, "objects")); err != nil {
		return l, fmt.Errorf("%w: %w", ErrNotRepository, err)
	}
	if !operator && own && (!within(l.top, l.commonDir) || !within(l.top, l.objects)) {
		return l, fmt.Errorf("%w: its data lies outside the folder", ErrForeign)
	}
	return l, nil
}

func pointsBack(gitDir, top string) bool {
	if data, err := os.ReadFile(filepath.Join(gitDir, "gitdir")); err == nil {
		return sameFile(filepath.Dir(from(gitDir, strings.TrimSpace(string(data)))), top)
	}
	worktree := last(readConfig(filepath.Join(gitDir, "config")), "core.worktree")
	return worktree != "" && sameFile(from(gitDir, worktree), top)
}

func sameFile(a, b string) bool {
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	return errX == nil && errY == nil && os.SameFile(x, y)
}

// from resolves a path that git stores relative to base.
func from(base, path string) string {
	path = filepath.FromSlash(path)
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && filepath.IsLocal(rel)
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// pseudoRef matches HEAD, FETCH_HEAD, ORIG_HEAD and similar files.
var pseudoRef = regexp.MustCompile(`^[A-Z][A-Z_]*$`)

// copyRefs copies what git needs to resolve a revision. It skips links and special files.
func copyRefs(ctx context.Context, from, to string, reflogs bool) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return fmt.Errorf("read git folder: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		folder := name == "refs" || name == "reftable" || name == "logs" && reflogs
		if !folder && name != "packed-refs" && name != "shallow" && !pseudoRef.MatchString(name) {
			continue
		}
		err := filepath.WalkDir(filepath.Join(from, name), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			rel, err := filepath.Rel(from, path)
			if err != nil || entry.IsDir() {
				return err
			}
			return copyFile(path, filepath.Join(to, rel))
		})
		if err != nil {
			return fmt.Errorf("copy git references: %w", err)
		}
	}
	return nil
}

// copyFile copies a regular file and ignores anything else, a missing file included.
func copyFile(from, to string) error {
	if !isFile(from) {
		return nil
	}
	in, err := os.Open(from) // #nosec G304 -- a regular file in the scanned git folder
	if err != nil {
		return fmt.Errorf("read git folder: %w", err)
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return fmt.Errorf("write private git folder: %w", err)
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- inside the private folder
	if err != nil {
		return fmt.Errorf("write private git folder: %w", err)
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("write private git folder: %w", err)
	}
	return nil
}

func globEscape(path string) string {
	if os.PathSeparator == '\\' { // Match has no escape character on Windows
		return path
	}
	return regexp.MustCompile(`[*?\[\\]`).ReplaceAllString(path, `\$0`)
}
