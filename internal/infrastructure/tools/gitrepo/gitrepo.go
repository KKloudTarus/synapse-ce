// Package gitrepo runs git on a repository that Synapse did not create.
//
// Git starts programs that the configuration of a repository names: filters, hooks, signature checkers, file
// monitors, pagers, credential helpers and network transports. The repository also chooses the names of filters and
// diff drivers, so a list of settings to turn off can never be complete. Open therefore gives git a private folder
// with a configuration of its own. Only data comes from the scanned repository: references, objects, the index and
// the work tree. Git never reads its config files or hooks.
package gitrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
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
func Open(ctx context.Context, dir string) (*Repository, error) { return open(ctx, dir, false, false) }

// OpenForOperator is Open for a command that a person runs on their own checkout. It also accepts a git folder
// kept elsewhere and objects borrowed from a reference clone, knows upstream branches, and applies the line-ending and
// file-mode settings of that person. Reflogs are there only when revision, the one the command will name, needs them.
func OpenForOperator(ctx context.Context, dir, revision string) (*Repository, error) {
	return open(ctx, dir, true, strings.Contains(revision, "@{"))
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

func open(ctx context.Context, dir string, operator, reflogs bool) (_ *Repository, err error) {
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
	// The path becomes a line in the private list of object folders. A second line would name another folder.
	if strings.Contains(found.objects, "\n") {
		return nil, fmt.Errorf("%w: its path contains a line break", ErrForeign)
	}
	if !operator {
		if err := checkObjects(ctx, found.objects); err != nil {
			return nil, err
		}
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

	// Git can write objects even for a diff. It borrows the real ones, so new ones stay in the private folder.
	for _, folder := range []string{"refs", "objects/info"} {
		if err := os.MkdirAll(filepath.Join(private, filepath.FromSlash(folder)), 0o700); err != nil {
			return nil, fmt.Errorf("write private git folder: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(private, "objects", "info", "alternates"), []byte(found.objects+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write private git folder: %w", err)
	}
	data := &copier{ctx: ctx, left: maxCopied}
	if err := data.refs(found.commonDir, private, true, reflogs); err != nil {
		return nil, err
	}
	// Each linked worktree has a HEAD of its own beside the shared references. "All references" includes them.
	gitDir := private
	worktrees := []string{}
	entries, err := os.ReadDir(filepath.Join(found.commonDir, "worktrees"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read git folder: %w", err)
	}
	for _, entry := range entries {
		if entry.Type()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("read git folder: worktree %s is a link", entry.Name())
		}
		if entry.IsDir() {
			worktrees = append(worktrees, filepath.Join(found.commonDir, "worktrees", entry.Name()))
		}
	}
	if found.gitDir != found.commonDir {
		gitDir = filepath.Join(private, "worktrees", filepath.Base(found.gitDir))
		if !slices.Contains(worktrees, found.gitDir) {
			worktrees = append(worktrees, found.gitDir)
		}
	}
	for _, worktree := range worktrees {
		if !exists(filepath.Join(worktree, "HEAD")) { // left over from a removed worktree
			continue
		}
		to := filepath.Join(private, "worktrees", filepath.Base(worktree))
		if err := data.refs(worktree, to, false, reflogs); err != nil {
			return nil, err
		}
		if err := data.file(filepath.Join(worktree, "gitdir"), filepath.Join(to, "gitdir")); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(to, "commondir"), []byte("../..\n"), 0o600); err != nil {
			return nil, fmt.Errorf("write private git folder: %w", err)
		}
	}
	// Git refreshes the index even for a diff, so it gets a copy and can never write to the real one.
	if !found.bare {
		if err := data.index(found.gitDir, gitDir); err != nil {
			return nil, err
		}
	}
	if err := data.file(filepath.Join(found.commonDir, "info", "attributes"), filepath.Join(private, "info", "attributes")); err != nil {
		return nil, err
	}
	if err := data.file(filepath.Join(found.gitDir, "info", "sparse-checkout"), filepath.Join(gitDir, "info", "sparse-checkout")); err != nil {
		return nil, err
	}

	settings, err := readConfig(filepath.Join(found.commonDir, "config"))
	if err != nil {
		return nil, err
	}
	if last(settings, "extensions.worktreeconfig") == "true" {
		own, err := readConfig(filepath.Join(found.gitDir, "config.worktree"))
		if err != nil {
			return nil, err
		}
		settings = append(settings, own...)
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
		"GIT_DIR=" + gitDir,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0", "GIT_ALLOW_PROTOCOL=none",
		"GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never", "GIT_ASKPASS=", "GIT_PAGER=cat",
	}
	if !found.bare {
		repo.env = append(repo.env, "GIT_WORK_TREE="+found.top)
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
		if isDir(entry) && (exists(filepath.Join(entry, "HEAD")) || exists(filepath.Join(entry, "commondir"))) {
			return resolve(location{top: top, gitDir: entry}, operator)
		}
		if exists(entry) && !isDir(entry) {
			data, err := readSmall(entry)
			if err != nil {
				return location{}, err
			}
			target, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
			if !ok {
				return location{}, fmt.Errorf("%w: unreadable .git file", ErrNotRepository)
			}
			return resolve(location{top: top, gitDir: from(top, strings.TrimSpace(target))}, operator)
		}
		if top == start && exists(filepath.Join(top, "HEAD")) && isDir(filepath.Join(top, "refs")) && isDir(filepath.Join(top, "objects")) {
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
	own := within(l.top, l.gitDir)
	l.commonDir = l.gitDir
	data, err := readSmall(filepath.Join(l.gitDir, "commondir"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return l, err
	}
	if err == nil {
		if l.commonDir, err = filepath.EvalSymlinks(from(l.gitDir, strings.TrimSpace(string(data)))); err != nil {
			return l, fmt.Errorf("%w: %w", ErrNotRepository, err)
		}
	}
	if l.objects, err = filepath.EvalSymlinks(filepath.Join(l.commonDir, "objects")); err != nil {
		return l, fmt.Errorf("%w: %w", ErrNotRepository, err)
	}
	if operator {
		return l, nil
	}
	// Git records the folder of a linked worktree or submodule in the repository it belongs to. A .git file that points
	// to a repository without that record was not written by git for this folder.
	if !own && !pointsBack(l.gitDir, l.top) {
		return l, fmt.Errorf("%w: its .git entry leads outside the folder", ErrForeign)
	}
	// Only the owner of a repository can put a folder into its worktrees folder.
	if l.commonDir != l.gitDir && filepath.Dir(l.gitDir) != filepath.Join(l.commonDir, "worktrees") {
		return l, fmt.Errorf("%w: it is not a worktree of the repository it names", ErrForeign)
	}
	if own && !within(l.top, l.commonDir) || !within(l.commonDir, l.objects) {
		return l, fmt.Errorf("%w: its data lies outside the folder", ErrForeign)
	}
	return l, nil
}

// checkObjects refuses objects that come from another place, through a link or a list of other object folders.
func checkObjects(ctx context.Context, objects string) error {
	if info, err := os.Lstat(filepath.Join(objects, "info", "alternates")); err == nil {
		data, err := readSmall(filepath.Join(objects, "info", "alternates"))
		if info.Size() > 0 && (err != nil || len(bytes.TrimSpace(data)) > 0) {
			return fmt.Errorf("%w: it borrows objects", ErrForeign)
		}
	}
	return filepath.WalkDir(objects, func(_ string, entry fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, fs.ErrNotExist): // removed meanwhile
			return nil
		case err != nil:
			return fmt.Errorf("read git objects: %w", err)
		case !entry.IsDir() && !entry.Type().IsRegular():
			return fmt.Errorf("%w: its objects contain a link", ErrForeign)
		}
		return nil
	})
}

func pointsBack(gitDir, top string) bool {
	if data, err := readSmall(filepath.Join(gitDir, "gitdir")); err == nil {
		return sameFile(filepath.Dir(from(gitDir, strings.TrimSpace(string(data)))), top)
	}
	settings, err := readConfig(filepath.Join(gitDir, "config"))
	worktree := last(settings, "core.worktree")
	return err == nil && worktree != "" && sameFile(from(gitDir, worktree), top)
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

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
