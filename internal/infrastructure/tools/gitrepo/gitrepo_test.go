package gitrepo_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo/gitrepotest"
)

func forOperator(ctx context.Context, dir string) (*gitrepo.Repository, error) {
	return gitrepo.OpenForOperator(ctx, dir, "HEAD@{1}")
}

var diffArgs = []string{"diff", "--ignore-submodules=dirty", "--relative", "--unified=0", "--no-color", "HEAD", "--", "."}

// TestOrdinaryRepositories compares the private folder with plain git for each layout a person can scan.
func TestOrdinaryRepositories(t *testing.T) {
	for name, build := range map[string]func(t *testing.T, r gitrepotest.Repo) string{
		"plain":     func(_ *testing.T, r gitrepotest.Repo) string { return r.Dir },
		"subfolder": func(_ *testing.T, r gitrepotest.Repo) string { return filepath.Join(r.Dir, "sub dir") },
		"packed refs": func(_ *testing.T, r gitrepotest.Repo) string {
			r.Git("pack-refs", "--all")
			return r.Dir
		},
		"detached head": func(_ *testing.T, r gitrepotest.Repo) string {
			r.Git("checkout", "--quiet", "--detach")
			return r.Dir
		},
		"split index": func(_ *testing.T, r gitrepotest.Repo) string {
			r.Git("update-index", "--split-index")
			return r.Dir
		},
		"sparse checkout": func(_ *testing.T, r gitrepotest.Repo) string {
			r.Git("sparse-checkout", "set", "--cone", "other")
			return r.Dir
		},
		"sparse index": func(_ *testing.T, r gitrepotest.Repo) string {
			r.Git("sparse-checkout", "set", "--cone", "--sparse-index", "other")
			return r.Dir
		},
		"attributes in the git folder": func(_ *testing.T, r gitrepotest.Repo) string {
			r.Write(".git/info/attributes", "b.txt binary\n")
			r.Write("b.txt", "one\n")
			return r.Dir
		},
		"converted line endings": func(_ *testing.T, r gitrepotest.Repo) string {
			r.Git("config", "core.autocrlf", "true")
			r.Write("crlf.txt", "one\r\ntwo\r\n")
			r.Git("add", "crlf.txt")
			r.Git("commit", "--quiet", "-m", "crlf")
			r.Write("crlf.txt", "one\r\ntwo\r\nthree\r\n")
			return r.Dir
		},
		"linked worktree": func(t *testing.T, r gitrepotest.Repo) string {
			dir := filepath.Join(t.TempDir(), "linked")
			r.Git("worktree", "add", "--quiet", "-b", "side", dir)
			return dir
		},
		"another worktree on its own commit": func(t *testing.T, r gitrepotest.Repo) string {
			other := gitrepotest.Repo{T: t, Dir: filepath.Join(t.TempDir(), "other")}
			r.Git("worktree", "add", "--quiet", "--detach", other.Dir)
			other.Write("only-here.txt", "x\n")
			other.Git("add", ".")
			other.Git("commit", "--quiet", "-m", "detached")
			return r.Dir
		},
		"submodule": func(t *testing.T, r gitrepotest.Repo) string {
			super := gitrepotest.New(t)
			super.Git("-c", "protocol.file.allow=always", "submodule", "--quiet", "add", r.Dir, "module")
			return filepath.Join(super.Dir, "module")
		},
		"with a submodule": func(t *testing.T, r gitrepotest.Repo) string {
			r.Git("-c", "protocol.file.allow=always", "submodule", "--quiet", "add", gitrepotest.New(t).Dir, "module")
			r.Git("commit", "--quiet", "-m", "module")
			return r.Dir
		},
		"unknown filter": func(_ *testing.T, r gitrepotest.Repo) string {
			r.Write(".gitattributes", "*.txt filter=lfs diff=lfs\n")
			return r.Dir
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := gitrepotest.New(t)
			r.Write("other/kept.txt", "kept\n")
			r.Write("sub dir/b.txt", "one\n")
			r.Git("add", ".")
			r.Git("commit", "--quiet", "-m", "more")
			dir := build(t, r)
			here := gitrepotest.Repo{T: t, Dir: dir}
			for _, file := range []string{"a.txt", "b.txt"} {
				if body, err := os.ReadFile(filepath.Join(dir, file)); err == nil {
					here.Write(file, string(body)+"changed\n")
				}
			}
			compare(t, here)
		})
	}
	for name, args := range map[string][]string{"SHA-256": {"--object-format=sha256"}, "reftable": {"--ref-format=reftable"}} {
		t.Run(name, func(t *testing.T) {
			if exec.Command("git", append([]string{"init", "--quiet", t.TempDir()}, args...)...).Run() != nil {
				t.Skip("this git does not support the format")
			}
			r := gitrepotest.New(t, args...)
			r.Write("a.txt", "one\nchanged\n")
			compare(t, r)
		})
	}
	t.Run("bare", func(t *testing.T) {
		bare := gitrepotest.Repo{T: t, Dir: filepath.Join(t.TempDir(), "bare.git")}
		source := gitrepotest.New(t)
		source.Git("clone", "--quiet", "--bare", source.Dir, bare.Dir)
		if got, want := run(t, bare.Dir, gitrepo.Open, "rev-list", "--objects", "--all"), bare.Git("rev-list", "--objects", "--all"); got != want {
			t.Fatalf("objects = %q, want %q", got, want)
		}
	})
}

func compare(t *testing.T, r gitrepotest.Repo) {
	t.Helper()
	commands := [][]string{diffArgs, {"rev-list", "--objects", "--all"}, {"status", "--porcelain", "--ignore-submodules=dirty"}, {"log", "--all", "--format=%H %an"}, {"ls-files", "-s"}}
	want := r.Git(diffArgs...)
	if !strings.Contains(want, "\n+") {
		t.Fatalf("the fixture has no change: %q", want)
	}
	for _, open := range []func(context.Context, string) (*gitrepo.Repository, error){gitrepo.Open, forOperator} {
		for _, args := range commands {
			if got, want := run(t, r.Dir, open, args...), r.Git(args...); got != want {
				t.Errorf("git %v = %q, want %q", args, got, want)
			}
		}
	}
}

func run(t *testing.T, dir string, open func(context.Context, string) (*gitrepo.Repository, error), args ...string) string {
	t.Helper()
	repo, err := open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	out, err := repo.Command(t.Context(), args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

// A person may name the base revision in every way git knows, and their own line-ending settings count.
func TestOperatorRepository(t *testing.T) {
	r := gitrepotest.New(t)
	r.Write("a.txt", "one\ntwo\n")
	r.Git("commit", "--quiet", "-am", "two")
	clone := gitrepotest.Repo{T: t, Dir: filepath.Join(t.TempDir(), "clone")}
	r.Git("clone", "--quiet", "--shared", r.Dir, clone.Dir)
	clone.Git("commit", "--quiet", "--allow-empty", "-m", "three")
	for _, base := range []string{"@{upstream}", "origin/main", "HEAD@{1}", "HEAD~1"} {
		if got, want := run(t, clone.Dir, forOperator, "rev-parse", base), clone.Git("rev-parse", base); got != want {
			t.Errorf("%s = %q, want %q", base, got, want)
		}
	}
	r.Git("init", "--quiet", "--separate-git-dir", filepath.Join(t.TempDir(), "elsewhere"))
	r.Write("a.txt", "one\ntwo\nthree\n")
	if got, want := run(t, r.Dir, forOperator, diffArgs...), r.Git(diffArgs...); got != want || !strings.Contains(got, "+three") {
		t.Errorf("diff with a git folder elsewhere = %q, want %q", got, want)
	}
	global := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, []byte("[core]\n\tautocrlf = true\n[filter \"x\"]\n\tclean = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	repo, err := forOperator(t.Context(), clone.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	if env := strings.Join(repo.Env(), "\n"); !strings.Contains(env, "=core.autocrlf") || strings.Contains(env, "filter") {
		t.Fatalf("operator settings = %s", env)
	}
}

// The home folder of a CI job can be the checkout.
func TestGlobalConfigurationWritesNoFile(t *testing.T) {
	r := gitrepotest.New(t)
	traces := filepath.ToSlash(t.TempDir())
	global := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, []byte("[trace2]\n\tnormalTarget = "+traces+"/normal\n\teventTarget = "+traces+"/event\n\tperfTarget = "+traces+"/perf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	run(t, r.Dir, forOperator, diffArgs...)
	if left, err := os.ReadDir(traces); err != nil || len(left) != 0 {
		t.Fatalf("trace files = %v, err = %v", left, err)
	}
}

func TestForeignDataIsRefused(t *testing.T) {
	victim := gitrepotest.New(t)
	for name, build := range map[string]func(t *testing.T) string{
		"git file": func(t *testing.T) string {
			dir := t.TempDir()
			gitrepotest.Repo{T: t, Dir: dir}.Write(".git", "gitdir: "+victim.Dir+"/.git\n")
			return dir
		},
		"worktree of another folder": func(t *testing.T) string {
			victim.Git("worktree", "add", "--quiet", "--detach", filepath.Join(t.TempDir(), "linked"))
			entries, err := os.ReadDir(filepath.Join(victim.Dir, ".git", "worktrees"))
			if err != nil || len(entries) == 0 {
				t.Fatal(entries, err)
			}
			dir := t.TempDir()
			gitrepotest.Repo{T: t, Dir: dir}.Write(".git", "gitdir: "+victim.Dir+"/.git/worktrees/"+entries[0].Name()+"\n")
			return dir
		},
		"commondir": func(t *testing.T) string {
			r := gitrepotest.New(t)
			r.Write(".git/commondir", victim.Dir+"/.git\n")
			return r.Dir
		},
		"objects link": func(t *testing.T) string {
			r := gitrepotest.New(t)
			if err := os.RemoveAll(filepath.Join(r.Dir, ".git", "objects")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(victim.Dir, ".git", "objects"), filepath.Join(r.Dir, ".git", "objects")); err != nil {
				t.Skip("symbolic links are not available")
			}
			return r.Dir
		},
		"folder beside it that names another repository": func(t *testing.T) string {
			r, dir := gitrepotest.New(t), t.TempDir()
			if err := os.Rename(filepath.Join(r.Dir, ".git"), filepath.Join(r.Dir, "beside")); err != nil {
				t.Fatal(err)
			}
			r.Write("beside/commondir", victim.Dir+"/.git\n")
			r.Write("beside/gitdir", dir+"/.git\n")
			gitrepotest.Repo{T: t, Dir: dir}.Write(".git", "gitdir: "+r.Dir+"/beside\n")
			return dir
		},
		"pack link": func(t *testing.T) string {
			r := gitrepotest.New(t)
			pack := filepath.Join(r.Dir, ".git", "objects", "pack")
			if err := os.RemoveAll(pack); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(victim.Dir, ".git", "objects", "pack"), pack); err != nil {
				t.Skip("symbolic links are not available")
			}
			return r.Dir
		},
		"line break in the path": func(t *testing.T) string {
			dir := filepath.Join(t.TempDir(), "a\n", victim.Dir)
			if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
				t.Skip("line breaks in names are not available")
			}
			if err := os.Rename(gitrepotest.New(t).Dir, dir); err != nil {
				t.Fatal(err)
			}
			return dir
		},
		"alternates": func(t *testing.T) string {
			r := gitrepotest.New(t)
			r.Write(".git/objects/info/alternates", victim.Dir+"/.git/objects\n")
			return r.Dir
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo, err := gitrepo.Open(t.Context(), build(t))
			if !errors.Is(err, gitrepo.ErrForeign) {
				t.Fatalf("repo = %v, err = %v, want ErrForeign", repo, err)
			}
		})
	}
	if _, err := gitrepo.Open(t.Context(), t.TempDir()); !errors.Is(err, gitrepo.ErrNotRepository) {
		t.Fatalf("err = %v, want ErrNotRepository", err)
	}
}

// Whatever a repository writes in its configuration, only settings that name no program, file or host reach git.
func TestOnlyInertSettingsReachGit(t *testing.T) {
	r := gitrepotest.New(t)
	r.Hostile()
	r.Git("config", "core.autocrlf", "input")
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "elsewhere"))
	t.Setenv("GIT_EXTERNAL_DIFF", "false")
	for _, open := range []func(context.Context, string) (*gitrepo.Repository, error){gitrepo.Open, forOperator} {
		repo, err := open(t.Context(), r.Dir)
		if err != nil {
			t.Fatal(err)
		}
		out, err := repo.Command(t.Context(), "config", "--list", "--name-only").Output()
		if err != nil {
			t.Fatal(err)
		}
		known := []string{"core.repositoryformatversion", "core.bare", "protocol.allow", "extensions.objectformat", "extensions.refstorage", "extensions.partialclone",
			"core.filemode", "core.symlinks", "core.ignorecase", "core.precomposeunicode", "core.autocrlf"}
		names := strings.Fields(string(out))
		for _, name := range names {
			if !slices.Contains(known, name) && !strings.HasPrefix(name, "branch.") && !strings.HasSuffix(name, ".fetch") {
				t.Errorf("git sees %s", name)
			}
		}
		if !slices.Contains(names, "core.autocrlf") {
			t.Error("git does not see core.autocrlf")
		}
		if slices.ContainsFunc(repo.Command(t.Context()).Env, func(e string) bool { return strings.HasPrefix(e, "GIT_EXTERNAL_DIFF=") }) {
			t.Error("GIT_EXTERNAL_DIFF reaches git")
		}
		if err := repo.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCloseRemovesThePrivateFolder(t *testing.T) {
	r := gitrepotest.New(t)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TMP", os.Getenv("TMPDIR"))
	repo, err := gitrepo.Open(t.Context(), r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(os.Getenv("TMPDIR")); err != nil || len(left) != 0 {
		t.Fatalf("left behind = %v, err = %v", left, err)
	}
}

// A scan must leave the git folder as it is, whatever form its index has.
func TestScanWritesNothingToTheGitFolder(t *testing.T) {
	for name, build := range map[string]func(r gitrepotest.Repo){
		"plain": func(gitrepotest.Repo) {},
		"split index": func(r gitrepotest.Repo) {
			r.Git("config", "splitIndex.maxPercentChange", "100")
			r.Git("update-index", "--split-index")
		},
		"split index that git would merge": func(r gitrepotest.Repo) {
			r.Git("config", "splitIndex.maxPercentChange", "0")
			r.Git("update-index", "--split-index")
		},
		"sparse index with a staged change": func(r gitrepotest.Repo) {
			for _, name := range []string{"in/a", "out/deep/a", "out2/a"} {
				r.Write(name, "one\n")
			}
			r.Git("add", ".")
			r.Git("commit", "--quiet", "-m", "folders")
			r.Git("sparse-checkout", "set", "--cone", "--sparse-index", "in")
			r.Write("in/new", "new\n")
			r.Git("add", "in/new")
		},
		"sparse index that git would expand": func(r gitrepotest.Repo) {
			r.Write("out/deep/a", "one\n")
			r.Git("add", ".")
			r.Git("commit", "--quiet", "-m", "folders")
			r.Git("sparse-checkout", "set", "--cone", "--sparse-index", "in")
			r.Write("in/new", "new\n")
			r.Git("add", "in/new")
			r.Git("config", "--worktree", "index.sparse", "false")
		},
		"untracked cache": func(r gitrepotest.Repo) { r.Git("update-index", "--force-untracked-cache") },
		"fsmonitor index": func(r gitrepotest.Repo) {
			if runtime.GOOS == "windows" {
				r.T.Skip("the file monitor is a shell script")
			}
			monitor := filepath.Join(r.T.TempDir(), "monitor")
			if err := os.WriteFile(monitor, []byte("#!/bin/sh\nprintf 'token\\0/\\0'\n"), 0o755); err != nil {
				r.T.Fatal(err)
			}
			r.Git("config", "core.fsmonitor", monitor)
			r.Git("update-index", "--fsmonitor")
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := gitrepotest.New(t)
			r.Write("b.txt", "one\n")
			r.Git("add", ".")
			r.Git("commit", "--quiet", "-m", "b")
			build(r)
			r.Write("a.txt", "one\nchanged\n")
			// The content is the same but the time is not, so git wants to refresh the index.
			later := time.Now().Add(time.Hour)
			if err := os.Chtimes(filepath.Join(r.Dir, "b.txt"), later, later); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, filepath.Join(r.Dir, ".git"))
			for _, open := range []func(context.Context, string) (*gitrepo.Repository, error){gitrepo.Open, forOperator} {
				if out := run(t, r.Dir, open, diffArgs...); !strings.Contains(out, "+changed") || strings.Contains(out, "b.txt") {
					t.Errorf("diff = %q", out)
				}
				run(t, r.Dir, open, "status", "--porcelain")
				run(t, r.Dir, open, "log", "--all")
			}
			if after := snapshot(t, filepath.Join(r.Dir, ".git")); !maps.Equal(before, after) {
				t.Errorf("the git folder changed: %v\nbefore %v", after, before)
			}
			r.Git("status")
		})
	}
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Windows directory listings can return stale modification times.
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		body := []byte(nil)
		if !entry.IsDir() {
			body, err = os.ReadFile(path)
		}
		files[path] = fmt.Sprintf("%s %x", info.Mode(), sha256.Sum256(body))
		if !strings.Contains(filepath.ToSlash(path), "/.git/objects/") { // git refreshes the time of objects it needs
			files[path] += info.ModTime().String()
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Git finds an edit made in the same instant as the last index write only by the time of the index.
func TestEditInTheSameInstantAsTheIndex(t *testing.T) {
	r := gitrepotest.New(t)
	r.Git("config", "core.trustctime", "false")
	instant := time.Now().Add(-time.Hour).Truncate(time.Second)
	stamp := func(name string) {
		if err := os.Chtimes(filepath.Join(r.Dir, filepath.FromSlash(name)), instant, instant); err != nil {
			t.Fatal(err)
		}
	}
	stamp("a.txt")
	r.Git("add", "a.txt")
	r.Git("update-index", "--refresh")
	r.Write("a.txt", "two\n")
	stamp("a.txt")
	stamp(".git/index")
	if out := run(t, r.Dir, forOperator, diffArgs...); !strings.Contains(out, "+two") {
		t.Fatalf("diff = %q, want the edit", out)
	}
}

// A loose reference replaces a packed one of the same name, and symbolic and annotated ones keep working.
func TestLooseReferencesReplacePackedOnes(t *testing.T) {
	r := gitrepotest.New(t)
	r.Git("branch", "stays")
	r.Git("branch", "moves")
	r.Git("tag", "-a", "-m", "x", "annotated")
	r.Git("tag", "-a", "-m", "x", "moved")
	r.Git("pack-refs", "--all")
	r.Git("commit", "--quiet", "--allow-empty", "-m", "two")
	r.Git("branch", "--force", "moves")
	r.Git("tag", "--force", "-a", "-m", "y", "moved")
	r.Git("symbolic-ref", "refs/heads/alias", "refs/heads/moves")
	r.Git("update-ref", "refs/worktree/own", "HEAD~1")
	linked := gitrepotest.Repo{T: t, Dir: filepath.Join(t.TempDir(), "linked")}
	r.Git("worktree", "add", "--quiet", "--detach", linked.Dir) // does not see refs/worktree/own
	args := []string{"show-ref", "--head", "--dereference"}
	for _, r := range []gitrepotest.Repo{r, linked} {
		if got, want := run(t, r.Dir, gitrepo.Open, args...), r.Git(args...); got != want {
			t.Errorf("references = %s\nwant %s", got, want)
		}
	}
}

// The scanned folder must not decide how much disk space and time a scan needs.
func TestCopyingIsLimited(t *testing.T) {
	r := gitrepotest.New(t)
	private := t.TempDir()
	t.Setenv("TMPDIR", private)
	big := func(name string) {
		path := filepath.Join(r.Dir, ".git", name)
		if err := errors.Join(os.WriteFile(path, nil, 0o600), os.Truncate(path, 300<<20)); err != nil {
			t.Fatal(err)
		}
	}
	big("BIG")
	repo, err := gitrepo.Open(t.Context(), r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if found, _ := filepath.Glob(filepath.Join(private, "*", "BIG")); len(found) != 0 {
		t.Errorf("copied %v", found)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := gitrepo.Open(ended, r.Dir); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want the end of the context", err)
	}
	big("packed-refs")
	if _, err := gitrepo.Open(t.Context(), r.Dir); err == nil || !strings.Contains(err.Error(), "MiB") {
		t.Errorf("err = %v, want the size limit", err)
	}
	if left, err := os.ReadDir(private); err != nil || len(left) != 0 {
		t.Errorf("left behind = %v, err = %v", left, err)
	}
}

// Several of these settings guard the same thing, so the loss of one would not show in what git does.
func TestEveryProtectionIsSet(t *testing.T) {
	repo, err := gitrepo.Open(t.Context(), gitrepotest.New(t).Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	for _, want := range []string{
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1", "GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_ALLOW_PROTOCOL=none", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "GIT_PAGER=cat",
	} {
		if !slices.Contains(repo.Env(), want) {
			t.Errorf("%s is not set", want)
		}
	}
}

// A part of the git folder that is not copied must not make a scan look complete.
func TestLinksAreRefused(t *testing.T) {
	for _, name := range []string{
		"index", "packed-refs", "HEAD", "config", "refs/heads/main", "refs/heads", "refs", "FETCH_HEAD", "shallow",
		"info/attributes", "info/sparse-checkout", "commondir", "worktrees/linked", "worktrees/linked/HEAD",
	} {
		t.Run(name, func(t *testing.T) {
			r := gitrepotest.New(t)
			r.Git("tag", "packed")
			r.Git("pack-refs", "--all")
			r.Git("commit", "--quiet", "--allow-empty", "-m", "two")
			r.Git("worktree", "add", "--quiet", "--detach", filepath.Join(t.TempDir(), "linked"))
			path, elsewhere := filepath.Join(r.Dir, ".git", filepath.FromSlash(name)), filepath.Join(t.TempDir(), "elsewhere")
			if err := os.Rename(path, elsewhere); errors.Is(err, os.ErrNotExist) {
				if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(elsewhere, []byte("."), 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(elsewhere, path); err != nil {
				t.Skip("symbolic links are not available")
			}
			for _, open := range []func(context.Context, string) (*gitrepo.Repository, error){gitrepo.Open, forOperator} {
				if repo, err := open(t.Context(), r.Dir); err == nil {
					_ = repo.Close()
					t.Error("the link was accepted or skipped")
				}
			}
		})
	}
	t.Run("HEAD inside another repository", func(t *testing.T) {
		outer := gitrepotest.New(t)
		outer.Git("init", "--quiet", "inner")
		head := filepath.Join(outer.Dir, "inner", ".git", "HEAD")
		if err := os.Rename(head, head+"-real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(head+"-real", head); err != nil {
			t.Skip("symbolic links are not available")
		}
		if _, err := forOperator(t.Context(), filepath.Join(outer.Dir, "inner")); err == nil {
			t.Error("the outer repository was used instead")
		}
	})
	t.Run(".git file", func(t *testing.T) {
		outer := gitrepotest.New(t)
		inner := filepath.Join(outer.Dir, "inner")
		outer.Write("elsewhere", "gitdir: "+outer.Dir+"/.git\n")
		outer.Write("inner/a.txt", "one\n")
		if err := os.Symlink(filepath.Join(outer.Dir, "elsewhere"), filepath.Join(inner, ".git")); err != nil {
			t.Skip("symbolic links are not available")
		}
		if _, err := forOperator(t.Context(), inner); err == nil {
			t.Error("the outer repository was used instead")
		}
	})
}

// Git skips hidden files and stale locks among the references, but not in packed-refs.
func TestStrayFilesAmongReferences(t *testing.T) {
	r := gitrepotest.New(t)
	id := r.Git("rev-parse", "HEAD")
	for _, name := range []string{"main.lock", "folder.lock/x", ".hidden"} {
		r.Write(".git/refs/heads/"+name, id)
	}
	args := []string{"rev-list", "--objects", "--all"}
	if got, want := run(t, r.Dir, gitrepo.Open, args...), r.Git(args...); got != want {
		t.Fatalf("objects = %s\nwant %s", got, want)
	}
}

func TestGitCommandsIgnoreGlobalConfiguration(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	cmd := exec.Command("git", "-C", dir, "init", "--quiet")
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	global := filepath.Join(t.TempDir(), "global-config")
	if err := os.WriteFile(global, []byte("[example]\n value = exposed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	if out, err := repo.Command(t.Context(), "rev-parse", "--git-dir").CombinedOutput(); err != nil {
		t.Fatalf("git rev-parse: %v: %s", err, out)
	}
	out, err := repo.Command(t.Context(), "config", "--global", "--get", "example.value").CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 {
		t.Fatalf("git global config = %q, %v, want no value", out, err)
	}
}
