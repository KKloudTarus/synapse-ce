package gitrepo_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo/gitrepotest"
)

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
	for _, open := range []func(context.Context, string) (*gitrepo.Repository, error){gitrepo.Open, gitrepo.OpenForOperator} {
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
		if got, want := run(t, clone.Dir, gitrepo.OpenForOperator, "rev-parse", base), clone.Git("rev-parse", base); got != want {
			t.Errorf("%s = %q, want %q", base, got, want)
		}
	}
	r.Git("init", "--quiet", "--separate-git-dir", filepath.Join(t.TempDir(), "elsewhere"))
	r.Write("a.txt", "one\ntwo\nthree\n")
	if got, want := run(t, r.Dir, gitrepo.OpenForOperator, diffArgs...), r.Git(diffArgs...); got != want || !strings.Contains(got, "+three") {
		t.Errorf("diff with a git folder elsewhere = %q, want %q", got, want)
	}
	global := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, []byte("[core]\n\tautocrlf = true\n[filter \"x\"]\n\tclean = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	repo, err := gitrepo.OpenForOperator(t.Context(), clone.Dir)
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
	traces := t.TempDir()
	global := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, []byte("[trace2]\n\tnormalTarget = "+traces+"/normal\n\teventTarget = "+traces+"/event\n\tperfTarget = "+traces+"/perf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	run(t, r.Dir, gitrepo.OpenForOperator, diffArgs...)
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
	for _, open := range []func(context.Context, string) (*gitrepo.Repository, error){gitrepo.Open, gitrepo.OpenForOperator} {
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
