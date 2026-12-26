// Package gitrepotest builds git repositories for tests, among them one whose configuration names a program for
// every feature of git that can start one.
package gitrepotest

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Repo is a repository with a work tree in Dir.
type Repo struct {
	T   testing.TB
	Dir string
}

// New makes a repository with one commit of a.txt on branch main. It skips the test when git is missing.
func New(t testing.TB, initArgs ...string) Repo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	// The configuration of this machine must not decide the result.
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := Repo{T: t, Dir: dir}
	r.Git(append([]string{"init", "--quiet", "--initial-branch=main"}, initArgs...)...)
	r.Write("a.txt", "one\n")
	r.Git("add", ".")
	r.Git("commit", "--quiet", "-m", "one")
	return r
}

// Git runs git in the repository.
func (r Repo) Git(args ...string) string {
	r.T.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.Dir, "-c", "user.name=Test", "-c", "user.email=test@example.invalid"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.T.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

// Write writes a file with a path relative to the repository.
func (r Repo) Write(name, body string) {
	r.T.Helper()
	path := filepath.Join(r.Dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		r.T.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		r.T.Fatal(err)
	}
}

// Hostile makes the repository name a marker program for every feature of git that can start one, and leaves a.txt
// changed. Each program only writes a file with its own name into markers, which Started reads.
func (r Repo) Hostile() (markers string) {
	r.T.Helper()
	markers = r.T.TempDir()
	if runtime.GOOS == "windows" {
		r.T.Skip("the marker programs are shell scripts")
	}
	// A commit with a signature block makes git call the signature checker.
	raw := r.Git("cat-file", "commit", "HEAD")
	head, message, _ := strings.Cut(raw, "\n\n")
	signed := head + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n test\n -----END PGP SIGNATURE-----\n\n" + message
	object := filepath.Join(markers, "commit")
	if err := os.WriteFile(object, []byte(signed), 0o600); err != nil {
		r.T.Fatal(err)
	}
	r.Git("update-ref", "HEAD", strings.TrimSpace(r.Git("hash-object", "-t", "commit", "-w", object)))
	if err := os.Remove(object); err != nil {
		r.T.Fatal(err)
	}
	r.Write(".gitattributes", "*.txt filter=evil diff=evil\n")
	r.Git("add", ".gitattributes")
	r.Git("commit", "--quiet", "-m", "attributes")
	r.Write("a.txt", "one\ntwo\n")
	sub := New(r.T)
	r.Git("-c", "protocol.file.allow=always", "submodule", "--quiet", "add", sub.Dir, "module")
	r.Git("config", "-f", ".gitmodules", "submodule.module.ignore", "none")
	r.Git("commit", "--quiet", "-m", "module", "--", "module", ".gitmodules")
	module := Repo{T: r.T, Dir: filepath.Join(r.Dir, "module")}
	module.Git("config", "core.fsmonitor", program(r.T, markers, "submodule"))

	included := filepath.Join(markers, "included")
	if err := os.WriteFile(included, []byte("[core]\n\tfsmonitor = "+program(r.T, markers, "include")+"\n"), 0o600); err != nil {
		r.T.Fatal(err)
	}
	hooks := filepath.Join(r.Dir, ".git", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		r.T.Fatal(err)
	}
	if err := os.Symlink(program(r.T, markers, "hook"), filepath.Join(hooks, "post-index-change")); err != nil {
		r.T.Fatal(err)
	}
	for _, s := range [][2]string{
		{"filter.evil.clean", program(r.T, markers, "filter")}, {"filter.evil.smudge", program(r.T, markers, "smudge")}, {"filter.evil.process", program(r.T, markers, "process")},
		{"diff.evil.textconv", program(r.T, markers, "textconv")}, {"diff.evil.command", program(r.T, markers, "diffdriver")}, {"diff.external", program(r.T, markers, "diffexternal")},
		{"log.showSignature", "true"}, {"gpg.program", program(r.T, markers, "gpg")}, {"gpg.ssh.program", program(r.T, markers, "gpgssh")},
		{"core.pager", program(r.T, markers, "pager")}, {"core.sshCommand", program(r.T, markers, "ssh")}, {"core.gitProxy", program(r.T, markers, "gitproxy")},
		{"credential.helper", program(r.T, markers, "credential")}, {"core.alternateRefsCommand", program(r.T, markers, "alternaterefs")},
		{"include.path", included},
	} {
		r.Git("config", s[0], s[1])
	}
	return markers
}

// Partial turns the repository into a partial clone that lacks one blob, given by a revision such as HEAD:a.txt. The
// remote to fetch it from is a marker program.
func (r Repo) Partial(revision string) (markers string) {
	r.T.Helper()
	if runtime.GOOS == "windows" {
		r.T.Skip("the marker programs are shell scripts")
	}
	markers = r.T.TempDir()
	blob := strings.TrimSpace(r.Git("rev-parse", revision))
	var keep strings.Builder
	for line := range strings.Lines(r.Git("rev-list", "--objects", "--all")) {
		if id, _, _ := strings.Cut(strings.TrimSpace(line), " "); id != blob {
			keep.WriteString(id + "\n")
		}
	}
	pack := filepath.Join(r.Dir, ".git", "objects", "pack")
	cmd := exec.Command("git", "-C", r.Dir, "pack-objects", "--quiet", filepath.Join(pack, "pack"))
	cmd.Stdin = strings.NewReader(keep.String())
	id, err := cmd.Output()
	if err != nil {
		r.T.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pack, "pack-"+strings.TrimSpace(string(id))+".promisor"), nil, 0o600); err != nil {
		r.T.Fatal(err)
	}
	r.Git("prune-packed", "--quiet")
	if err := os.Remove(filepath.Join(r.Dir, ".git", "objects", blob[:2], blob[2:])); err != nil {
		r.T.Fatal(err)
	}
	for _, s := range [][2]string{
		{"protocol.ext.allow", "always"}, {"remote.origin.url", "ext::" + program(r.T, markers, "transport")}, {"remote.origin.promisor", "true"},
		{"core.repositoryformatversion", "1"}, {"extensions.partialClone", "origin"},
	} {
		r.Git("config", s[0], s[1])
	}
	return markers
}

// program writes a script that leaves a file with its name in markers.
func program(t testing.TB, markers, name string) string {
	t.Helper()
	path := filepath.Join(markers, name+".sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n: > '"+filepath.Join(markers, name)+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// Started returns the names of the marker programs that ran.
func Started(t testing.TB, markers string) []string {
	t.Helper()
	entries, err := os.ReadDir(markers)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if name := entry.Name(); filepath.Ext(name) != ".sh" && name != "included" {
			names = append(names, name)
		}
	}
	return names
}
