package acquire

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo/gitrepotest"
)

// Synapse writes the configuration of its own clones, so this is a second line of defence: a step on a clone starts
// no hook, file monitor or remote helper even when one is configured.
func TestStepsOnACloneStartNoConfiguredProgram(t *testing.T) {
	repo := gitrepotest.New(t)
	repo.Write("a.txt", "two\n")
	repo.Git("commit", "--quiet", "-am", "two")
	markers := repo.Partial("HEAD~1:a.txt")
	hook := filepath.Join(repo.Dir, ".git", "hooks", "post-checkout")
	if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n: > '"+filepath.Join(markers, "hook")+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	acquirer := New().WithComparisonDepth(2)
	if _, ok := acquirer.gitRead(t.Context(), repo.Dir, "", nil, "checkout", "--detach", "HEAD"); !ok {
		t.Error("the checkout failed")
	}
	if acquirer.gitFetch(t.Context(), repo.Dir, "", nil, nil, "main", "refs/synapse-comparison/base") {
		t.Error("the fetch through a remote helper worked")
	}
	if got := gitrepotest.Started(t, markers); len(got) != 0 {
		t.Fatalf("programs of the repository ran: %v", got)
	}
}
