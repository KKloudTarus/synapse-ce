package gitdiff

import (
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo/gitrepotest"
)

func TestDiffStartsNoProgramOfTheRepository(t *testing.T) {
	repo := gitrepotest.New(t)
	markers := repo.Hostile()
	changed, err := Changed(t.Context(), repo.Dir, "HEAD")
	if err != nil || !changed.Has("a.txt", 2) || changed.Has("a.txt", 1) {
		t.Errorf("changed = %v, err = %v", changed, err)
	}
	head, base := strings.TrimSpace(repo.Git("rev-parse", "HEAD")), strings.TrimSpace(repo.Git("rev-parse", "HEAD~1"))
	if changes, err := FileChanges(t.Context(), repo.Dir, base, head); err != nil || len(changes) == 0 {
		t.Errorf("changes = %v, err = %v", changes, err)
	}
	if body, err := FileAtRevision(t.Context(), repo.Dir, head, "a.txt"); err != nil || string(body) != "one\n" {
		t.Errorf("body = %q, err = %v", body, err)
	}
	if got := gitrepotest.Started(t, markers); len(got) != 0 {
		t.Fatalf("programs of the repository ran: %v", got)
	}
}

// Missing objects of a partial clone are not downloaded, and the error says what to do.
func TestDiffExplainsAPartialClone(t *testing.T) {
	repo := gitrepotest.New(t)
	repo.Write("a.txt", "one\ntwo\n")
	repo.Git("commit", "--quiet", "-am", "two")
	markers := repo.Partial("HEAD~1:a.txt")
	_, err := Changed(t.Context(), repo.Dir, "HEAD~1")
	if err == nil || !strings.Contains(err.Error(), "partial clone") {
		t.Errorf("err = %v", err)
	}
	if got := gitrepotest.Started(t, markers); len(got) != 0 {
		t.Fatalf("programs of the repository ran: %v", got)
	}
}
