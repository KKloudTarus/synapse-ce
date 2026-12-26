package githistory

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo/gitrepotest"
)

func TestHistoryStartsNoProgramOfTheRepository(t *testing.T) {
	repo := gitrepotest.New(t)
	markers := repo.Hostile()
	if got, err := New().CollectHistory(t.Context(), repo.Dir, "", 10); err != nil || !got.DirtyWorktree {
		t.Errorf("history = %+v, err = %v, want a changed work tree", got, err)
	}
	repo.Write("a.txt", "one\n")
	if got, err := New().CollectHistory(t.Context(), repo.Dir, "", 10); err != nil || !got.Available {
		t.Errorf("history = %+v, err = %v", got, err)
	}
	if got := gitrepotest.Started(t, markers); len(got) != 0 {
		t.Fatalf("programs of the repository ran: %v", got)
	}
}
