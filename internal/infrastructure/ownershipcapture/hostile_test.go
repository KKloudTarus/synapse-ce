package ownershipcapture

import (
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/toolrunner"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo/gitrepotest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestOwnershipStartsNoProgramOfTheRepository(t *testing.T) {
	repo := gitrepotest.New(t)
	repo.Write("CODEOWNERS", "* @team\n")
	repo.Git("add", ".")
	repo.Git("commit", "--quiet", "-m", "owners")
	markers := repo.Hostile()
	ws := &ports.Workspace{Dir: repo.Dir, Commit: strings.TrimSpace(repo.Git("rev-parse", "HEAD"))}
	got, err := New(toolrunner.NewExecRunner(15*time.Second, maxContent+1)).ReadOwnershipSource(t.Context(), ports.AcquireRequest{Kind: ports.TargetGit}, ws)
	if err != nil || len(got.Files) != 1 || got.Files[0].Content != "* @team\n" {
		t.Errorf("capture = %+v, err = %v", got, err)
	}
	if got := gitrepotest.Started(t, markers); len(got) != 0 {
		t.Fatalf("programs of the repository ran: %v", got)
	}
}

func TestOwnershipOfAPartialCloneFetchesNothing(t *testing.T) {
	repo := gitrepotest.New(t)
	repo.Write("CODEOWNERS", "* @team\n")
	repo.Git("add", ".")
	repo.Git("commit", "--quiet", "-m", "owners")
	markers := repo.Partial("HEAD:CODEOWNERS")
	ws := &ports.Workspace{Dir: repo.Dir, Commit: strings.TrimSpace(repo.Git("rev-parse", "HEAD"))}
	got, err := New(toolrunner.NewExecRunner(15*time.Second, maxContent+1)).ReadOwnershipSource(t.Context(), ports.AcquireRequest{Kind: ports.TargetGit}, ws)
	if err == nil {
		t.Errorf("capture = %+v, want an error for the missing file", got)
	}
	if got := gitrepotest.Started(t, markers); len(got) != 0 {
		t.Fatalf("programs of the repository ran: %v", got)
	}
}
