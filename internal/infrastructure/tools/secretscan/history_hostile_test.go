package secretscan

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo/gitrepotest"
)

func TestSecretHistoryStartsNoProgramOfTheRepository(t *testing.T) {
	repo := gitrepotest.New(t)
	repo.Write("old.env", "AWS_ACCESS_KEY_ID=AKIAQYLPMN5HFIQR7XYA\n")
	repo.Git("add", ".")
	repo.Git("commit", "--quiet", "-m", "key")
	repo.Git("rm", "--quiet", "old.env")
	repo.Git("commit", "--quiet", "-m", "drop key")
	markers := repo.Hostile()
	report, err := New().ScanHistory(t.Context(), repo.Dir)
	if err != nil || len(report.Findings) == 0 || report.Findings[0].Commit == "" {
		t.Errorf("findings = %+v, err = %v", report.Findings, err)
	}
	if report.Truncated {
		t.Error("the report says that a blob is missing")
	}
	if got := gitrepotest.Started(t, markers); len(got) != 0 {
		t.Fatalf("programs of the repository ran: %v", got)
	}
}

func TestSecretHistoryOfAPartialCloneIsTruncated(t *testing.T) {
	repo := gitrepotest.New(t)
	repo.Write("old.env", "AWS_ACCESS_KEY_ID=AKIAQYLPMN5HFIQR7XYA\n")
	repo.Write("lost.txt", "lost\n")
	repo.Git("add", ".")
	repo.Git("commit", "--quiet", "-m", "key")
	repo.Git("rm", "--quiet", "old.env", "lost.txt")
	repo.Git("commit", "--quiet", "-m", "drop key")
	markers := repo.Partial("HEAD~1:lost.txt")
	report, err := New().ScanHistory(t.Context(), repo.Dir)
	if err != nil || len(report.Findings) == 0 || !report.Truncated {
		t.Errorf("report = %+v, err = %v, want the finding and a truncated report", report, err)
	}
	if got := gitrepotest.Started(t, markers); len(got) != 0 {
		t.Fatalf("programs of the repository ran: %v", got)
	}
}

// A reference clone borrows objects from a folder outside it. Only a person scanning their own checkout may do that.
func TestSecretHistoryOfAReferenceClone(t *testing.T) {
	repo := gitrepotest.New(t)
	repo.Write("old.env", "AWS_ACCESS_KEY_ID=AKIAQYLPMN5HFIQR7XYA\n")
	repo.Git("add", ".")
	repo.Git("commit", "--quiet", "-m", "key")
	clone := filepath.Join(t.TempDir(), "clone")
	repo.Git("clone", "--quiet", "--shared", repo.Dir, clone)
	if report, err := New().ScanHistory(t.Context(), clone); !errors.Is(err, gitrepo.ErrForeign) {
		t.Errorf("report = %+v, err = %v, want ErrForeign", report, err)
	}
	if report, err := New().WithOwnCheckout().ScanHistory(t.Context(), clone); err != nil || len(report.Findings) == 0 {
		t.Errorf("report = %+v, err = %v, want the finding", report, err)
	}
}

// A partial clone that has fetched everything since is complete.
func TestSecretHistoryOfAPartialCloneWithEveryObject(t *testing.T) {
	repo := gitrepotest.New(t)
	repo.Git("config", "remote.origin.promisor", "true")
	if report, err := New().ScanHistory(t.Context(), repo.Dir); err != nil || report.Truncated {
		t.Errorf("report = %+v, err = %v, want a complete report", report, err)
	}
}
