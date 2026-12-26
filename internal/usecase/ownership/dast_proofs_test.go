package ownership

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/user"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type inboxReader struct {
	ports.OwnershipReader
	items []ports.OwnershipInboxItem
}

func (inboxReader) AuthorizeOwnership(context.Context, shared.ID, user.Permission) error { return nil }

func (r inboxReader) OwnershipInbox(context.Context, ports.OwnershipInboxFilter) (ports.OwnershipInboxPage, error) {
	return ports.OwnershipInboxPage{Items: append([]ports.OwnershipInboxItem(nil), r.items...), Total: len(r.items)}, nil
}

// engagementProofs rejects the proofs of one engagement and records what it was asked about.
type engagementProofs struct {
	bad  shared.ID
	err  error
	seen map[shared.ID][]string
}

func (p engagementProofs) PresentFindings(_ context.Context, engagementID shared.ID, in []finding.Finding) ([]finding.Finding, error) {
	out := append([]finding.Finding(nil), in...)
	for i, f := range out {
		p.seen[engagementID] = append(p.seen[engagementID], f.DedupKey)
		if engagementID == p.bad {
			out[i] = f.WithInvalidProof()
		}
	}
	return out, p.err
}

func TestInboxShowsReviewedDASTFindings(t *testing.T) {
	item := func(id, engagement shared.ID, kind finding.Kind) ports.OwnershipInboxItem {
		return ports.OwnershipInboxItem{ID: id, EngagementID: engagement, Kind: string(kind), Title: "Runtime-confirmed: " + id.String(), CWE: "CWE-79", DedupKey: "key-" + id.String()}
	}
	reader := inboxReader{items: []ports.OwnershipInboxItem{
		item("f1", "bad", finding.KindDAST), item("f2", "good", finding.KindDAST), item("f3", "bad", finding.KindManual), item("f4", "bad", finding.KindDAST),
	}}
	ctx := shared.WithTenant(t.Context(), "tenant")
	inbox := func(s *Service) (string, error) {
		page, err := s.Inbox(ctx, "alice", ports.OwnershipInboxFilter{Limit: 10})
		titles := []string{}
		for _, row := range page.Items {
			titles = append(titles, row.Title)
		}
		return strings.Join(titles, "|"), err
	}

	proofs := engagementProofs{bad: "bad", seen: map[shared.ID][]string{}}
	s := &Service{read: reader}
	s.SetDASTProofs(proofs)
	got, err := inbox(s)
	if want := "Proof not valid: f1|Runtime-confirmed: f2|Runtime-confirmed: f3|Proof not valid: f4"; err != nil || got != want {
		t.Errorf("titles = %q, %v; want %q", got, err, want)
	}
	if strings.Join(proofs.seen["bad"], ",") != "key-f1,key-f4" || strings.Join(proofs.seen["good"], ",") != "key-f2" {
		t.Errorf("reviewed keys = %v", proofs.seen)
	}

	proofs.err = errors.New("store down")
	s.SetDASTProofs(proofs)
	if got, err := inbox(s); err == nil || got != "" {
		t.Errorf("after a failed review: %q, %v; want an error", got, err)
	}
}
