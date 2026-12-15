package analysis

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// onceFailingAudit records nothing and fails every idempotent delivery with err.
type onceFailingAudit struct{ err error }

func (a onceFailingAudit) Record(context.Context, ports.AuditEntry) error     { return nil }
func (a onceFailingAudit) RecordOnce(context.Context, ports.AuditEntry) error { return a.err }

// The proposal and its pending audit entry are saved before the audit is delivered. A delivery
// failure, even one that wraps a domain sentinel, is reported as a partial write naming the saved
// judgment, so a caller cannot read it as a refusal and retry into a second proposal.
func TestProposeReportsAPartialWriteWhenTheAuditFailsAfterTheSave(t *testing.T) {
	const marker = "inert-private-marker-51c2"
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "infrastructure error", err: errors.New("audit unavailable")},
		{name: "wrapped conflict", err: errors.Join(errors.New(marker), shared.ErrConflict)},
		{name: "wrapped validation", err: errors.Join(errors.New(marker), shared.ErrValidation)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeStore{}
			svc, err := NewService(store, &fakeSealer{}, onceFailingAudit{err: tc.err}, fakeClock{}, &fakeIDs{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = svc.Propose(context.Background(), "agent:s1", "e1", judgment.CapReachability, judgment.SubjectFinding, "f1", reach())
			var partial *ports.PartialWriteError
			if !errors.As(err, &partial) {
				t.Fatalf("err = %v, want a *ports.PartialWriteError", err)
			}
			if len(store.saved) != 1 {
				t.Fatalf("saved %d judgments, want 1", len(store.saved))
			}
			if len(partial.IDs) != 1 || partial.IDs[0] != store.saved[0].ID {
				t.Fatalf("partial write names %v, want the saved judgment %s", partial.IDs, store.saved[0].ID)
			}
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want it to wrap the audit failure", err)
			}
			if len(store.pending) != 1 {
				t.Fatalf("pending audit entries = %d, want the undelivered one kept", len(store.pending))
			}
		})
	}
}

// A refusal before the save is not a partial write.
func TestProposeRefusalBeforeTheSaveIsNotAPartialWrite(t *testing.T) {
	svc, store, _, _ := newSvc()
	_, err := svc.Propose(context.Background(), "", "e1", judgment.CapReachability, judgment.SubjectFinding, "f1", reach())
	var partial *ports.PartialWriteError
	if !errors.Is(err, shared.ErrValidation) || errors.As(err, &partial) {
		t.Fatalf("err = %v, want a plain validation refusal", err)
	}
	if len(store.saved) != 0 {
		t.Fatalf("saved %d judgments, want 0", len(store.saved))
	}
}
