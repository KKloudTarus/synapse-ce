package jobcompletion

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type tx struct{ runs int }

func (t *tx) Run(ctx context.Context, _ shared.ID, fn func(context.Context) error) error {
	t.runs++
	return fn(ctx)
}

type queue struct {
	err                 error
	verified, completed int
}

func (q *queue) CompleteLeased(context.Context, string, int64) error {
	q.completed++
	return q.err
}
func (q *queue) Complete(context.Context, string, int64) error { return nil }
func (q *queue) VerifyClaim(context.Context, string, int64) error {
	q.verified++
	return q.err
}

func TestFenceWithoutAClaimLeavesTheWriteToTheCaller(t *testing.T) {
	q := &queue{}
	f := New(&tx{}, q)
	wrote := false
	claimed, err := f.Commit(context.Background(), "t", func(context.Context) error { wrote = true; return nil })
	if claimed || err != nil || wrote || q.completed != 0 {
		t.Fatalf("claimed=%t err=%v wrote=%t", claimed, err, wrote)
	}
}

func TestCommitAcknowledgesAndMarksTheClaim(t *testing.T) {
	q := &queue{}
	f := New(&tx{}, q)
	ctx, claim := ports.WithQueueClaim(context.Background(), "job", 3)
	wrote := false
	claimed, err := f.Commit(ctx, "t", func(context.Context) error { wrote = true; return nil })
	if !claimed || err != nil || !wrote || q.completed != 1 || !claim.Completed() || !claim.Completing() {
		t.Fatalf("claimed=%t err=%v wrote=%t completed=%d", claimed, err, wrote, q.completed)
	}
}

func TestGuardVerifiesWithoutAcknowledging(t *testing.T) {
	q := &queue{}
	f := New(&tx{}, q)
	ctx, claim := ports.WithQueueClaim(context.Background(), "job", 3)
	if _, err := f.Guard(ctx, "t", func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if q.verified != 1 || q.completed != 0 || claim.Completed() || claim.Completing() {
		t.Fatalf("verified=%d completed=%d", q.verified, q.completed)
	}
}

func TestALostClaimWritesNothing(t *testing.T) {
	q := &queue{err: ports.ErrStaleLease}
	f := New(&tx{}, q)
	ctx, claim := ports.WithQueueClaim(context.Background(), "job", 3)
	for _, op := range []func(context.Context, shared.ID, func(context.Context) error) (bool, error){f.Commit, f.Guard} {
		wrote := false
		claimed, err := op(ctx, "t", func(context.Context) error { wrote = true; return nil })
		if !claimed || !errors.Is(err, ports.ErrStaleLease) || wrote || claim.Completed() {
			t.Fatalf("claimed=%t err=%v wrote=%t", claimed, err, wrote)
		}
	}
}

func TestAClaimedWriteWithoutFencingIsRefused(t *testing.T) {
	var f *Fence
	ctx, _ := ports.WithQueueClaim(context.Background(), "job", 3)
	if claimed, err := f.Commit(ctx, "t", func(context.Context) error { return nil }); !claimed || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("claimed=%t err=%v", claimed, err)
	}
	if New(nil, &queue{}) != nil {
		t.Fatal("a fence without a transaction runner must be nil")
	}
}
