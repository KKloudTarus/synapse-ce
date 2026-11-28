package aftercommit

import (
	"context"
	"testing"
)

func TestDoRunsNowWithoutACollector(t *testing.T) {
	ran := 0
	Do(context.Background(), func(context.Context) { ran++ })
	if ran != 1 {
		t.Fatalf("ran %d times", ran)
	}
}

func TestCollectorDefersRunsInOrderAndDiscards(t *testing.T) {
	ctx, c := WithCollector(context.Background())
	var order []int
	Do(ctx, func(context.Context) { order = append(order, 1) })
	Do(ctx, func(context.Context) { order = append(order, 2) })
	if len(order) != 0 {
		t.Fatal("a collected side effect ran before Run")
	}
	c.Run(context.Background())
	if len(order) != 2 || order[0] != 1 || order[1] != 2 {
		t.Fatalf("order = %v", order)
	}
	c.Run(context.Background())
	if len(order) != 2 {
		t.Fatal("Run ran the side effects twice")
	}
	Do(ctx, func(context.Context) { order = append(order, 3) })
	var undone []int
	OnRollback(ctx, func(context.Context) { undone = append(undone, 1) })
	OnRollback(ctx, func(context.Context) { undone = append(undone, 2) })
	c.Rollback(context.Background())
	c.Run(context.Background())
	if len(order) != 2 {
		t.Fatal("a side effect of a rolled-back transaction ran")
	}
	if len(undone) != 2 || undone[0] != 2 || undone[1] != 1 {
		t.Fatalf("compensations ran %v, want reverse order", undone)
	}
	OnRollback(ctx, func(context.Context) { undone = append(undone, 3) })
	c.Run(context.Background())
	c.Rollback(context.Background())
	if len(undone) != 2 {
		t.Fatal("a compensation ran after its transaction committed")
	}
	if OnRollback(context.Background(), func(context.Context) {}) {
		t.Fatal("OnRollback without a collector must report false")
	}
}
