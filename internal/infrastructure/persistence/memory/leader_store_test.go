package memory

import (
	"context"
	"testing"
	"time"
)

func TestLeaderStoreLeaseHeld(t *testing.T) {
	ctx := context.Background()
	s := NewLeaderStore()
	now := time.Unix(1000, 0)
	if held, _ := s.LeaseHeld(ctx, "res", now); held {
		t.Fatal("an absent lease is held")
	}
	if _, _, err := s.Acquire(ctx, "res", "a", 15*time.Second, now); err != nil {
		t.Fatal(err)
	}
	if held, _ := s.LeaseHeld(ctx, "res", now.Add(time.Second)); !held {
		t.Fatal("a live lease is not held")
	}
	if held, _ := s.LeaseHeld(ctx, "res", now.Add(16*time.Second)); held {
		t.Fatal("an expired lease is held")
	}
	if err := s.Resign(ctx, "res", "a", now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if held, _ := s.LeaseHeld(ctx, "res", now.Add(3*time.Second)); held {
		t.Fatal("a resigned lease is held")
	}
}
