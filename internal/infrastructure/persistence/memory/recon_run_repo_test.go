package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// TestReconRunRepositoryBindsEveryRecordToItsTenant (#2007): the in-memory twin answers a run only to
// the tenant that saved it, as the PostgreSQL store does. An unbound caller acts as the default tenant.
func TestReconRunRepositoryBindsEveryRecordToItsTenant(t *testing.T) {
	const tenantA, tenantB shared.ID = "recon-mem-a", "recon-mem-b"
	inA := shared.WithTenant(context.Background(), tenantA)
	inB := shared.WithTenant(context.Background(), tenantB)
	owned := recon.Run{ID: "run-a", EngagementID: "eng-a", Tool: "subfinder", Target: "a.example", Status: recon.StatusRunning,
		StartedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}

	newRepo := func(t *testing.T) *ReconRunRepository {
		t.Helper()
		r := NewReconRunRepository()
		if err := r.Save(inA, owned); err != nil {
			t.Fatalf("owner save: %v", err)
		}
		return r
	}

	tests := []struct {
		name  string
		ctx   context.Context
		id    shared.ID
		eng   shared.ID
		found bool
	}{
		{name: "owner", ctx: inA, id: owned.ID, eng: owned.EngagementID, found: true},
		{name: "foreign tenant", ctx: inB, id: owned.ID, eng: owned.EngagementID},
		{name: "unbound acts as default tenant", ctx: context.Background(), id: owned.ID, eng: owned.EngagementID},
		{name: "absent", ctx: inA, id: "run-missing", eng: "eng-missing"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepo(t)
			got, err := r.Get(tc.ctx, tc.id)
			if tc.found {
				if err != nil || got.ID != owned.ID {
					t.Fatalf("get = %+v, %v; want the owned run", got, err)
				}
			} else if !errors.Is(err, shared.ErrNotFound) {
				t.Fatalf("get = %+v, %v; want not found", got, err)
			}
			list, err := r.ListByEngagement(tc.ctx, tc.eng)
			if err != nil {
				t.Fatalf("list: %v", err)
			}
			if want := map[bool]int{true: 1, false: 0}[tc.found]; len(list) != want {
				t.Fatalf("list returned %d runs, want %d", len(list), want)
			}
		})
	}

	t.Run("foreign tenant cannot overwrite the run", func(t *testing.T) {
		r := newRepo(t)
		hijack := owned
		hijack.Stage = "hijacked"
		if err := r.Save(inB, hijack); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("foreign save err = %v, want not found", err)
		}
		if got, _ := r.Get(inA, owned.ID); got.Stage != "" {
			t.Fatalf("owner's run changed: stage %q", got.Stage)
		}
	})

	t.Run("an id cannot move to another engagement", func(t *testing.T) {
		r := newRepo(t)
		moved := owned
		moved.EngagementID = "eng-other"
		if err := r.Save(inA, moved); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("engagement move err = %v, want validation", err)
		}
		if got, _ := r.Get(inA, owned.ID); got.EngagementID != owned.EngagementID {
			t.Fatalf("run moved to engagement %q", got.EngagementID)
		}
		if list, _ := r.ListByEngagement(inA, "eng-other"); len(list) != 0 {
			t.Fatalf("the other engagement lists %d runs, want 0", len(list))
		}
	})

	t.Run("stale listing carries the saving tenant", func(t *testing.T) {
		r := newRepo(t)
		stale, err := r.ListStaleRunning(context.Background(), owned.StartedAt.Add(time.Hour), 10)
		if err != nil || len(stale) != 1 || stale[0].TenantID != tenantA {
			t.Fatalf("stale = %+v, %v; want one run owned by %s", stale, err, tenantA)
		}
	})
}
