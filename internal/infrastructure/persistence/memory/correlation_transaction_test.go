package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestCorrelationStepIsolatesOnlyItsTenant(t *testing.T) {
	state, events := NewCorrelationStateStore(), NewIncidentEventStore()
	runner := NewCorrelationTransactionRunner(state, events)
	ctx := shared.WithTenant(t.Context(), "tenant")
	err := runner.Run(ctx, "tenant", func(tx context.Context) error {
		outside, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := state.LoadCorrelationState(outside, "eng", nil, 1); !errors.Is(err, context.Canceled) {
			t.Fatalf("state exposed: %v", err)
		}
		if _, err := events.LoadEvents(outside, "incident"); !errors.Is(err, context.Canceled) {
			t.Fatalf("incidents exposed: %v", err)
		}
		independent := shared.WithTenant(ctx, "other")
		if _, err := state.LoadCorrelationState(independent, "eng", nil, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := events.LoadEvents(independent, "incident"); err != nil {
			t.Fatal(err)
		}
		other := shared.WithTenant(tx, "other")
		if _, err := state.LoadCorrelationState(other, "eng", nil, 1); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("state accepted tenant change: %v", err)
		}
		if _, err := events.LoadEvents(other, "incident"); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("events accepted tenant change: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := state.LoadCorrelationState(ctx, "eng", nil, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := events.LoadEvents(ctx, "incident"); err != nil {
		t.Fatal(err)
	}
}

func TestSlowAuditAllowsAnotherTenantToProceed(t *testing.T) {
	state, events := NewCorrelationStateStore(), NewIncidentEventStore()
	runner := NewCorrelationTransactionRunner(state, events)
	first := shared.WithTenant(t.Context(), "first")
	second, cancel := context.WithTimeout(shared.WithTenant(t.Context(), "second"), 5*time.Second)
	defer cancel()
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- runner.Run(first, "first", func(ctx context.Context) error {
			close(started)
			select {
			case <-release:
				return nil
			case <-second.Done():
				return second.Err()
			}
		})
	}()
	select {
	case <-started:
	case <-second.Done():
		t.Fatal(second.Err())
	}
	// A regular transaction holds the process-wide lock. It must not wait on the first tenant.
	ordinary := shared.WithTenant(second, "first")
	conflict := NewTenantTransactionRunner().Run(ordinary, "first", func(ctx context.Context) error {
		_, err := events.LoadEvents(ctx, "incident")
		return err
	})
	if !errors.Is(conflict, shared.ErrConflict) {
		close(release)
		t.Fatalf("concurrent transaction: %v", conflict)
	}
	err := runner.Run(second, "second", func(ctx context.Context) error {
		if _, err := state.LoadCorrelationState(ctx, "eng", nil, 1); err != nil {
			return err
		}
		_, err := events.LoadEvents(ctx, "incident")
		return err
	})
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
