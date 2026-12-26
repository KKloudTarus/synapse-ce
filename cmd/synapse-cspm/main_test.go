package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/asset"
	"github.com/KKloudTarus/synapse-ce/internal/domain/cloudposture"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type stubConnector struct {
	inventory cloudposture.Inventory
	wait      bool
	err       error
}

var _ ports.CloudConnector = stubConnector{}

func (s stubConnector) Enumerate(ctx context.Context, _ ports.CloudScope) (cloudposture.Inventory, []cloudposture.CoverageIssue, error) {
	if s.wait {
		<-ctx.Done()
	}
	return s.inventory, nil, s.err
}

func (stubConnector) Evaluate(context.Context, cloudposture.Inventory) ([]cloudposture.PostureFinding, error) {
	return nil, nil
}

func TestEnumerateReturnsPartialInventoryAtTheDeadline(t *testing.T) {
	timeout := fmt.Errorf("list: %w", context.DeadlineExceeded)
	for _, provider := range []cloudposture.Provider{cloudposture.ProviderAWS, cloudposture.ProviderAzure, cloudposture.ProviderGCP} {
		partial := cloudposture.Inventory{Provider: provider, ScopeKey: "key", Complete: true, Resources: []cloudposture.Resource{{Provider: provider, ID: "read", Kind: asset.KindStorage}}}
		for name, tc := range map[string]struct {
			connector stubConnector
			resources int
			limited   bool
			err       error
		}{
			"finished in time":                 {stubConnector{inventory: partial}, 1, false, nil},
			"partial result":                   {stubConnector{inventory: partial, wait: true}, 1, true, nil},
			"partial result with error":        {stubConnector{inventory: partial, wait: true, err: timeout}, 1, true, nil},
			"nothing read":                     {stubConnector{wait: true, err: timeout}, 0, true, nil},
			"other failure at the deadline":    {stubConnector{wait: true, err: shared.ErrForbidden}, 0, false, shared.ErrForbidden},
			"network timeout before the limit": {stubConnector{err: timeout}, 0, false, context.DeadlineExceeded},
		} {
			t.Run(string(provider)+"/"+name, func(t *testing.T) {
				deadline := time.Now().Add(time.Hour)
				if tc.connector.wait {
					deadline = time.Now().Add(10 * time.Millisecond)
				}
				output, err := enumerate(context.Background(), tc.connector, ports.CloudScope{Provider: provider, Root: "root"}, deadline)
				if !errors.Is(err, tc.err) {
					t.Fatalf("error = %v, want %v", err, tc.err)
				}
				if tc.err != nil {
					return
				}
				limited := len(output.Coverage) == 1 && output.Coverage[0].Code == "time_limit_reached" && output.Coverage[0].Scope == "root"
				if len(output.Inventory.Resources) != tc.resources || limited != tc.limited || output.Inventory.Complete == tc.limited {
					t.Errorf("output = %#v, want %d resources and time limit %t", output, tc.resources, tc.limited)
				}
				if tc.resources != 0 && output.Inventory.ScopeKey != "key" {
					t.Errorf("scope key = %q, want the one the connector set", output.Inventory.ScopeKey)
				}
				if err := output.Inventory.Validate(); err != nil {
					t.Error(err)
				}
			})
		}
	}
}
