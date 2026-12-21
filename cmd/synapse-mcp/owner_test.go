package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// ownerFake answers GetByIDInTenant from rows keyed by the tenant asked. A row stored under one
// tenant key with a different TenantID models a read that bypassed the tenant predicate.
type ownerFake struct {
	tenants []shared.ID
	rows    map[shared.ID]*engagement.Engagement
	listErr error
	getErr  map[shared.ID]error
	asked   []shared.ID
}

func (f *ownerFake) ListTenantIDs(context.Context) ([]shared.ID, error) { return f.tenants, f.listErr }

func (f *ownerFake) GetByIDInTenant(_ context.Context, tenantID, id shared.ID) (*engagement.Engagement, error) {
	f.asked = append(f.asked, tenantID)
	if err := f.getErr[tenantID]; err != nil {
		return nil, err
	}
	e, ok := f.rows[tenantID]
	if !ok || e.ID != id {
		return nil, shared.ErrNotFound
	}
	return e, nil
}

func TestResolveEngagementOwner(t *testing.T) {
	const eng = shared.ID("eng-1")
	backend := errors.New("dial tcp: connection refused")
	for _, tc := range []struct {
		name    string
		repo    *ownerFake
		id      shared.ID
		want    shared.ID
		wantErr error
	}{
		{
			name: "owner found in second tenant",
			repo: &ownerFake{tenants: []shared.ID{"alpha", "beta"}, rows: map[shared.ID]*engagement.Engagement{"beta": {ID: eng, TenantID: "beta"}}},
			id:   eng, want: "beta",
		},
		{
			name: "default tenant owner",
			repo: &ownerFake{tenants: []shared.ID{shared.DefaultTenant}, rows: map[shared.ID]*engagement.Engagement{shared.DefaultTenant: {ID: eng, TenantID: shared.DefaultTenant}}},
			id:   eng, want: shared.DefaultTenant,
		},
		{
			name: "row recorded under another tenant is not ownership",
			repo: &ownerFake{tenants: []shared.ID{"alpha", "beta"}, rows: map[shared.ID]*engagement.Engagement{"alpha": {ID: eng, TenantID: "beta"}}},
			id:   eng, wantErr: shared.ErrNotFound,
		},
		{
			name: "row without a recorded owner is not the default tenant's",
			repo: &ownerFake{tenants: []shared.ID{shared.DefaultTenant}, rows: map[shared.ID]*engagement.Engagement{shared.DefaultTenant: {ID: eng, TenantID: ""}}},
			id:   eng, wantErr: shared.ErrNotFound,
		},
		{
			name: "unknown engagement fails closed",
			repo: &ownerFake{tenants: []shared.ID{"alpha"}, rows: map[shared.ID]*engagement.Engagement{}},
			id:   "eng-missing", wantErr: shared.ErrNotFound,
		},
		{
			name: "empty tenant id is skipped",
			repo: &ownerFake{tenants: []shared.ID{"", "alpha"}, rows: map[shared.ID]*engagement.Engagement{"alpha": {ID: eng, TenantID: "alpha"}}},
			id:   eng, want: "alpha",
		},
		{
			name: "tenant listing failure",
			repo: &ownerFake{listErr: backend},
			id:   eng, wantErr: backend,
		},
		{
			name: "engagement read failure",
			repo: &ownerFake{tenants: []shared.ID{"alpha"}, getErr: map[shared.ID]error{"alpha": backend}},
			id:   eng, wantErr: backend,
		},
		{
			name: "empty engagement id",
			repo: &ownerFake{},
			id:   "", wantErr: shared.ErrValidation,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveEngagementOwner(context.Background(), tc.repo, tc.id)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if got != "" {
					t.Fatalf("owner = %q on error, want empty", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("owner = %q, err = %v, want %q", got, err, tc.want)
			}
			for _, asked := range tc.repo.asked {
				if asked.IsZero() {
					t.Fatal("an engagement read ran with an empty tenant")
				}
			}
		})
	}
}

// resolverFake answers the bounded owner lookup and records whether the per-tenant loop ran.
type resolverFake struct {
	ownerFake
	owner    shared.ID
	err      error
	resolved int
}

func (f *resolverFake) ResolveEngagementOwner(context.Context, shared.ID) (shared.ID, error) {
	f.resolved++
	return f.owner, f.err
}

func TestResolveEngagementOwnerPrefersTheBoundedLookup(t *testing.T) {
	const eng = shared.ID("eng-1")
	backend := errors.New("dial tcp: connection refused")
	for _, tc := range []struct {
		name    string
		repo    *resolverFake
		want    shared.ID
		wantErr error
	}{
		{name: "owner returned", repo: &resolverFake{owner: "beta"}, want: "beta"},
		{name: "not found", repo: &resolverFake{err: shared.ErrNotFound}, wantErr: shared.ErrNotFound},
		{name: "store unavailable", repo: &resolverFake{err: backend}, wantErr: backend},
		{name: "empty owner without error fails closed", repo: &resolverFake{}, wantErr: shared.ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The embedded per-tenant reader would answer "alpha"; it must not be consulted.
			tc.repo.tenants = []shared.ID{"alpha"}
			tc.repo.rows = map[shared.ID]*engagement.Engagement{"alpha": {ID: eng, TenantID: "alpha"}}
			got, err := resolveEngagementOwner(context.Background(), tc.repo, eng)
			if tc.repo.resolved != 1 {
				t.Fatalf("bounded lookup ran %d times, want 1", tc.repo.resolved)
			}
			if len(tc.repo.asked) != 0 {
				t.Fatalf("per-tenant reads ran for %v despite the bounded lookup", tc.repo.asked)
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || got != "" {
					t.Fatalf("owner = %q, err = %v, want %v", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("owner = %q, err = %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestCheckLockPoolSize(t *testing.T) {
	for _, tc := range []struct {
		maxConns int32
		wantErr  bool
	}{
		{maxConns: 1, wantErr: true},
		{maxConns: 2},
		{maxConns: 10},
	} {
		err := checkLockPoolSize(tc.maxConns)
		if (err != nil) != tc.wantErr {
			t.Fatalf("pool_max_conns=%d: err = %v, want error %v", tc.maxConns, err, tc.wantErr)
		}
		if err != nil && !strings.Contains(err.Error(), "pool_max_conns") {
			t.Fatalf("pool_max_conns=%d: error %q does not name the setting", tc.maxConns, err)
		}
	}
}
