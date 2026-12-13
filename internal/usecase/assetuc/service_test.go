package assetuc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/asset"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeClock struct{ t time.Time }

func (c fakeClock) Now() time.Time { return c.t }

type fakeIDs struct{ n int }

func (g *fakeIDs) NewID() shared.ID {
	g.n++
	return shared.ID(fmt.Sprintf("id-%d", g.n))
}

type fakeAudit struct{ entries []ports.AuditEntry }

func (a *fakeAudit) Record(_ context.Context, e ports.AuditEntry) error {
	a.entries = append(a.entries, e)
	return nil
}

func newTestService(t *testing.T) (*Service, *fakeAudit) {
	t.Helper()
	audit := &fakeAudit{}
	svc, err := NewService(memory.NewAssetStore(), audit, fakeClock{t: time.Unix(1000, 0).UTC()}, &fakeIDs{})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return svc, audit
}

func TestNewServiceRejectsNilDeps(t *testing.T) {
	if _, err := NewService(nil, &fakeAudit{}, fakeClock{}, &fakeIDs{}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("expected ErrValidation for nil repo, got %v", err)
	}
}

func TestUpsertAssetIsIdempotent(t *testing.T) {
	svc, audit := newTestService(t)
	ctx := context.Background()
	in := UpsertAssetInput{TenantID: "t1", Kind: asset.KindImage, Key: "sha256:abc", Name: "img"}

	first, err := svc.UpsertAsset(ctx, "actor", in)
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	second, err := svc.UpsertAsset(ctx, "actor", in)
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if first.ID != second.ID {
		t.Fatalf("re-observed asset must keep its id: %q vs %q", first.ID, second.ID)
	}
	list, err := svc.ListAssets(ctx, "t1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("idempotent upsert must not churn: got %d assets", len(list))
	}
	if len(audit.entries) != 2 {
		t.Fatalf("expected 2 audit entries, got %d", len(audit.entries))
	}
	if audit.entries[0].Action != "asset.upserted" {
		t.Fatalf("unexpected audit action %q", audit.entries[0].Action)
	}
}

func TestUpsertEdgeRequiresProvenance(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	err := svc.UpsertEdge(ctx, "actor", EdgeInput{TenantID: "t1", From: "a1", To: "a2", Kind: asset.EdgeRuns, Confidence: asset.EdgeObserved})
	if !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("edge without provenance must fail validation, got %v", err)
	}
}

func TestUpsertEdgePersistsAndAudits(t *testing.T) {
	svc, audit := newTestService(t)
	ctx := context.Background()
	if err := svc.UpsertEdge(ctx, "actor", EdgeInput{TenantID: "t1", From: "a1", To: "a2", Kind: asset.EdgeRuns, Provenance: "obs1", Confidence: asset.EdgeInferred}); err != nil {
		t.Fatalf("upsert edge: %v", err)
	}
	edges, err := svc.ListEdges(ctx, "t1")
	if err != nil {
		t.Fatalf("list edges: %v", err)
	}
	if len(edges) != 1 || edges[0].Kind != asset.EdgeRuns || edges[0].Confidence != asset.EdgeInferred {
		t.Fatalf("expected one inferred runs edge, got %+v", edges)
	}
	if len(audit.entries) != 1 || audit.entries[0].Action != "asset.edge_upserted" {
		t.Fatalf("expected edge audit entry, got %+v", audit.entries)
	}
}

func TestListAssetsTenantScoped(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	if _, err := svc.UpsertAsset(ctx, "actor", UpsertAssetInput{TenantID: "t1", Kind: asset.KindHost, Key: "h1"}); err != nil {
		t.Fatalf("t1: %v", err)
	}
	if _, err := svc.UpsertAsset(ctx, "actor", UpsertAssetInput{TenantID: "t2", Kind: asset.KindHost, Key: "h2"}); err != nil {
		t.Fatalf("t2: %v", err)
	}
	list, err := svc.ListAssets(ctx, "t1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 || list[0].Key != "h1" {
		t.Fatalf("tenant t1 should see only its asset, got %+v", list)
	}
}

func TestWorkloadsMapsWorkloadsToImages(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	img, err := svc.UpsertAsset(ctx, "actor", UpsertAssetInput{TenantID: "t1", Kind: asset.KindImage, Key: "sha256:img1", Name: "sha256:img1", Attributes: map[string]string{"image": "registry/checkout:1.4"}})
	if err != nil {
		t.Fatalf("image: %v", err)
	}
	wl, err := svc.UpsertAsset(ctx, "actor", UpsertAssetInput{TenantID: "t1", Kind: asset.KindWorkload, Key: "prod/shop/Deployment/checkout-api", Name: "checkout-api", Attributes: map[string]string{"namespace": "shop", "controller_kind": "Deployment", "service_account": "checkout"}})
	if err != nil {
		t.Fatalf("workload: %v", err)
	}
	// A non-workload, non-dependent asset must be ignored.
	if _, err := svc.UpsertAsset(ctx, "actor", UpsertAssetInput{TenantID: "t1", Kind: asset.KindHost, Key: "host/vm-1", Name: "vm-1"}); err != nil {
		t.Fatalf("host: %v", err)
	}
	for _, source := range []shared.ID{"obs1", "obs2"} {
		if err := svc.UpsertEdge(ctx, "actor", EdgeInput{TenantID: "t1", From: wl.ID, To: img.ID, Kind: asset.EdgeDependsOn, Provenance: source, Confidence: asset.EdgeObserved}); err != nil {
			t.Fatalf("edge: %v", err)
		}
	}

	got, err := svc.Workloads(ctx, "t1")
	if err != nil {
		t.Fatalf("workloads: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected exactly one workload (hosts/images excluded), got %d", len(got))
	}
	w := got[0]
	if w.Name != "checkout-api" || w.Kind != "Deployment" || w.Namespace != "shop" || w.Cluster != "prod" || w.ServiceAccount != "checkout" {
		t.Fatalf("workload fields wrong: %+v", w)
	}
	if len(w.Images) != 1 || w.Images[0].Digest != "sha256:img1" || w.Images[0].Ref != "registry/checkout:1.4" {
		t.Fatalf("expected the depended-on image, got %+v", w.Images)
	}
	edges, err := svc.ListEdges(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 2 || edges[0].Provenance != "obs1" || edges[1].Provenance != "obs2" {
		t.Fatalf("expected both source observations, got %+v", edges)
	}
}

func TestWorkloadsDistinguishesSharedImagesAndNamesAcrossNamespaces(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	upsert := func(in UpsertAssetInput) shared.ID {
		t.Helper()
		in.TenantID = "t1"
		a, err := svc.UpsertAsset(ctx, "actor", in)
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	const ref = "registry/checkout:latest"
	sharedImage := upsert(UpsertAssetInput{Kind: asset.KindImage, Key: "sha256:bbb", Name: ref, Attributes: map[string]string{"image": ref}})
	otherImage := upsert(UpsertAssetInput{Kind: asset.KindImage, Key: "sha256:aaa", Name: ref, Attributes: map[string]string{"image": ref}})
	workload := func(ns string) shared.ID {
		return upsert(UpsertAssetInput{
			Kind: asset.KindWorkload, Key: "prod/" + ns + "/Deployment/checkout", Name: "checkout",
			Attributes: map[string]string{"namespace": ns, "controller_kind": "Deployment"},
		})
	}
	shop, preview := workload("shop"), workload("preview")
	observe := func(wl, img, source shared.ID) {
		t.Helper()
		if err := svc.UpsertEdge(ctx, "actor", EdgeInput{TenantID: "t1", From: wl, To: img, Kind: asset.EdgeDependsOn, Provenance: source, Confidence: asset.EdgeObserved}); err != nil {
			t.Fatal(err)
		}
	}
	observe(shop, sharedImage, "obs1")
	observe(shop, sharedImage, "obs2")
	observe(preview, sharedImage, "obs1")
	observe(shop, otherImage, "obs1")

	got, err := svc.Workloads(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Namespace != "preview" || got[1].Namespace != "shop" {
		t.Fatalf("expected one checkout per namespace, got %+v", got)
	}
	common := WorkloadImage{Ref: ref, Digest: "sha256:bbb"}
	if !slices.Equal(got[0].Images, []WorkloadImage{common}) ||
		!slices.Equal(got[1].Images, []WorkloadImage{{Ref: ref, Digest: "sha256:aaa"}, common}) {
		t.Fatalf("expected distinct images ordered by digest per workload, got %+v", got)
	}
}
