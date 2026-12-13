package evidence

import (
	"context"
	"errors"
	"testing"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type ledgerReadCounter struct {
	*memStore
	reads int
}

func (s *ledgerReadCounter) ListByEngagement(ctx context.Context, id shared.ID) ([]evdom.Evidence, error) {
	s.reads++
	return s.memStore.ListByEngagement(ctx, id)
}

func TestReportExhibitsBoundToVerifiedChain(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	blobs := newMemBlobs()
	svc, store, _ := newVault(t, blobs)
	capture := func(value string) evdom.Evidence {
		t.Helper()
		link, err := svc.CaptureArtifact(ctx, "eng", "operator", "capture", value, []byte(value), "")
		if err != nil {
			t.Fatal(err)
		}
		return link
	}
	first := capture("one")
	counter := &ledgerReadCounter{memStore: store}
	svc.store = counter
	rep, snapshot, err := svc.VerifyForReport(ctx, "eng")
	if err != nil || rep.Head != first.Hash || rep.Verified != 1 {
		t.Fatalf("verify: head %s, count %d, error %v", rep.Head, rep.Verified, err)
	}
	next := capture("two")
	rep.Items[0].StorageRef = next.StorageRef
	artifacts, err := snapshot.ListArtifacts(ctx, "eng")
	if err != nil || len(artifacts) != 1 || artifacts[0].SHA256 != first.StorageRef {
		t.Fatalf("selection drift: %v, %v", artifacts, err)
	}
	artifacts[0].SHA256 = next.StorageRef
	foreign := shared.WithTenant(ctx, "other")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, test := range []struct {
		ctx  context.Context
		eng  shared.ID
		want error
	}{{foreign, "eng", shared.ErrNotFound}, {t.Context(), "eng", shared.ErrNotFound}, {ctx, "other", shared.ErrNotFound}, {canceled, "eng", context.Canceled}} {
		if _, err := snapshot.ListArtifacts(test.ctx, test.eng); !errors.Is(err, test.want) {
			t.Errorf("list scope or cancellation: %v", err)
		}
		if _, err := snapshot.ArtifactBytes(test.ctx, test.eng, first.StorageRef); !errors.Is(err, test.want) {
			t.Errorf("read scope or cancellation: %v", err)
		}
	}
	if _, err := snapshot.ArtifactBytes(ctx, "eng", next.StorageRef); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("unverified append exposed: %v", err)
	}
	if data, err := snapshot.ArtifactBytes(ctx, "eng", first.StorageRef); err != nil || string(data) != "one" {
		t.Fatalf("read first: %q, %v", data, err)
	}
	if counter.reads != 1 {
		t.Fatalf("verification and exhibits read the ledger %d times", counter.reads)
	}
	if _, err := svc.ArtifactForEngagement(ctx, "eng", next.StorageRef); err != nil || counter.reads != 2 {
		t.Fatalf("standalone read must check current membership: %d reads, %v", counter.reads, err)
	}
	blobs.m[first.StorageRef] = []byte("altered")
	if _, err := snapshot.ArtifactBytes(ctx, "eng", first.StorageRef); !errors.Is(err, evdom.ErrChainBroken) {
		t.Fatalf("tamper: %v", err)
	}
	store.items["eng"][0].Imported = true
	_, imported, err := svc.VerifyForReport(ctx, "eng")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := imported.ArtifactBytes(ctx, "eng", first.StorageRef); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("imported bytes exposed: %v", err)
	}
	store.items["eng"][0].Content = []byte("changed")
	if _, view, err := svc.VerifyForReport(ctx, "eng"); !errors.Is(err, evdom.ErrChainBroken) || view != nil {
		t.Fatalf("broken ledger yielded provider: %v, %v", view, err)
	}
}
