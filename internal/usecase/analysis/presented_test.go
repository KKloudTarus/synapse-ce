package analysis

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type fakeProofReviewer struct {
	reason   string
	err      error
	reviewed []judgment.Claim
}

func (f *fakeProofReviewer) ReviewConfirmed(_ context.Context, _ shared.ID, claim judgment.Claim) (string, error) {
	f.reviewed = append(f.reviewed, claim)
	return f.reason, f.err
}

func presentedFixture(store *fakeStore) {
	dast := judgment.DASTClaim{CWE: "CWE-319", Location: "https://app.test/", Rule: "security-headers", Source: "first_party", Fingerprint: "sha256_abc", ProofEvidenceID: "proof-1"}
	for _, j := range []judgment.Judgment{
		{ID: "dast-confirmed", EngagementID: "e1", Capability: judgment.CapDAST, State: judgment.StateConfirmed, EvidenceScore: 75, Claim: dast},
		{ID: "dast-proposed", EngagementID: "e1", Capability: judgment.CapDAST, State: judgment.StateProposed, Claim: dast},
		{ID: "dast-refuted", EngagementID: "e1", Capability: judgment.CapDAST, State: judgment.StateRefuted, Claim: dast},
		{ID: "reach-confirmed", EngagementID: "e1", Capability: judgment.CapReachability, State: judgment.StateConfirmed, EvidenceScore: 90, Claim: reach()},
	} {
		store.saved = append(store.saved, j)
	}
}

func TestListPresented(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reviewer *fakeProofReviewer
		want     map[shared.ID][2]string
		reviews  int
	}{
		{
			name: "no reviewer presents the stored state",
			want: map[shared.ID][2]string{"dast-confirmed": {"confirmed", ""}, "dast-proposed": {"proposed", ""}, "dast-refuted": {"refuted", ""}, "reach-confirmed": {"confirmed", ""}},
		},
		{
			name:     "supported proof keeps the confirmation",
			reviewer: &fakeProofReviewer{},
			want:     map[shared.ID][2]string{"dast-confirmed": {"confirmed", ""}, "dast-proposed": {"proposed", ""}, "dast-refuted": {"refuted", ""}, "reach-confirmed": {"confirmed", ""}},
			reviews:  1,
		},
		{
			name:     "unsupported proof changes only the confirmed dast row",
			reviewer: &fakeProofReviewer{reason: "proof_inconsistent"},
			want:     map[shared.ID][2]string{"dast-confirmed": {PresentedUnsupported, "proof_inconsistent"}, "dast-proposed": {"proposed", ""}, "dast-refuted": {"refuted", ""}, "reach-confirmed": {"confirmed", ""}},
			reviews:  1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, _, _ := newSvc()
			presentedFixture(store)
			if tc.reviewer != nil {
				svc.SetProofReviewer(tc.reviewer)
			}
			before := append([]judgment.Judgment(nil), store.saved...)
			views, err := svc.ListPresented(t.Context(), "e1")
			if err != nil {
				t.Fatal(err)
			}
			if len(views) != len(tc.want) {
				t.Fatalf("got %d views, want %d", len(views), len(tc.want))
			}
			for i, v := range views {
				want := tc.want[v.ID]
				if v.PresentedState != want[0] || v.PresentationReason != want[1] {
					t.Errorf("%s: presented %q/%q, want %q/%q", v.ID, v.PresentedState, v.PresentationReason, want[0], want[1])
				}
				if !reflect.DeepEqual(v.Judgment, before[i]) {
					t.Errorf("%s: the view changed the stored judgment: %+v", v.ID, v.Judgment)
				}
			}
			if tc.reviewer != nil && len(tc.reviewer.reviewed) != tc.reviews {
				t.Fatalf("reviewed %d claims, want %d (only confirmed DAST judgments)", len(tc.reviewer.reviewed), tc.reviews)
			}
			if !reflect.DeepEqual(store.saved, before) {
				t.Fatal("ListPresented wrote to the store")
			}
		})
	}

	t.Run("review error fails the read", func(t *testing.T) {
		svc, store, _, _ := newSvc()
		presentedFixture(store)
		svc.SetProofReviewer(&fakeProofReviewer{err: errors.New("store down")})
		if views, err := svc.ListPresented(t.Context(), "e1"); err == nil || views != nil {
			t.Fatalf("ListPresented = %v, %v; want an error and no rows", views, err)
		}
	})
}
