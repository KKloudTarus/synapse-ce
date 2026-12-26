package dastworkflow

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type judgmentList struct {
	items []judgment.Judgment
	err   error
}

func (l judgmentList) ListByEngagement(context.Context, shared.ID) ([]judgment.Judgment, error) {
	return l.items, l.err
}

func TestFindingPresenterPresentFindings(t *testing.T) {
	good := xssProof("https://app.test/search")
	bad := good
	bad.Exchanges = slices.Clone(good.Exchanges)
	bad.Exchanges[0].BodyBytes = 0
	bad.Hash = dastactive.ProofHash(bad)
	fingerprint := dastcheck.ActiveFingerprint(good.CheckID, good.Method, good.Endpoint, good.Location, good.Parameter)
	lookup := reviewLookup{items: map[shared.ID]evdom.Evidence{
		"good":   {ID: "good", Kind: evidenceKindActiveProof, Content: sealedJSON(t, good)},
		"bad":    {ID: "bad", Kind: evidenceKindActiveProof, Content: sealedJSON(t, bad)},
		"broken": {ID: "broken", Kind: evidenceKindActiveProof, Content: []byte(`{`)},
	}}
	confirmed := func(id, proofID string) judgment.Judgment {
		return judgment.Judgment{ID: shared.ID(id), EngagementID: "eng", Capability: judgment.CapDAST, State: judgment.StateConfirmed,
			Claim: judgment.DASTClaim{CWE: "CWE-79", Location: good.Endpoint, Rule: good.CheckID, Source: scanClaimSource, Fingerprint: fingerprint, ProofEvidenceID: proofID}}
	}
	refuted := confirmed("j-refuted", "good")
	refuted.State = judgment.StateRefuted
	refutedBad := confirmed("j-refuted-bad", "bad")
	refutedBad.State = judgment.StateRefuted
	newDAST := func(in finding.DASTInput) finding.Finding {
		in.CWE, in.Location, in.Rule = "CWE-79", good.Endpoint, good.CheckID
		f, err := finding.NewDAST("f1", "eng", in, time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	scan := newDAST(finding.DASTInput{Source: scanClaimSource, Fingerprint: fingerprint})
	probe := newDAST(finding.DASTInput{JudgmentID: "j-code"})
	other := finding.Finding{ID: "f2", Kind: finding.KindManual, Title: "Runtime-confirmed: by hand"}

	const invalid, unchecked = "Proof not valid: ", "Proof not available: "
	for _, tc := range []struct {
		name      string
		finding   finding.Finding
		judgments []judgment.Judgment
		label     string // empty: shown as stored
		want      string
	}{
		{"valid proof", scan, []judgment.Judgment{confirmed("j1", "good")}, "", ""},
		{"contradictory proof", scan, []judgment.Judgment{confirmed("j1", "bad")}, invalid, "contradicts itself"},
		{"unreadable proof", scan, []judgment.Judgment{confirmed("j1", "broken")}, unchecked, "cannot be read"},
		{"missing proof", scan, []judgment.Judgment{confirmed("j1", "gone")}, unchecked, "No stored proof"},
		{"a refuted judgment beside a bad one", scan, []judgment.Judgment{refuted, confirmed("j1", "bad")}, invalid, "contradicts itself"},
		{"a refuted judgment does not count", scan, []judgment.Judgment{refuted, refutedBad}, unchecked, "No stored proof"},
		{"valid proof after a bad one", scan, []judgment.Judgment{confirmed("j1", "bad"), confirmed("j2", "good")}, "", ""},
		{"valid proof before a bad one", scan, []judgment.Judgment{confirmed("j1", "good"), confirmed("j2", "bad")}, "", ""},
		{"probe of a code judgment", probe, nil, "", ""},
		{"another kind", other, nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := []finding.Finding{other, tc.finding}
			got := present(t, judgmentList{items: tc.judgments}, lookup, in)
			if !reflect.DeepEqual(in, []finding.Finding{other, tc.finding}) {
				t.Fatalf("the caller's findings changed: %+v", in)
			}
			if len(got) != 2 || !reflect.DeepEqual(got[0], other) {
				t.Fatalf("order or unrelated finding changed: %+v", got)
			}
			if tc.label == "" {
				if !reflect.DeepEqual(got[1], tc.finding) {
					t.Fatalf("finding changed: %+v", got[1])
				}
				return
			}
			shown := got[1]
			if shown.Title != tc.label+good.CheckID+" (CWE-79) at "+good.Endpoint || !strings.Contains(shown.Description, tc.want) || shown.Reachability != "unknown" {
				t.Fatalf("shown = %q, %q, %q", shown.Title, shown.Description, shown.Reachability)
			}
			shown.Title, shown.Description, shown.Reachability = tc.finding.Title, tc.finding.Description, tc.finding.Reachability
			if !reflect.DeepEqual(shown, tc.finding) {
				t.Fatalf("other fields changed: %+v", shown)
			}
		})
	}

	t.Run("imported findings are held to the proofs no judgment names", func(t *testing.T) {
		passive := ports.DASTProof{CheckID: "security-headers", Hash: strings.Repeat("a", 64)}
		header := newDAST(finding.DASTInput{Source: scanClaimSource, Fingerprint: "sha256_" + passive.Hash})
		item := func(id string) evdom.Evidence { return lookup.items[shared.ID(id)] }
		for name, tc := range map[string]struct {
			finding   finding.Finding
			judgments []judgment.Judgment
			proofs    []evdom.Evidence
			label     string
		}{
			"valid proof":                           {scan, nil, []evdom.Evidence{item("good")}, ""},
			"valid passive proof":                   {header, nil, []evdom.Evidence{{ID: "p", Kind: evidenceKindScanProof, Content: sealedJSON(t, passive)}}, ""},
			"valid proof after a bad one":           {scan, nil, []evdom.Evidence{item("bad"), item("good")}, ""},
			"valid proof before a bad one":          {scan, nil, []evdom.Evidence{item("good"), item("bad")}, ""},
			"contradictory proof":                   {scan, nil, []evdom.Evidence{item("bad")}, invalid},
			"proof of another weakness":             {header, nil, []evdom.Evidence{item("good")}, unchecked},
			"unreadable proof":                      {scan, nil, []evdom.Evidence{item("broken")}, unchecked},
			"no proof":                              {scan, nil, nil, unchecked},
			"another kind of evidence":              {scan, nil, []evdom.Evidence{{ID: "n", Kind: "manual_note", Content: item("good").Content}}, unchecked},
			"proof of a refuted judgment":           {scan, []judgment.Judgment{refuted}, []evdom.Evidence{item("good")}, unchecked},
			"new proof beside a confirmed judgment": {scan, []judgment.Judgment{confirmed("j1", "bad")}, []evdom.Evidence{item("bad"), item("good")}, invalid},
		} {
			items := map[shared.ID]evdom.Evidence{}
			for _, proof := range tc.proofs {
				items[proof.ID] = proof
			}
			got := present(t, judgmentList{items: tc.judgments}, reviewLookup{items: items, list: tc.proofs}, []finding.Finding{tc.finding})[0]
			if tc.label == "" && !reflect.DeepEqual(got, tc.finding) || !strings.HasPrefix(got.Title, tc.label) {
				t.Errorf("%s: shown as %q", name, got.Title)
			}
		}
	})

	t.Run("a reviewed repository presents each read and keeps the stored rows", func(t *testing.T) {
		stored := memory.NewFindingRepository()
		if err := stored.Upsert(t.Context(), []finding.Finding{scan}); err != nil {
			t.Fatal(err)
		}
		repo := presenter(t, judgmentList{items: []judgment.Judgment{confirmed("j1", "bad")}}, lookup).Reviewed(stored)
		all, err := repo.ListByEngagement(t.Context(), "eng")
		publishable, err2 := repo.ListPublishableByEngagement(t.Context(), "eng")
		one, err3 := repo.GetByEngagementAndID(t.Context(), "eng", scan.ID)
		if err := errors.Join(err, err2, err3); err != nil || len(all) != 1 || len(publishable) != 1 {
			t.Fatalf("reads = %v, %v, %v", all, publishable, err)
		}
		for name, f := range map[string]finding.Finding{"list": all[0], "publishable": publishable[0], "one": one} {
			if !strings.HasPrefix(f.Title, invalid) {
				t.Errorf("%s: title = %q", name, f.Title)
			}
		}
		if f, err := stored.GetByEngagementAndID(t.Context(), "eng", scan.ID); err != nil || f.Title != scan.Title {
			t.Errorf("stored title = %q, %v", f.Title, err)
		}
	})

	t.Run("a read failure is not presented as confirmed", func(t *testing.T) {
		for name, p := range map[string]*FindingPresenter{
			"judgments":           presenter(t, judgmentList{err: fmt.Errorf("%w: undecodable row", shared.ErrValidation)}, lookup),
			"proofs of an import": presenter(t, judgmentList{}, reviewLookup{err: errors.New("store down")}),
			"proof":               presenter(t, judgmentList{items: []judgment.Judgment{confirmed("j1", "good")}}, reviewLookup{err: errors.New("store down")}),
		} {
			if got, err := p.PresentFindings(t.Context(), "eng", []finding.Finding{scan}); err == nil || got != nil || errors.Is(err, shared.ErrValidation) {
				t.Errorf("%s: %+v, %v; want an error", name, got, err)
			}
		}
	})

	t.Run("dependencies are required", func(t *testing.T) {
		if _, err := NewFindingPresenter(nil, &ProofReviewer{}); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("nil judgments: %v", err)
		}
		if _, err := NewFindingPresenter(judgmentList{}, nil); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("nil reviewer: %v", err)
		}
	})
}

func presenter(t *testing.T, judgments judgmentList, lookup reviewLookup) *FindingPresenter {
	t.Helper()
	reviewer, err := NewProofReviewer(lookup, reviewVerifier{}, dastactive.Verifier{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewFindingPresenter(judgments, reviewer)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func present(t *testing.T, judgments judgmentList, lookup reviewLookup, in []finding.Finding) []finding.Finding {
	t.Helper()
	got, err := presenter(t, judgments, lookup).PresentFindings(t.Context(), "eng", in)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
