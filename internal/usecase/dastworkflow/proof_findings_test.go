package dastworkflow

import (
	"context"
	"errors"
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
			Claim: judgment.DASTClaim{CWE: "CWE-79", Location: good.Endpoint, Rule: good.CheckID, Source: "synapse_dast_active", Fingerprint: fingerprint, ProofEvidenceID: proofID}}
	}
	refuted := confirmed("j-refuted", "good")
	refuted.State = judgment.StateRefuted
	newDAST := func(in finding.DASTInput) finding.Finding {
		in.CWE, in.Location, in.Rule = "CWE-79", good.Endpoint, good.CheckID
		f, err := finding.NewDAST("f1", "eng", in, time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	scan := newDAST(finding.DASTInput{Source: "synapse_dast_active", Fingerprint: fingerprint})
	probe := newDAST(finding.DASTInput{JudgmentID: "j-code"})
	other := finding.Finding{ID: "f2", Kind: finding.KindManual, Title: "Runtime-confirmed: by hand"}

	for _, tc := range []struct {
		name      string
		finding   finding.Finding
		judgments []judgment.Judgment
		want      string // empty: shown as stored
	}{
		{"valid proof", scan, []judgment.Judgment{confirmed("j1", "good")}, ""},
		{"contradictory proof", scan, []judgment.Judgment{confirmed("j1", "bad")}, "contradicts itself"},
		{"unreadable proof", scan, []judgment.Judgment{confirmed("j1", "broken")}, "cannot be read"},
		{"missing proof", scan, []judgment.Judgment{confirmed("j1", "gone")}, "No stored proof"},
		{"no judgment", scan, nil, "No stored proof"},
		{"a refuted judgment does not count", scan, []judgment.Judgment{refuted}, "No stored proof"},
		{"valid proof after a bad one", scan, []judgment.Judgment{confirmed("j1", "bad"), confirmed("j2", "good")}, ""},
		{"valid proof before a bad one", scan, []judgment.Judgment{confirmed("j1", "good"), confirmed("j2", "bad")}, ""},
		{"probe of a code judgment", probe, nil, ""},
		{"another kind", other, nil, ""},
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
			if tc.want == "" {
				if !reflect.DeepEqual(got[1], tc.finding) {
					t.Fatalf("finding changed: %+v", got[1])
				}
				return
			}
			shown := got[1]
			if shown.Title != "Proof not valid: "+good.CheckID+" (CWE-79) at "+good.Endpoint || !strings.Contains(shown.Description, tc.want) || shown.Reachability != "unknown" {
				t.Fatalf("shown = %q, %q, %q", shown.Title, shown.Description, shown.Reachability)
			}
			shown.Title, shown.Description, shown.Reachability = tc.finding.Title, tc.finding.Description, tc.finding.Reachability
			if !reflect.DeepEqual(shown, tc.finding) {
				t.Fatalf("other fields changed: %+v", shown)
			}
		})
	}

	t.Run("a read failure is not presented as confirmed", func(t *testing.T) {
		for name, p := range map[string]*FindingPresenter{
			"judgments": presenter(t, judgmentList{err: errors.New("store down")}, lookup),
			"proof":     presenter(t, judgmentList{items: []judgment.Judgment{confirmed("j1", "good")}}, reviewLookup{err: errors.New("store down")}),
		} {
			if got, err := p.PresentFindings(t.Context(), "eng", []finding.Finding{scan}); err == nil || got != nil {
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
