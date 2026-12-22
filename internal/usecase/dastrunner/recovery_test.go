package dastrunner

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type recoveryStub struct {
	judgments []judgment.Judgment
	findings  []finding.Finding
	sealed    map[shared.ID]evdom.Evidence
	refuse    map[shared.ID]error
	emitted   []shared.ID
	self      map[shared.ID]bool // by run
	refused   []shared.ID
}

func (s *recoveryStub) List(context.Context, shared.ID) ([]judgment.Judgment, error) {
	return s.judgments, nil
}

func (s *recoveryStub) EmitRuntimeFinding(_ context.Context, j judgment.Judgment) error {
	if err := s.refuse[j.ID]; err != nil {
		return err
	}
	s.emitted = append(s.emitted, j.ID)
	return nil
}

func (s *recoveryStub) RefuseSelfApprovedFinding(_ context.Context, j judgment.Judgment) {
	s.refused = append(s.refused, j.ID)
}

func (s *recoveryStub) DASTProbeSelfApproved(_ context.Context, engagementID, _, runID shared.ID, verifier string) (bool, error) {
	if engagementID != "eng" || verifier != "bob" {
		return false, errors.New("unexpected approval lookup")
	}
	if runID == "unreadable" {
		return false, errors.New("approvals unavailable")
	}
	return s.self[runID], nil
}

func (s *recoveryStub) ListByEngagement(context.Context, shared.ID) ([]finding.Finding, error) {
	return s.findings, nil
}

func (s *recoveryStub) LookupSealedByID(_ context.Context, _, id shared.ID) (evdom.Evidence, bool, error) {
	if id == "unreadable" {
		return evdom.Evidence{}, false, errors.New("store unavailable")
	}
	item, ok := s.sealed[id]
	return item, ok, nil
}

func sealedProbe(t *testing.T, judgmentID, proof string) evdom.Evidence {
	t.Helper()
	content, err := json.Marshal(sealedResult{JudgmentID: judgmentID, ProofClass: proof})
	if err != nil {
		t.Fatal(err)
	}
	return evdom.Evidence{ID: "ev", EngagementID: "eng", Kind: evidenceKindResult, Content: content, CreatedBy: "bob"}.Seal()
}

func confirmedCode(id shared.ID, rationale string) judgment.Judgment {
	return judgment.Judgment{ID: id, EngagementID: "eng", Capability: judgment.CapSAST, State: judgment.StateConfirmed,
		EvidenceScore: 90, ProposedBy: "system:taint-scan", VerifiedBy: "bob", VerdictRationale: rationale,
		Claim: judgment.SASTClaim{CWE: "CWE-89", Location: "/search", Rule: "taint"}}
}

const probeRationale = "proof_class=runtime_confirmed; operator text; evidence_id=other; evidence_id=ev; status=200"

func TestRecoverRequiresTheSealedProbeThatConfirmed(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*recoveryStub)
		want   int
	}{
		"confirmed by the probe": {func(*recoveryStub) {}, 1},
		"finding exists": {func(s *recoveryStub) {
			s.findings = []finding.Finding{{DedupKey: finding.DASTDedupKey("j1", "", "")}}
		}, 0},
		"verdict names no probe":  {func(s *recoveryStub) { s.judgments[0].VerdictRationale = "reviewed the code" }, 0},
		"judgment was refuted":    {func(s *recoveryStub) { s.judgments[0].State = judgment.StateRefuted }, 0},
		"score below the bar":     {func(s *recoveryStub) { s.judgments[0].EvidenceScore = 10 }, 0},
		"nothing sealed":          {func(s *recoveryStub) { s.sealed = nil }, 0},
		"probe refuted":           {func(s *recoveryStub) { s.sealed["ev"] = sealedProbe(t, "j1", "runtime_refuted") }, 0},
		"probe of another claim":  {func(s *recoveryStub) { s.sealed["ev"] = sealedProbe(t, "j2", "runtime_confirmed") }, 0},
		"probe by someone else":   {func(s *recoveryStub) { s.judgments[0].VerifiedBy = "carol" }, 0},
		"evidence of other kind":  {func(s *recoveryStub) { e := s.sealed["ev"]; e.Kind = "note"; s.sealed["ev"] = e.Seal() }, 0},
		"evidence of another job": {func(s *recoveryStub) { e := s.sealed["ev"]; e.EngagementID = "eng2"; s.sealed["ev"] = e.Seal() }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			s := &recoveryStub{judgments: []judgment.Judgment{confirmedCode("j1", probeRationale)},
				sealed: map[shared.ID]evdom.Evidence{"ev": sealedProbe(t, "j1", "runtime_confirmed")}}
			tc.change(s)
			r, err := NewFindingRecovery(s, s, s, s)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Recover(t.Context(), "eng"); err != nil {
				t.Fatal(err)
			}
			if len(s.emitted) != tc.want {
				t.Fatalf("emitted %v, want %d", s.emitted, tc.want)
			}
		})
	}
}

// Scan judgments share a finding by fingerprint. One whose proof is refused gives way to the next, a
// failure is reported, and neither stops the rest.
func TestRecoverScanJudgmentsAndFailures(t *testing.T) {
	scan := func(id shared.ID, fingerprint string) judgment.Judgment {
		return judgment.Judgment{ID: id, EngagementID: "eng", Capability: judgment.CapDAST, State: judgment.StateConfirmed, EvidenceScore: 90,
			ProposedBy: "system:dast-engine", VerifiedBy: "system:dast-verifier", Claim: judgment.DASTClaim{Source: "first_party", Fingerprint: fingerprint}}
	}
	broken := errors.New("proof store unavailable")
	s := &recoveryStub{
		judgments: []judgment.Judgment{
			confirmedCode("unread", "x; evidence_id=unreadable; status=200"),
			scan("refused", "a"), scan("first", "a"), scan("same", "a"), scan("broken", "b"), scan("last", "c"),
		},
		refuse: map[shared.ID]error{"refused": shared.ErrValidation, "broken": broken},
	}
	r, err := NewFindingRecovery(s, s, s, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Recover(t.Context(), "eng"); !errors.Is(err, broken) || errors.Is(err, shared.ErrValidation) {
		t.Fatalf("Recover = %v, want only the store failures", err)
	}
	if want := []shared.ID{"first", "last"}; !slices.Equal(s.emitted, want) {
		t.Fatalf("emitted %v, want %v", s.emitted, want)
	}
}

func TestRecoverRefusesATamperedProbeResult(t *testing.T) {
	item := sealedProbe(t, "j1", "runtime_refuted")
	item.Content = sealedProbe(t, "j1", "runtime_confirmed").Content
	s := &recoveryStub{judgments: []judgment.Judgment{confirmedCode("j1", probeRationale)}, sealed: map[shared.ID]evdom.Evidence{"ev": item}}
	r, err := NewFindingRecovery(s, s, s, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Recover(t.Context(), "eng"); !errors.Is(err, evdom.ErrChainBroken) || len(s.emitted) != 0 {
		t.Fatalf("Recover = %v, emitted %v", err, s.emitted)
	}
}

// The person behind a self-approved probe is looked up by the run its verdict names, for scan judgments
// too. A lookup failure records nothing.
func TestRecoverRefusesSelfApprovedProbes(t *testing.T) {
	scan := func(id shared.ID, run string) judgment.Judgment {
		return judgment.Judgment{ID: id, EngagementID: "eng", Capability: judgment.CapDAST, State: judgment.StateConfirmed, EvidenceScore: 90,
			ProposedBy: "system:dast-engine", VerifiedBy: "bob", VerdictRationale: "x; evidence_id=" + run + "-verifier-result; status=200",
			Claim: judgment.DASTClaim{Source: "first_party", Fingerprint: id.String()}}
	}
	s := &recoveryStub{judgments: []judgment.Judgment{scan("own", "run1"), scan("unread", "unreadable"), scan("other", "run2")}, self: map[shared.ID]bool{"run1": true}}
	r, err := NewFindingRecovery(s, s, s, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Recover(t.Context(), "eng"); err == nil {
		t.Fatal("the failed lookup was not reported")
	}
	if !slices.Equal(s.refused, []shared.ID{"own"}) || !slices.Equal(s.emitted, []shared.ID{"other"}) {
		t.Fatalf("refused %v, emitted %v", s.refused, s.emitted)
	}
}
