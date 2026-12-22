package analysis

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeDASTRecorder struct {
	calls    []judgment.Judgment
	verifier string
	err      error
}

func (f *fakeDASTRecorder) RecordConfirmedDAST(_ context.Context, verifier string, j judgment.Judgment) error {
	f.verifier = verifier
	f.calls = append(f.calls, j)
	return f.err
}

// VerifyRuntime confirming a CapSAST judgment fires the DAST recorder (runtime-proven), NOT the SAST one.
func TestVerifyRuntimeConfirmedSASTEmitsDASTNotSAST(t *testing.T) {
	svc, _, _, _ := newSvc()
	dast := &fakeDASTRecorder{}
	sast := &fakeSASTRecorder{}
	svc.SetDASTRecorder(dast)
	svc.SetSASTRecorder(sast)
	j, _ := svc.Propose(context.Background(), "system:taint-scan", "e1", judgment.CapSAST, judgment.SubjectDataFlow, "flow1", sastClaim())
	if _, err := svc.VerifyRuntime(context.Background(), "human:bob", "e1", j.ID, 85, "proof_class=runtime_confirmed; safe canary callback observed", j.Version); err != nil {
		t.Fatalf("verify runtime: %v", err)
	}
	if len(dast.calls) != 1 || dast.calls[0].Capability != judgment.CapSAST || dast.calls[0].SubjectID != "flow1" {
		t.Fatalf("a runtime-confirmed CapSAST must emit exactly one DAST finding: %+v", dast.calls)
	}
	if len(sast.calls) != 0 {
		t.Fatalf("a runtime confirmation must NOT also emit a SAST finding (no duplicate): %+v", sast.calls)
	}
	if dast.verifier != "human:bob" {
		t.Errorf("the verifier must be threaded to the DAST recorder (audit attribution), got %q", dast.verifier)
	}
}

func TestVerifyConfirmedNativeDASTEmitsDAST(t *testing.T) {
	svc, _, _, _ := newSvc()
	dast := &fakeDASTRecorder{}
	sast := &fakeSASTRecorder{}
	svc.SetDASTRecorder(dast)
	svc.SetSASTRecorder(sast)
	svc.SetProofReviewer(&fakeProofReviewer{})
	claim := judgment.DASTClaim{CWE: "CWE-79", Location: "/search", Rule: "reflected-xss", Source: "first_party", Fingerprint: "search_reflection", ProofEvidenceID: "proof-1"}
	j, err := svc.Propose(context.Background(), "system:dast", "e1", judgment.CapDAST, judgment.SubjectEngagement, "e1", claim)
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	if _, err := svc.Verify(context.Background(), "human:bob", "e1", j.ID, 85, "redacted proof observed", j.Version); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(dast.calls) != 1 || len(sast.calls) != 0 {
		t.Fatalf("native DAST promotion = dast:%d sast:%d", len(dast.calls), len(sast.calls))
	}
}

// The STATIC path (Verify) confirming a CapSAST judgment fires the SAST recorder, NOT the DAST one — proving
// the two paths are cleanly separated and neither double-emits.
func TestVerifyRuntimeConfirmedSASTRetriesProjection(t *testing.T) {
	svc, _, _, _ := newSvc()
	rec := &fakeDASTRecorder{err: errors.New("attribution unavailable")}
	svc.SetDASTRecorder(rec)
	j, _ := svc.Propose(context.Background(), "system:taint-scan", "e1", judgment.CapSAST, judgment.SubjectDataFlow, "flow1", sastClaim())
	confirmed, err := svc.VerifyRuntime(context.Background(), "human:bob", "e1", j.ID, 85, "proof_class=runtime_confirmed; observed", j.Version)
	if err != nil || confirmed.State != judgment.StateConfirmed {
		t.Fatalf("initial verification = %+v, %v", confirmed, err)
	}
	rec.err = nil
	if _, err := svc.VerifyRuntime(context.Background(), "human:bob", "e1", j.ID, 85, "retry projection", confirmed.Version); err != nil {
		t.Fatalf("retry confirmed projection: %v", err)
	}
	if len(rec.calls) != 2 {
		t.Fatalf("want confirmation and projection retry, got %d calls", len(rec.calls))
	}
}

func TestVerifyStaticConfirmedSASTEmitsSASTNotDAST(t *testing.T) {
	svc, _, _, _ := newSvc()
	dast := &fakeDASTRecorder{}
	sast := &fakeSASTRecorder{}
	svc.SetDASTRecorder(dast)
	svc.SetSASTRecorder(sast)
	j, _ := svc.Propose(context.Background(), "system:taint-scan", "e1", judgment.CapSAST, judgment.SubjectDataFlow, "flow1", sastClaim())
	if _, err := svc.Verify(context.Background(), "human:bob", "e1", j.ID, 85, "static source-to-sink verified", j.Version); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(sast.calls) != 1 {
		t.Fatalf("a static-confirmed CapSAST must emit exactly one SAST finding: %+v", sast.calls)
	}
	if len(dast.calls) != 0 {
		t.Fatalf("a static confirmation must NOT emit a DAST finding: %+v", dast.calls)
	}
}

// A runtime verdict BELOW the bar REFUTES the gated judgment — no DAST finding (only a confirmed one promotes).
func TestVerifyRuntimeRefutedDoesNotEmit(t *testing.T) {
	svc, _, _, _ := newSvc()
	dast := &fakeDASTRecorder{}
	svc.SetDASTRecorder(dast)
	j, _ := svc.Propose(context.Background(), "system:taint-scan", "e1", judgment.CapSAST, judgment.SubjectDataFlow, "flow1", sastClaim())
	if _, err := svc.VerifyRuntime(context.Background(), "human:bob", "e1", j.ID, 40, "proof_class=needs_more_proof; inconclusive", j.Version); err != nil {
		t.Fatalf("verify runtime: %v", err)
	}
	if len(dast.calls) != 0 {
		t.Fatalf("a refuted (sub-bar) runtime verification must NOT emit a DAST finding: %+v", dast.calls)
	}
}

// The DAST emit is BEST-EFFORT — a recorder failure leaves the judgment confirmed and audits the failure.
func TestVerifyRuntimeDASTEmitFailureDoesNotRollback(t *testing.T) {
	svc, _, _, audit := newSvc()
	svc.SetDASTRecorder(&fakeDASTRecorder{err: errors.New("repo down")})
	j, _ := svc.Propose(context.Background(), "system:taint-scan", "e1", judgment.CapSAST, judgment.SubjectDataFlow, "flow1", sastClaim())
	got, err := svc.VerifyRuntime(context.Background(), "human:bob", "e1", j.ID, 85, "proof_class=runtime_confirmed; observed", j.Version)
	if err != nil {
		t.Fatalf("a failed dast-finding emit must NOT fail the already-confirmed verify: %v", err)
	}
	if got.State != judgment.StateConfirmed {
		t.Fatalf("the judgment must still be confirmed, got %s", got.State)
	}
	found := false
	for _, a := range audit.actions {
		if a == "dast_finding.emit_failed" {
			found = true
		}
	}
	if !found {
		t.Errorf("a failed DAST emit must be audited (best-effort, not silent), got %v", audit.actions)
	}
}

// A process that confirms without a recorder leaves an audit entry, and a repeated failure adds no other.
func TestConfirmWithoutRecorderIsAuditedOnce(t *testing.T) {
	for _, tc := range []struct {
		action     string
		capability judgment.Capability
		claim      judgment.Claim
		runtime    bool
	}{
		{"dast_finding.emit_failed", judgment.CapSAST, sastClaim(), true},
		{"sast_finding.emit_failed", judgment.CapSAST, sastClaim(), false},
		{"threat_finding.emit_failed", judgment.CapThreat, judgment.ThreatClaim{Category: judgment.Spoofing}, false},
	} {
		t.Run(tc.action, func(t *testing.T) {
			svc, _, _, audit := newSvc()
			verify := svc.Verify
			if tc.runtime {
				verify = svc.VerifyRuntime
			}
			j, err := svc.Propose(context.Background(), "system:scan", "e1", tc.capability, judgment.SubjectDataFlow, "flow1", tc.claim)
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				if j, err = verify(context.Background(), "human:bob", "e1", j.ID, 85, "observed", j.Version); err != nil {
					t.Fatal(err)
				}
			}
			var got []ports.AuditEntry
			for _, e := range audit.entries {
				if e.Action == tc.action {
					got = append(got, e)
				}
			}
			if len(got) != 1 || got[0].Actor != "human:bob" || got[0].Target != j.ID.String() || got[0].Metadata["reason"] != "recorder_not_configured" {
				t.Fatalf("audit entries = %+v, want one for the missing recorder", got)
			}
		})
	}
}

func TestEmitRuntimeFindingNeedsADistinctConfirmation(t *testing.T) {
	svc, _, sealer, _ := newSvc()
	rec := &fakeDASTRecorder{}
	svc.SetDASTRecorder(rec)
	j, err := svc.Propose(context.Background(), "system:taint-scan", "e1", judgment.CapSAST, judgment.SubjectDataFlow, "flow1", sastClaim())
	if err != nil {
		t.Fatal(err)
	}
	confirmed := j
	confirmed.State, confirmed.EvidenceScore, confirmed.VerifiedBy = judgment.StateConfirmed, 85, "human:bob"
	self, unnamed := confirmed, confirmed
	self.VerifiedBy, unnamed.VerifiedBy = self.ProposedBy, ""
	sealed := len(sealer.kinds)
	for name, refused := range map[string]judgment.Judgment{"proposed": j, "self-verified": self, "no verifier": unnamed} {
		if err := svc.EmitRuntimeFinding(context.Background(), refused); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", name, err)
		}
	}
	if len(rec.calls) != 0 {
		t.Fatalf("recorded %d unconfirmed judgments", len(rec.calls))
	}
	if err := svc.EmitRuntimeFinding(context.Background(), confirmed); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 || rec.verifier != "human:bob" || len(sealer.kinds) != sealed {
		t.Fatalf("calls=%d verifier=%q new seals=%d", len(rec.calls), rec.verifier, len(sealer.kinds)-sealed)
	}
}

// A probe that refutes an already confirmed judgment adds no runtime finding, whoever confirmed it.
func TestRefutingProbeOfAConfirmedJudgmentDoesNotEmit(t *testing.T) {
	svc, _, _, audit := newSvc()
	rec := &fakeDASTRecorder{}
	svc.SetDASTRecorder(rec)
	svc.SetSASTRecorder(&fakeSASTRecorder{err: errors.New("no asset")})
	j, err := svc.Propose(context.Background(), "system:taint-scan", "e1", judgment.CapSAST, judgment.SubjectDataFlow, "flow1", sastClaim())
	if err != nil {
		t.Fatal(err)
	}
	if j, err = svc.Verify(context.Background(), "human:bob", "e1", j.ID, 85, "read the code", j.Version); err != nil {
		t.Fatal(err)
	}
	after, err := svc.VerifyRuntime(context.Background(), "human:carol", "e1", j.ID, 10, "proof_class=runtime_refuted; status=404", j.Version)
	if err != nil || after.State != judgment.StateConfirmed || after.VerifiedBy != "human:bob" {
		t.Fatalf("after the refuting probe: %+v, %v", after, err)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("a refuting probe recorded %d DAST findings", len(rec.calls))
	}
	for _, a := range audit.actions {
		if a == "dast_finding.emit_failed" {
			t.Fatal("a refuting probe is not a failed projection")
		}
	}
}

func TestRefuseSelfApprovedFindingIsAuditedOnce(t *testing.T) {
	svc, _, _, audit := newSvc()
	rec := &fakeDASTRecorder{}
	svc.SetDASTRecorder(rec)
	j := judgment.Judgment{ID: "j1", EngagementID: "e1", VerifiedBy: "human:bob", Version: 2}
	svc.RefuseSelfApprovedFinding(context.Background(), j)
	svc.RefuseSelfApprovedFinding(context.Background(), j)
	if len(rec.calls) != 0 || len(audit.entries) != 1 || audit.entries[0].Action != "dast_finding.emit_failed" ||
		audit.entries[0].Actor != "human:bob" || audit.entries[0].Metadata["reason"] != "probe_self_approved" {
		t.Fatalf("calls=%d audit=%+v", len(rec.calls), audit.entries)
	}
}
