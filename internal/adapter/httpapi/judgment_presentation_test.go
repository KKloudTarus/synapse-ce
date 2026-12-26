package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/verdict"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	analysisuc "github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type presentationIDs struct{ n int }

func (s *presentationIDs) NewID() shared.ID {
	s.n++
	return shared.ID(fmt.Sprintf("presented-%d", s.n))
}

// TestListJudgmentsPresentsStoredContradictoryConfirmation stores a DAST judgment that was already
// confirmed against a proof whose own metadata contradicts its claim (a header claim with no
// captured headers), as a judgment confirmed before the verifier checked that would be. The list
// route must present it as unsupported with a closed reason, keep the stored fields, and leave the
// signed proof and the stored judgments byte-for-byte as they were.
func TestListJudgmentsPresentsStoredContradictoryConfirmation(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	const eng = shared.ID("eng-presented")
	vault, err := evidenceuc.NewService(memory.NewEvidenceStore(), nil, &harnessAudit{}, fixedClock{t: time.Unix(1, 0)}, &presentationIDs{})
	if err != nil {
		t.Fatal(err)
	}
	store := memory.NewJudgmentStore()
	svc, err := analysisuc.NewService(store, vault, &harnessAudit{}, fixedClock{t: time.Unix(1, 0)}, &presentationIDs{})
	if err != nil {
		t.Fatal(err)
	}
	reviewer, err := dastworkflowuc.NewProofReviewer(vault, dastchecks.NewEvaluator(), dastactive.Verifier{})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetProofReviewer(reviewer)

	// The evaluator emits both proofs, so both carry a valid hash. Only the auth proof contradicts
	// itself: it claims a header on a version 2 proof that records no captured headers.
	findings, err := dastchecks.NewEvaluator().Evaluate([]ports.DASTObservation{
		{Method: "GET", URL: "https://app.test/", Status: 200, BodySHA256: strings.Repeat("a", 64), HeadersCaptured: true},
		{Method: "GET", URL: "https://app.test/login", Status: 200, BodySHA256: strings.Repeat("a", 64), Headers: []string{"x-synapse-auth-weakness"}},
	}, []string{"security-headers", "auth-configured-weakness"})
	if err != nil {
		t.Fatal(err)
	}
	byCheck := map[string]ports.DASTFinding{}
	for _, f := range findings {
		byCheck[f.CheckID] = f
	}
	if len(byCheck) != 2 {
		t.Fatalf("fixture produced checks %v, want security-headers and auth-configured-weakness", byCheck)
	}
	sealed := map[string][]byte{}
	confirmed := func(id shared.ID, f ports.DASTFinding, proofID shared.ID, state judgment.State) judgment.Judgment {
		return judgment.Judgment{
			ID: id, EngagementID: eng, Capability: judgment.CapDAST, SubjectKind: judgment.SubjectEngagement, SubjectID: eng,
			Claim: judgment.DASTClaim{
				CWE: f.CWE, Location: f.Endpoint, Rule: f.CheckID, Source: "first_party",
				Fingerprint: "sha256_" + f.Proof.Hash, ProofEvidenceID: proofID.String(),
			},
			State: state, EvidenceScore: verdict.EvidenceThreshold, ProposedBy: "system:dast-engine", VerifiedBy: "system:dast-verifier", Version: 2,
		}
	}
	seal := func(f ports.DASTFinding) shared.ID {
		raw, err := json.Marshal(f.Proof)
		if err != nil {
			t.Fatal(err)
		}
		item, err := vault.Seal(ctx, eng, "dast_scan_proof", raw, "system:dast-engine")
		if err != nil {
			t.Fatal(err)
		}
		sealed[item.ID.String()] = raw
		return item.ID
	}
	contradictory, control := byCheck["auth-configured-weakness"], byCheck["security-headers"]
	contradictoryID, controlID := seal(contradictory), seal(control)
	for _, j := range []judgment.Judgment{
		confirmed("j-contradictory", contradictory, contradictoryID, judgment.StateConfirmed),
		confirmed("j-control", control, controlID, judgment.StateConfirmed),
		confirmed("j-missing-proof", control, "not-sealed", judgment.StateConfirmed),
		confirmed("j-proposed", contradictory, contradictoryID, judgment.StateProposed),
	} {
		if err := store.Save(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	before, err := store.ListByEngagement(ctx, eng)
	if err != nil {
		t.Fatal(err)
	}

	rt := &Router{judgments: svc, log: discardLog()}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/"+eng.String()+"/judgments", nil).WithContext(ctx)
	req.SetPathValue("id", eng.String())
	rec := httptest.NewRecorder()
	rt.listJudgments(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Judgments []map[string]any `json:"judgments"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]any{}
	for _, row := range body.Judgments {
		got[fmt.Sprint(row["ID"])] = row
	}
	for _, tc := range []struct {
		id, stored, presented, reason string
	}{
		{"j-contradictory", "confirmed", "unsupported", "proof_inconsistent"},
		{"j-control", "confirmed", "confirmed", ""},
		{"j-missing-proof", "confirmed", "unsupported", "proof_unavailable"},
		{"j-proposed", "proposed", "proposed", ""},
	} {
		row, ok := got[tc.id]
		if !ok {
			t.Fatalf("judgment %s missing from %s", tc.id, rec.Body.String())
		}
		if row["State"] != tc.stored || row["presented_state"] != tc.presented {
			t.Errorf("%s: State=%v presented_state=%v, want %s and %s", tc.id, row["State"], row["presented_state"], tc.stored, tc.presented)
		}
		reason, has := row["presentation_reason"]
		if tc.reason == "" && has {
			t.Errorf("%s: presentation_reason=%v on a supported row", tc.id, reason)
		}
		if tc.reason != "" && reason != tc.reason {
			t.Errorf("%s: presentation_reason=%v, want %s", tc.id, reason, tc.reason)
		}
		if row["verified_by"] != "system:dast-verifier" || row["EvidenceScore"] != float64(verdict.EvidenceThreshold) {
			t.Errorf("%s: stored verdict fields changed in the response: %v", tc.id, row)
		}
	}

	// The read only presents. The signed proofs, the chain and the stored judgments are unchanged.
	for id, raw := range sealed {
		item, found, err := vault.LookupSealedByID(ctx, eng, shared.ID(id))
		if err != nil || !found || !bytes.Equal(item.Content, raw) {
			t.Fatalf("sealed proof %s changed after the read: found=%v err=%v", id, found, err)
		}
	}
	report, err := vault.Verify(ctx, eng)
	if err != nil || !report.Intact || report.Verified != len(sealed) {
		t.Fatalf("evidence chain after the read: intact=%v links=%d err=%v", report.Intact, report.Verified, err)
	}
	after, err := store.ListByEngagement(ctx, eng)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("stored judgments changed after the read:\nbefore %+v\nafter  %+v", before, after)
	}
}
