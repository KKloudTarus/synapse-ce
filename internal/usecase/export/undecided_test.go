package export

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
)

func undecidedJ(findingID string, reasons ...string) judgment.Judgment {
	claim := judgment.ReachabilityClaim{Reachable: judgment.ReachUnknown, Tier: judgment.Tier2}
	for _, r := range reasons {
		claim.BlindConstructs = append(claim.BlindConstructs, judgment.UnresolvedReferenceLabel("cpp", r))
	}
	return reachJ(findingID, judgment.StateConfirmed, claim)
}

func TestUndecidedEvidenceIsNeitherUnreachedNorUnanalyzed(t *testing.T) {
	undecided := undecidedJ("f1", judgment.UnresolvedChainedMember)
	ev := DeriveReachabilityEvidence([]judgment.Judgment{undecided}, "f1")
	if ev.Label != LabelUndecided || !reflect.DeepEqual(ev.Reasons, []string{"chained_member"}) || len(ev.Path) != 0 {
		t.Fatalf("evidence = %+v", ev)
	}
	if other := DeriveReachabilityEvidence([]judgment.Judgment{undecided}, "f2"); other.Label != LabelNoAnalysis || other.Reasons != nil {
		t.Fatalf("another finding = %+v", other)
	}
	if ev := DeriveReachabilityEvidence([]judgment.Judgment{undecidedJ("f1")}, "f1"); ev.Label != LabelNoAnalysis {
		t.Fatalf("an unknown claim without a reason = %+v", ev)
	}
	reached := reachJ("f1", judgment.StateConfirmed, judgment.ReachabilityClaim{Reachable: judgment.Reachable, Tier: judgment.Tier1, Confidence: 90})
	for _, js := range [][]judgment.Judgment{{undecided, reached}, {reached, undecided}} {
		if ev := DeriveReachabilityEvidence(js, "f1"); ev.Label != LabelReachable || ev.Reasons != nil {
			t.Fatalf("a verdict must win, got %+v", ev)
		}
	}
}

func TestExportsCarryTheUndecidedReason(t *testing.T) {
	const text = "Reachability: undecided (the source calls a member of this name through another member)"
	export := func(js ...judgment.Judgment) (sarif, openvex, csaf string) {
		t.Helper()
		ctx, repo := context.Background(), memory.NewFindingRepository()
		if err := repo.Upsert(ctx, sampleFindings()); err != nil {
			t.Fatal(err)
		}
		svc := NewService(repo, fixedClock{}, "v1")
		svc.SetJudgments(&fakeJudgments{js: js})
		text := func(doc any, err error) string {
			t.Helper()
			b, merr := json.MarshalIndent(doc, "", "  ")
			if err != nil || merr != nil {
				t.Fatal(err, merr)
			}
			return string(b)
		}
		s, serr := svc.SARIF(ctx, "e1")
		o, oerr := svc.OpenVEX(ctx, "e1", "")
		c, cerr := svc.CSAFVEX(ctx, "e1")
		return text(s, serr), text(o, oerr), text(c, cerr)
	}
	open, dismissed := sampleFindings()[0], sampleFindings()[1]
	sarif, openvex, csaf := export(undecidedJ(open.ID.String(), judgment.UnresolvedChainedMember), undecidedJ(dismissed.ID.String(), judgment.UnresolvedChainedMember))
	if !strings.Contains(sarif, `"reachability": "undecided"`) || !strings.Contains(sarif, `"chained_member"`) {
		t.Fatalf("SARIF has no reason:\n%s", sarif)
	}
	// Only the open finding gets the note: a dismissed one already has its own justification.
	if strings.Count(openvex, text) != 1 || strings.Count(csaf, text) != 1 {
		t.Fatalf("notes: openvex %d, csaf %d", strings.Count(openvex, text), strings.Count(csaf, text))
	}

	// Without a reason the documents stay byte for byte the same, ids included.
	s0, o0, c0 := export()
	s1, o1, c1 := export(undecidedJ(open.ID.String()))
	if s0 != s1 || o0 != o1 || c0 != c1 {
		t.Fatal("a claim without a reason changed an export")
	}
	if strings.Contains(o0, "status_notes") || strings.Contains(c0, `"details"`) || strings.Contains(s0, "undecided") {
		t.Fatal("a finding without a reason must carry none")
	}
	var a, b VEXDoc
	if json.Unmarshal([]byte(o0), &a) != nil || json.Unmarshal([]byte(openvex), &b) != nil || a.ID == b.ID {
		t.Fatalf("the document id must follow its content: %q and %q", a.ID, b.ID)
	}
	var ca, cb CSAFDoc
	if json.Unmarshal([]byte(c0), &ca) != nil || json.Unmarshal([]byte(csaf), &cb) != nil || ca.Document.Tracking.ID == cb.Document.Tracking.ID {
		t.Fatalf("the CSAF tracking id must follow its content: %q", ca.Document.Tracking.ID)
	}
	for i := range a.Statements {
		if a.Statements[i].Status != b.Statements[i].Status || a.Statements[i].Justification != b.Statements[i].Justification {
			t.Fatalf("the reason changed a status: %+v and %+v", a.Statements[i], b.Statements[i])
		}
	}
}

// Two findings of one advisory and product share a statement, so the one that has a reason must win, in any order.
func TestSharedStatementKeepsTheReason(t *testing.T) {
	first := finding.Finding{ID: "a", EngagementID: "e1", Status: finding.StatusOpen, Severity: shared.SeverityHigh, DedupKey: "vuln:CVE-2024-1:curl:8.0"}
	second := first
	second.ID = "b"
	for _, id := range []string{"a", "b"} {
		in := vexInputData{findings: []finding.Finding{first, second}, unresolved: map[string][]string{id: {judgment.UnresolvedUnqualifiedCall}}}
		doc := buildOpenVEX("e1", in, time.Unix(1, 0), "v1", "")
		if len(doc.Statements) != 1 || doc.Statements[0].StatusNotes == "" {
			t.Fatalf("reason on %s: %+v", id, doc.Statements)
		}
	}
}

func TestSharedStatementKeepsEveryUndecidedReason(t *testing.T) {
	first := finding.Finding{ID: "a", EngagementID: "e1", Status: finding.StatusOpen, Severity: shared.SeverityHigh, DedupKey: "vuln:CVE-2024-1:curl:8.0"}
	second := first
	second.ID = "b"
	reasons := map[string][]string{
		"a": {judgment.UnresolvedUnqualifiedCall, judgment.UnresolvedChainedMember},
		"b": {judgment.UnresolvedChainedMember, judgment.UnresolvedUnknownReceiver},
	}
	want := judgment.UndecidedReachabilityText([]string{judgment.UnresolvedChainedMember, judgment.UnresolvedUnknownReceiver, judgment.UnresolvedUnqualifiedCall})
	var openID, csafID string
	for _, findings := range [][]finding.Finding{{first, second}, {second, first}} {
		in := vexInputData{findings: findings, unresolved: reasons}
		open := buildOpenVEX("e1", in, time.Unix(1, 0), "v1", "")
		csaf := buildCSAFVEX("e1", in, time.Unix(1, 0), "v1")
		if len(open.Statements) != 1 || open.Statements[0].Status != "affected" || open.Statements[0].StatusNotes != want {
			t.Fatalf("openvex statement = %+v, want notes %q", open.Statements, want)
		}
		if len(csaf.Vulnerabilities) != 1 || len(csaf.Vulnerabilities[0].Notes) != 1 || csaf.Vulnerabilities[0].Notes[0].Text != want {
			t.Fatalf("csaf vulnerabilities = %+v, want notes %q", csaf.Vulnerabilities, want)
		}
		if openID != "" && (open.ID != openID || csaf.Document.Tracking.ID != csafID) {
			t.Fatal("finding order changed export identifiers")
		}
		openID, csafID = open.ID, csaf.Document.Tracking.ID
	}
}
