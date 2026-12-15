package dastworkflow

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

// runPassiveScan approves and runs a passive scan whose crawl returns result, and returns the
// scan result, the sealed DAST records and the judgment and verdict counts.
func runPassiveScan(t *testing.T, result dastcrawl.Result) (ScanResult, []evdom.Evidence, int, int) {
	t.Helper()
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	config := validScanConfig()
	proof := ports.DASTProof{CheckID: "security-headers", Version: 1, NormalizedEndpoint: config.Target,
		Observation: ports.DASTClosedObservation{Method: "GET", Status: 200, BodySHA256: strings.Repeat("a", 64), Signature: "missing:strict-transport-security"}, Hash: strings.Repeat("b", 64)}
	evaluator := &fakeScanEvaluator{findings: []ports.DASTFinding{{CheckID: proof.CheckID, CWE: "CWE-693", Endpoint: config.Target, Proof: proof}}}
	judgments := &fakeScanJudgments{}
	verifier := &fakeScanVerifier{}
	if err := wf.SetScan(&fakeScanSession{result: result}, "synapse-dast-helper", wf.evidence, evaluator, evaluator, judgments, verifier, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(context.Background(), "alice", "eng-1", config)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatal(err)
	}
	if err := store.Decide(context.Background(), agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	out, err := wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, config)
	if err != nil {
		t.Fatal(err)
	}
	items, err := wf.evidence.List(context.Background(), "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	var dast []evdom.Evidence
	for _, item := range items {
		if strings.HasPrefix(item.Kind, "dast_") {
			dast = append(dast, item)
		}
	}
	return out, dast, len(judgments.proposed), len(verifier.results)
}

func stoppedCrawl(reason string) dastcrawl.Result {
	target := validScanConfig().Target
	return dastcrawl.Result{
		Incomplete: true, Reason: reason,
		Surface:      dastsurface.Surface{Requests: []dastsurface.Request{{Method: "GET", URL: target}, {Method: "GET", URL: target + "a"}}},
		Coverage:     dastsurface.Coverage{Entries: []dastsurface.CoverageEntry{{Status: dastsurface.CoverageRequested}, {Status: dastsurface.CoverageRequested}, {Status: dastsurface.CoverageLimited, Reason: "page_or_request_limit"}, {Status: dastsurface.CoverageSkipped, Reason: "form"}, {Status: dastsurface.CoverageOutOfScope, Reason: "scope"}}},
		Observations: []ports.DASTObservation{{Method: "GET", URL: target, Status: 200, BodyExcerpt: "secret page body"}},
	}
}

func TestRunScanSealsStoppedPassiveCrawl(t *testing.T) {
	for _, tc := range []struct {
		name, reason, stored string
	}{
		{"request budget", "page_or_request_limit", "page_or_request_limit"},
		{"session lost", "session_lost", "session_lost"},
		{"wall clock", "wall_clock", "wall_clock"},
		{"no reason", "", "unknown"},
		{"reason outside the closed set", "dial tcp 10.0.0.5:443: refused", "unrecognized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, records, judgments, verdicts := runPassiveScan(t, stoppedCrawl(tc.reason))
			if !out.Incomplete || out.Reason != tc.reason || len(out.Proofs) != 0 {
				t.Fatalf("result=%+v", out)
			}
			if judgments != 0 || verdicts != 0 {
				t.Fatalf("a partial crawl made a claim: judgments=%d verdicts=%d", judgments, verdicts)
			}
			if len(records) != 1 || records[0].Kind != EvidenceKindStoppedCrawl {
				t.Fatalf("sealed DAST records=%v, want one %s", records, EvidenceKindStoppedCrawl)
			}
			if records[0].CreatedBy != "bob" {
				t.Fatalf("record sealed by %q, want the approver", records[0].CreatedBy)
			}
			var fields map[string]any
			if err := json.Unmarshal(records[0].Content, &fields); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{"incomplete": true, "reason": tc.stored, "requests": float64(2), "skipped": float64(3)}
			if !reflect.DeepEqual(fields, want) {
				t.Fatalf("sealed content=%v, want %v", fields, want)
			}
			if strings.Contains(string(records[0].Content), "secret page body") || strings.Contains(string(records[0].Content), "10.0.0.5") {
				t.Fatalf("observation or helper text reached evidence: %s", records[0].Content)
			}
		})
	}
}

func TestRunScanReportsStoppedPassiveCrawl(t *testing.T) {
	_, records, _, _ := runPassiveScan(t, stoppedCrawl("page_or_request_limit"))
	phases, omitted := ReportPhases(records)
	want := ports.ReportDASTPhase{EvidenceID: records[0].ID.String(), Phase: "passive", State: "incomplete", Reason: "page_or_request_limit", HasRequestCounts: true, Requests: 2, Skipped: 3}
	if omitted != 0 || len(phases) != 1 || !reflect.DeepEqual(phases[0], want) {
		t.Fatalf("ReportPhases=%+v omitted=%d, want %+v", phases, omitted, want)
	}
}

func TestRunScanCompletePassiveCrawlSealsNoIncompleteRecord(t *testing.T) {
	target := validScanConfig().Target
	_, records, judgments, _ := runPassiveScan(t, dastcrawl.Result{Observations: []ports.DASTObservation{{Method: "GET", URL: target, Status: 200}}})
	kinds := map[string]int{}
	for _, item := range records {
		kinds[item.Kind]++
	}
	if kinds[EvidenceKindStoppedCrawl] != 0 || kinds[EvidenceKindScanProofs] != 1 || judgments != 1 {
		t.Fatalf("complete crawl records=%v judgments=%d", kinds, judgments)
	}
}

func TestReportPhasesReadsPassiveIncompleteRecords(t *testing.T) {
	stored := sealedJSON(t, passiveIncompleteRecord{Incomplete: true, Reason: "wall_clock", Requests: 12, Skipped: 5})
	for _, tc := range []struct {
		name    string
		content []byte
		want    ports.ReportDASTPhase
	}{
		{"stored record", stored, ports.ReportDASTPhase{Phase: "passive", State: "incomplete", Reason: "wall_clock", HasRequestCounts: true, Requests: 12, Skipped: 5}},
		{"unknown reason", []byte(`{"incomplete":true,"reason":"unknown","requests":1,"skipped":0}`), ports.ReportDASTPhase{Phase: "passive", State: "incomplete", Reason: "unknown", HasRequestCounts: true, Requests: 1}},
		{"empty reason", []byte(`{"incomplete":true,"requests":0,"skipped":0}`), ports.ReportDASTPhase{Phase: "passive", State: "incomplete", Reason: "unknown", HasRequestCounts: true}},
		{"reason outside the closed set", []byte(`{"incomplete":true,"reason":"<b>refused</b>","requests":0,"skipped":0}`), ports.ReportDASTPhase{Phase: "passive", State: "incomplete", Reason: "unrecognized", HasRequestCounts: true}},
		{"claims complete", []byte(`{"incomplete":false,"requests":3}`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"missing incomplete flag", []byte(`{"reason":"wall_clock"}`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"negative requests", []byte(`{"incomplete":true,"requests":-1,"skipped":0}`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"negative skipped", []byte(`{"incomplete":true,"requests":0,"skipped":-1}`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"null requests", []byte(`{"incomplete":true,"reason":"wall_clock","requests":null,"skipped":0}`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"missing requests", []byte(`{"incomplete":true,"reason":"wall_clock","skipped":0}`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"missing skipped", []byte(`{"incomplete":true,"reason":"wall_clock","requests":4}`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"not an object", []byte(`[]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			phases, _ := ReportPhases([]evdom.Evidence{{ID: "ev-1", Kind: EvidenceKindStoppedCrawl, Content: tc.content}})
			tc.want.EvidenceID = "ev-1"
			if len(phases) != 1 || !reflect.DeepEqual(phases[0], tc.want) {
				t.Fatalf("ReportPhases=%+v, want %+v", phases, tc.want)
			}
		})
	}
}
