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
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

// TestRunScanSealsAndRoundTripsPolicyUncertainty verifies that conflicting, malformed, and
// unassessable policy states survive sealing as dast_policy_status, HTTP presentation encoding,
// and repeated JSON serialization without leaking raw values or excerpts.
func TestRunScanSealsAndRoundTripsPolicyUncertainty(t *testing.T) {
	const (
		inertSecret = "inert-workflow-secret-8f2a"
		inertBody   = "inert-page-body-excerpt-3d91"
	)
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	ctx := context.Background()
	config := validScanConfig()
	session := &fakeScanSession{result: dastcrawl.Result{Observations: []ports.DASTObservation{
		{
			Method: "GET", URL: config.Target + "/conflict?sid=" + inertSecret, Status: 200,
			BodyExcerpt: inertBody, HeadersCaptured: true,
			Headers: []string{
				"Strict-Transport-Security: conflicting",
				"Set-Cookie: secure;httponly;samesite=strict;conflicting",
				"Set-Cookie: httponly;samesite=strict;conflicting",
			},
		},
		{
			Method: "GET", URL: config.Target + "/malformed;jsessionid=" + inertSecret, Status: 200,
			BodyExcerpt: inertBody, HeadersCaptured: true,
			Headers: []string{
				"Strict-Transport-Security: malformed",
				"Set-Cookie: malformed",
			},
		},
		{
			Method: "GET", URL: config.Target + "/redacted", Status: 200,
			BodyExcerpt: inertBody, HeadersCaptured: true,
			Headers: []string{
				"Strict-Transport-Security: valid",
				"Strict-Transport-Security: [REDACTED]",
				"Set-Cookie: [REDACTED]",
			},
		},
		{
			Method: "GET", URL: config.Target + "/uncaptured", Status: 200,
			BodyExcerpt: inertBody, HeadersCaptured: false,
		},
	}}}
	evaluator := &fakeScanEvaluator{}
	if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, &fakeScanJudgments{}, &fakeScanVerifier{}, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(ctx, "alice", "eng-1", config)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatal(err)
	}
	if err := store.Decide(ctx, agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	result, err := wf.RunScan(ctx, "alice", "eng-1", proposal.Action.ID, config)
	if err != nil {
		t.Fatal(err)
	}

	want := []dastcheck.PolicyStatus{
		{Endpoint: config.Target + "/conflict", HSTS: dastcheck.PolicyConflicting, Cookies: dastcheck.PolicyConflicting, CookieStates: map[dastcheck.PolicyState]int{dastcheck.PolicyConflicting: 2}},
		{Endpoint: config.Target + "/malformed", HSTS: dastcheck.PolicyMalformed, Cookies: dastcheck.PolicyMalformed, CookieStates: map[dastcheck.PolicyState]int{dastcheck.PolicyMalformed: 1}},
		{Endpoint: config.Target + "/redacted", HSTS: dastcheck.PolicyUnassessable, Cookies: dastcheck.PolicyUnassessable, CookieStates: map[dastcheck.PolicyState]int{dastcheck.PolicyUnassessable: 1}},
		{Endpoint: config.Target + "/uncaptured", HSTS: dastcheck.PolicyNotCaptured, Cookies: dastcheck.PolicyNotCaptured},
	}
	if !reflect.DeepEqual(result.PolicyStatus, want) {
		t.Fatalf("result.PolicyStatus = %+v, want %+v", result.PolicyStatus, want)
	}

	// Verify HTTP API presentation preserves policy_status and complete scan status without leaks.
	presJSON, err := json.Marshal(result.Presentation())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(presJSON), inertSecret) || strings.Contains(string(presJSON), inertBody) {
		t.Fatalf("presentation leaked private data: %s", presJSON)
	}
	var presDecoded ScanPresentation
	if err := json.Unmarshal(presJSON, &presDecoded); err != nil {
		t.Fatal(err)
	}
	if presDecoded.Incomplete || presDecoded.PhaseStatus.Passive.State != "complete" || !reflect.DeepEqual(presDecoded.PolicyStatus, want) {
		t.Fatalf("decoded presentation = %+v", presDecoded)
	}

	// Verify sealed dast_policy_status link survives repeated serialization identically.
	items, err := wf.evidence.List(ctx, "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	sealedCount := 0
	for _, item := range items {
		if item.Kind != evidenceKindPolicyStatus {
			continue
		}
		sealedCount++
		if strings.Contains(string(item.Content), inertSecret) || strings.Contains(string(item.Content), inertBody) {
			t.Fatalf("sealed policy status leaked private data: %s", item.Content)
		}
		var stored []dastcheck.PolicyStatus
		if err := json.Unmarshal(item.Content, &stored); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(stored, want) {
			t.Fatalf("sealed stored = %+v, want %+v", stored, want)
		}
		reserialized, err := json.Marshal(dastcheck.SummarizePolicy(stored))
		if err != nil {
			t.Fatal(err)
		}
		if string(reserialized) != string(item.Content) {
			t.Fatalf("repeated serialization drifted:\nsealed: %s\nagain:  %s", item.Content, reserialized)
		}
	}
	if sealedCount != 1 {
		t.Fatalf("sealed policy status count = %d, want 1", sealedCount)
	}
}
