package dastworkflow

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func canaryRunner() *fakeRunner {
	return &fakeRunner{out: []byte("synapse-canary\nSYNAPSE_HTTP_STATUS:200\n")}
}

func TestVerifierProbeDecideRefusesTheProposer(t *testing.T) {
	cases := []struct {
		name    string
		decider string
	}{
		{"same account", "alice"},
		{"same account padded with spaces", "  alice\t"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := canaryRunner()
			wf, store := workflowForTest(t, runner, &fakeApplier{})
			prop, err := wf.Propose(context.Background(), "alice", "eng-1", testProbe())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wf.Decide(context.Background(), tc.decider, "eng-1", prop.Action.ID, true, "self"); !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("self-approval err=%v, want ErrForbidden", err)
			}
			if _, dec, _ := store.Get(context.Background(), prop.Action.ID); dec.State != agent.ApprovalPending {
				t.Fatalf("refused self-approval recorded a decision: %+v", dec)
			}
			if _, err := wf.Run(context.Background(), "alice", "eng-1", prop.Action.ID, testProbe()); err == nil {
				t.Fatal("probe ran after a refused self-approval")
			}
			if runner.calls != 0 {
				t.Fatalf("probe reached the runner %d time(s)", runner.calls)
			}
		})
	}
}

func TestVerifierProbeRetriedSelfApprovalStaysRefusedAndAnotherPersonMayApprove(t *testing.T) {
	runner := canaryRunner()
	applier := &fakeApplier{}
	wf, _ := workflowForTest(t, runner, applier)
	prop, err := wf.Propose(context.Background(), "alice", "eng-1", testProbe())
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := wf.Decide(context.Background(), "alice", "eng-1", prop.Action.ID, true, "retry"); !errors.Is(err, shared.ErrForbidden) {
			t.Fatalf("attempt %d: self-approval err=%v", attempt, err)
		}
	}
	dec, err := wf.Decide(context.Background(), "bob", "eng-1", prop.Action.ID, true, "reviewed")
	if err != nil || dec.State != agent.ApprovalApproved || dec.DecidedBy != "bob" {
		t.Fatalf("approval by another person: dec=%+v err=%v", dec, err)
	}
	if _, err := wf.Run(context.Background(), "alice", "eng-1", prop.Action.ID, testProbe()); err != nil {
		t.Fatalf("Run after a distinct approval: %v", err)
	}
	if runner.calls != 1 || len(applier.calls) != 1 || applier.calls[0].Verifier != "bob" {
		t.Fatalf("probe should run once under verifier bob: calls=%d applied=%+v", runner.calls, applier.calls)
	}
}

func TestVerifierProbeProposerMayWithdrawByDenying(t *testing.T) {
	runner := canaryRunner()
	wf, _ := workflowForTest(t, runner, &fakeApplier{})
	prop, err := wf.Propose(context.Background(), "alice", "eng-1", testProbe())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Decide(context.Background(), "alice", "eng-1", prop.Action.ID, false, "withdrawn"); err != nil {
		t.Fatalf("proposer denial: %v", err)
	}
	if _, err := wf.Decide(context.Background(), "bob", "eng-1", prop.Action.ID, true, "late"); err == nil {
		t.Fatal("a decided probe accepted a second decision")
	}
	if _, err := wf.Run(context.Background(), "alice", "eng-1", prop.Action.ID, testProbe()); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("withdrawn probe err=%v", err)
	}
	if runner.calls != 0 {
		t.Fatal("withdrawn probe reached the runner")
	}
}

func TestVerifierProbeRefusesMachineDeciders(t *testing.T) {
	for _, actor := range []string{"agent", "system", "service", "mcp", ""} {
		t.Run(actor, func(t *testing.T) {
			wf, _ := workflowForTest(t, canaryRunner(), &fakeApplier{})
			prop, err := wf.Propose(context.Background(), "alice", "eng-1", testProbe())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wf.Decide(context.Background(), actor, "eng-1", prop.Action.ID, true, "auto"); !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("machine decider %q err=%v", actor, err)
			}
		})
	}
}

// The generic approval service records a decision without the workflow's Decide check, so Run must
// refuse a self-approval that reached the store another way.
func TestVerifierProbeSelfApprovalThroughTheApprovalServiceIsRefusedAtRun(t *testing.T) {
	runner := canaryRunner()
	wf, _ := workflowForTest(t, runner, &fakeApplier{})
	prop, err := wf.Propose(context.Background(), "alice", "eng-1", testProbe())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.approvals.Decide(context.Background(), "alice", prop.Action.ID, true, "self via shared service"); err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Run(context.Background(), "alice", "eng-1", prop.Action.ID, testProbe()); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("self-approved probe err=%v, want ErrForbidden", err)
	}
	if runner.calls != 0 {
		t.Fatal("self-approved probe reached the runner")
	}
}

// legacySessionStore serves a proposal as it was stored before proposals named their proposer.
type legacySessionStore struct{ ports.ApprovalStore }

func (s legacySessionStore) Get(ctx context.Context, id shared.ID) (agent.ProposedAction, agent.ApprovalDecision, error) {
	a, d, err := s.ApprovalStore.Get(ctx, id)
	if err == nil {
		a.SessionID = "dast:j-1"
	}
	return a, d, err
}

func TestVerifierProbeWithoutARecordedProposerFailsClosed(t *testing.T) {
	runner := canaryRunner()
	wf, store := workflowForTest(t, runner, &fakeApplier{})
	prop, err := wf.Propose(context.Background(), "alice", "eng-1", testProbe())
	if err != nil {
		t.Fatal(err)
	}
	wf.store = legacySessionStore{store}
	if _, err := wf.Decide(context.Background(), "bob", "eng-1", prop.Action.ID, true, "ok"); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("approval of a proposal without a proposer err=%v", err)
	}
	if _, err := wf.approvals.Decide(context.Background(), "bob", prop.Action.ID, true, "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Run(context.Background(), "alice", "eng-1", prop.Action.ID, testProbe()); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("run of an approval without a proposer err=%v", err)
	}
	if runner.calls != 0 {
		t.Fatal("probe without a recorded proposer reached the runner")
	}
}

func TestVerifierProposerRoundTrip(t *testing.T) {
	cases := []struct {
		name     string
		session  shared.ID
		want     string
		wantOkay bool
	}{
		{"recorded", verifierSessionID("j-1", "alice"), "alice", true},
		{"trimmed when recorded", verifierSessionID("j-1", " alice "), "alice", true},
		{"judgment id holding the marker", verifierSessionID("j#proposer=Ym9i", "alice"), "alice", true},
		{"proposer holding the marker", verifierSessionID("j-1", "a#proposer=b"), "a#proposer=b", true},
		{"legacy session", "dast:j-1", "", false},
		{"empty proposer", verifierSessionID("j-1", ""), "", false},
		{"not base64", "dast:j-1#proposer=%%%", "", false},
		{"other workflow", "dast-active:x#proposer=YWxpY2U", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := verifierProposer(tc.session)
			if got != tc.want || ok != tc.wantOkay {
				t.Fatalf("verifierProposer(%q) = %q, %v; want %q, %v", tc.session, got, ok, tc.want, tc.wantOkay)
			}
		})
	}
}
