package dastworkflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastprobe"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

func scanConfigFor(target string) ScanConfig {
	c := validScanConfig()
	c.Target, c.Crawler.Target = target, target
	return c
}

// An address target used to be stored as a pending approval and then fail when the helper built
// its egress policy. Both address families, and an active plan, are now refused before anything
// is stored, with a message that names the fix. The IPv4 address is in the engagement scope, so
// the refusal is not a scope decision.
func TestProposeScanRefusesAddressTargetsBeforeStoringAnApproval(t *testing.T) {
	cases := []struct {
		name   string
		config ScanConfig
	}{
		{"in-scope IPv4", scanConfigFor("https://203.0.113.10")},
		{"IPv4 with a port", scanConfigFor("http://203.0.113.10:8000/")},
		{"IPv6", scanConfigFor("https://[2001:db8::10]")},
		{"IPv6 with a port", scanConfigFor("http://[2001:db8::10]:8000/")},
		{"IPv4-mapped IPv6", scanConfigFor("https://[::ffff:203.0.113.10]/")},
		{"active plan on IPv4", func() ScanConfig {
			c := activeScanConfig()
			c.Target, c.Crawler.Target = "https://203.0.113.10", "https://203.0.113.10"
			return c
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
			evaluator := &fakeScanEvaluator{}
			session := &fakeScanSession{}
			if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, &fakeScanJudgments{}, &fakeScanVerifier{}, DefaultScanCeilings()); err != nil {
				t.Fatal(err)
			}
			_, err := wf.ProposeScan(context.Background(), "alice", "eng-1", tc.config)
			if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), dastprobe.HostNameRequiredMessage) {
				t.Fatalf("ProposeScan err=%v, want the host name validation error", err)
			}
			pending, perr := store.Pending(context.Background(), "eng-1")
			if perr != nil || len(pending) != 0 {
				t.Fatalf("pending approvals=%d err=%v, want none stored", len(pending), perr)
			}
			if session.calls != 0 {
				t.Fatalf("session calls=%d, want 0", session.calls)
			}
		})
	}
}

// A host name target is still proposed, approved and run, and the scope check still applies to it.
func TestProposeScanKeepsHostNameTargetsAndScope(t *testing.T) {
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	evaluator := &fakeScanEvaluator{}
	session := &fakeScanSession{result: dastcrawl.Result{}}
	if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, &fakeScanJudgments{}, &fakeScanVerifier{}, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	config := scanConfigFor("https://scan.example.test")
	proposal, err := wf.ProposeScan(context.Background(), "alice", "eng-1", config)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatalf("ProposeScan(host name) err=%v", err)
	}
	pending, err := store.Pending(context.Background(), "eng-1")
	if err != nil || len(pending) != 1 || pending[0].ID != proposal.Action.ID {
		t.Fatalf("pending=%+v err=%v, want the host name proposal stored", pending, err)
	}
	if err := store.Decide(context.Background(), agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, config); err != nil {
		t.Fatalf("RunScan(host name) err=%v", err)
	}
	if session.calls != 1 {
		t.Fatalf("session calls=%d, want 1", session.calls)
	}

	// Out-of-scope host names are still refused by the execution guard.
	if _, err := wf.ProposeScan(context.Background(), "alice", "eng-1", scanConfigFor("https://outside.example.test")); err == nil || errors.Is(err, safety.ErrPendingApproval) {
		t.Fatalf("out-of-scope host name err=%v, want a scope refusal", err)
	}
}

// Running an approval with an address target fails on validation before the helper is invoked,
// so an approval recorded before this check cannot reach the egress policy either.
func TestRunScanRefusesAddressTargetBeforeTheHelper(t *testing.T) {
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	evaluator := &fakeScanEvaluator{}
	session := &fakeScanSession{}
	if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, &fakeScanJudgments{}, &fakeScanVerifier{}, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(context.Background(), "alice", "eng-1", scanConfigFor("https://scan.example.test"))
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatal(err)
	}
	if err := store.Decide(context.Background(), agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"https://203.0.113.10", "https://[2001:db8::10]"} {
		_, err := wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, scanConfigFor(target))
		if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), dastprobe.HostNameRequiredMessage) {
			t.Fatalf("RunScan(%s) err=%v, want the host name validation error", target, err)
		}
	}
	if session.calls != 0 {
		t.Fatalf("session calls=%d, want 0", session.calls)
	}
}
