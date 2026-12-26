package dastworkflow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
)

const probeHostMessage = "DAST verifier probe must use a host name, not an IP address"

func TestProbeAddressProposalRefused(t *testing.T) {
	for _, raw := range []string{"https://203.0.113.10/", "http://203.0.113.10:8080/", "https://[2001:db8::1]/", "http://[2001:db8::1]:8080/", "http://[fe80::1%25eth0]/", "http://[::ffff:203.0.113.10]/", "http://2130706433/", "http://0x7f.0.0.1/", "http://0177.0.0.1/", "https://２０３.0.113.10/", "https://203。0。113。10/"} {
		t.Run(raw, func(t *testing.T) {
			wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
			p := testProbe()
			p.URL = raw
			_, err := wf.Propose(context.Background(), "alice", "eng-1", p)
			if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), probeHostMessage) {
				t.Fatalf("want hostname validation, got %v", err)
			}
			pending, _ := store.Pending(context.Background(), "eng-1")
			if len(pending) != 0 {
				t.Fatal("stored approval")
			}
		})
	}
}

func TestLegacyAddressProbeRefused(t *testing.T) {
	for _, broker := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "broker"}[broker], func(t *testing.T) {
			runner := &fakeRunner{}
			wf, store := workflowForTest(t, runner, &fakeApplier{})
			p := testProbe()
			p.URL = "https://203.0.113.10/search?q=synapse-canary"
			action := agent.ProposedAction{ID: "legacy", SessionID: verifierSessionID("j-1", "alice"), EngagementID: "eng-1", Tool: dastrunner.ToolRunDASTVerifier, Action: dastrunner.ActionSafeHTTPProbe, Target: engagement.Target{Kind: engagement.TargetURL, Value: p.URL}, Argv: []string{"synapse-dast-probe", "--config-sha256=" + p.ApprovalDigest()}, Risk: agent.RiskIntrusive, ProposedAt: wf.clock.Now()}
			if err := store.Enqueue(context.Background(), action); err != nil {
				t.Fatal(err)
			}
			if _, err := wf.Decide(context.Background(), "bob", "eng-1", action.ID, true, "legacy approval"); err != nil {
				t.Fatal(err)
			}
			if broker {
				p.RunID = "durable-run"
			}
			_, err := wf.Run(context.Background(), "alice", "eng-1", action.ID, p)
			if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), probeHostMessage) {
				t.Fatalf("want hostname validation, got %v", err)
			}
			if runner.calls != 0 {
				t.Fatal("probe executed")
			}
		})
	}
}

func TestProbeHostnameScopeStillEnforced(t *testing.T) {
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	p := testProbe()
	p.URL = "https://outside.example.test/"
	if _, err := wf.Propose(context.Background(), "alice", "eng-1", p); err == nil {
		t.Fatal("out of scope hostname accepted")
	}
	pending, _ := store.Pending(context.Background(), "eng-1")
	if len(pending) != 0 {
		t.Fatal("out of scope approval stored")
	}
}
