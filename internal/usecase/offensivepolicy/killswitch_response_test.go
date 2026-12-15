package offensivepolicy

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/responsesaga"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/workorder"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeResponseHalter struct {
	report ports.ResponseHaltReport
	err    error
}

func (f fakeResponseHalter) HaltResponsesReport(context.Context, shared.ID, string, string) (ports.ResponseHaltReport, error) {
	return f.report, f.err
}

// TestHaltCarriesResponseDispatchSeparatelyFromTheAggregate (#1918): the response layer's durable
// dispatch fence and pending verification reach the result and the audit record, while the aggregate
// Halted() contract still requires every response operation to be proven safe.
func TestHaltCarriesResponseDispatchSeparatelyFromTheAggregate(t *testing.T) {
	pending := []ports.ResponsePendingVerification{{ActionID: "prior", State: responsesaga.StateVerifying}}
	tests := []struct {
		name         string
		halter       fakeResponseHalter
		wantHalted   bool
		wantDispatch ports.ResponseDispatchHaltState
		wantPending  int
		wantFailures int
	}{
		{
			name:         "clean",
			halter:       fakeResponseHalter{report: ports.ResponseHaltReport{DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: 1, Halted: 1, VerificationKnown: true}},
			wantHalted:   true,
			wantDispatch: ports.ResponseDispatchHaltConfirmed,
		},
		{
			name: "pending verification only",
			halter: fakeResponseHalter{
				report: ports.ResponseHaltReport{DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: 2, Halted: 1, VerificationKnown: true, PendingVerification: pending},
				err:    errors.New("1 command awaits independent verification"),
			},
			wantDispatch: ports.ResponseDispatchHaltConfirmed,
			wantPending:  1,
		},
		{
			name: "fence write unconfirmed",
			halter: fakeResponseHalter{
				report: ports.ResponseHaltReport{DispatchHalt: ports.ResponseDispatchHaltUnknown},
				err:    errors.New("advance response halt generation: connection reset"),
			},
			wantDispatch: ports.ResponseDispatchHaltUnknown,
		},
		{
			name:         "halter reports no fence state",
			halter:       fakeResponseHalter{err: errors.New("legacy halter")},
			wantDispatch: ports.ResponseDispatchHaltUnknown,
		},
		{
			name: "failure beside pending",
			halter: fakeResponseHalter{
				report: ports.ResponseHaltReport{DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: 3, VerificationKnown: true, PendingVerification: pending, Failures: 2},
				err:    errors.New("2 operations failed"),
			},
			wantDispatch: ports.ResponseDispatchHaltConfirmed,
			wantPending:  1,
			wantFailures: 2,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			audit := &fakeAudit{}
			ks, err := NewKillSwitch(newFakeOrders(workorder.StateRunning), audit, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			ks.SetResponseHalter(tc.halter)
			result, err := ks.Halt(context.Background(), "t1", "operator", "stop")
			if result.Halted() != tc.wantHalted || (err == nil) != tc.wantHalted {
				t.Fatalf("Halted()=%t err=%v, want halted=%t", result.Halted(), err, tc.wantHalted)
			}
			if !tc.wantHalted && !errors.Is(err, shared.ErrSaturated) {
				t.Fatalf("err=%v, want saturated", err)
			}
			if result.ResponseDispatchHalt != tc.wantDispatch || len(result.ResponsesPendingVerification) != tc.wantPending || result.ResponseHaltFailures != tc.wantFailures {
				t.Fatalf("result=%+v", result)
			}
			if result.ResponseHaltGeneration != tc.halter.report.Generation || result.ResponseVerificationKnown != tc.halter.report.VerificationKnown {
				t.Fatalf("result generation=%d known=%t, report=%+v", result.ResponseHaltGeneration, result.ResponseVerificationKnown, tc.halter.report)
			}
			if len(audit.entries) != 1 {
				t.Fatalf("audit entries=%d", len(audit.entries))
			}
			meta := audit.entries[0].Metadata
			if meta["response_dispatch_halt"] != string(tc.wantDispatch) {
				t.Fatalf("audit response_dispatch_halt=%q", meta["response_dispatch_halt"])
			}
			if got, want := meta["responses_pending_verification"], string(rune('0'+tc.wantPending)); got != want {
				t.Fatalf("audit responses_pending_verification=%q, want %q", got, want)
			}
		})
	}
}

// TestHaltWithoutResponseHalterOmitsResponseFields: no response layer reads as empty, never confirmed.
func TestHaltWithoutResponseHalterOmitsResponseFields(t *testing.T) {
	audit := &fakeAudit{}
	ks, _ := NewKillSwitch(newFakeOrders(workorder.StateRunning), audit, nil, nil)
	result, err := ks.Halt(context.Background(), "t1", "operator", "stop")
	if err != nil || result.ResponseDispatchHalt != "" {
		t.Fatalf("result dispatch=%q err=%v", result.ResponseDispatchHalt, err)
	}
	if _, ok := audit.entries[0].Metadata["response_dispatch_halt"]; ok {
		t.Fatal("audit claims a response dispatch state with no response layer wired")
	}
}
