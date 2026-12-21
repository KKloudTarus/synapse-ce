package capabilities

import (
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func dastCapability(t *testing.T, flags Flags) Capability {
	t.Helper()
	svc, err := NewService(flags)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	for _, c := range svc.List() {
		if c.Key == "dast" {
			return c
		}
	}
	t.Fatal("dast capability missing")
	return Capability{}
}

func operationsByKey(ops []Operation) map[OperationKey]Operation {
	out := make(map[OperationKey]Operation, len(ops))
	for _, op := range ops {
		out[op.Key] = op
	}
	return out
}

// TestDASTOperationsSeparateHistoryVerificationAndExecution covers the read-only catalog fixtures
// the issue names: verification-only (dispatch-only with a durable verifier), unavailable, fully
// described, and unreported wiring.
func TestDASTOperationsSeparateHistoryVerificationAndExecution(t *testing.T) {
	type want struct {
		state  OperationState
		reason string
	}
	cases := []struct {
		name                             string
		flags                            Flags
		history, verification, execution want
	}{
		{
			name:         "fully described: egress enforced in this process",
			flags:        Flags{Sandbox: true, Judgments: true, DAST: &DASTWiring{Judgments: true, EgressEnforced: true}},
			history:      want{OperationAvailable, ""},
			verification: want{OperationAvailable, ""},
			execution:    want{OperationAvailable, ""},
		},
		{
			name:         "verification only: dispatch-only with durable verifier",
			flags:        Flags{Sandbox: true, Judgments: true, DAST: &DASTWiring{Judgments: true, DispatchOnly: true, DurableVerifier: true}},
			history:      want{OperationAvailable, ""},
			verification: want{OperationAvailable, ""},
			execution:    want{OperationUnavailable, ReasonDispatchOnly},
		},
		{
			name:         "dispatch-only without verifier grant authority",
			flags:        Flags{Sandbox: true, Judgments: true, DAST: &DASTWiring{Judgments: true, DispatchOnly: true}},
			history:      want{OperationAvailable, ""},
			verification: want{OperationUnavailable, ReasonVerifierNotConfigured},
			execution:    want{OperationUnavailable, ReasonDispatchOnly},
		},
		{
			name:         "sandbox on without kernel egress enforcement",
			flags:        Flags{Sandbox: true, Judgments: true, DAST: &DASTWiring{Judgments: true}},
			history:      want{OperationAvailable, ""},
			verification: want{OperationUnavailable, ReasonNoEgressEnforcement},
			execution:    want{OperationUnavailable, ReasonNoEgressEnforcement},
		},
		{
			name:         "history stays readable while the subsystem switch is off",
			flags:        Flags{Judgments: true, DAST: &DASTWiring{Judgments: true}},
			history:      want{OperationAvailable, ""},
			verification: want{OperationUnavailable, ReasonNoEgressEnforcement},
			execution:    want{OperationUnavailable, ReasonNoEgressEnforcement},
		},
		{
			name:         "judgments off: recorded outcomes stay readable, nothing new runs",
			flags:        Flags{Sandbox: true, DAST: &DASTWiring{EgressEnforced: true}},
			history:      want{OperationAvailable, ""},
			verification: want{OperationUnavailable, ReasonJudgmentsDisabled},
			execution:    want{OperationUnavailable, ReasonJudgmentsDisabled},
		},
		{
			name:         "wiring not reported is unknown, never available",
			flags:        Flags{Sandbox: true, Judgments: true},
			history:      want{OperationUnknown, ReasonNotReported},
			verification: want{OperationUnknown, ReasonNotReported},
			execution:    want{OperationUnknown, ReasonNotReported},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dast := dastCapability(t, tc.flags)
			ops := operationsByKey(dast.Operations)
			if len(ops) != 3 || len(dast.Operations) != 3 {
				t.Fatalf("operations = %+v, want history, verification and execution once each", dast.Operations)
			}
			for key, w := range map[OperationKey]want{OperationHistory: tc.history, OperationVerification: tc.verification, OperationExecution: tc.execution} {
				got := ops[key]
				if got.State != w.state || got.Reason != w.reason {
					t.Errorf("%s = %s/%q, want %s/%q", key, got.State, got.Reason, w.state, w.reason)
				}
			}
		})
	}
}

// TestDASTOperationsDoNotChangeEnablement pins that operations are descriptive: the enabled flag
// and switch keep their configuration meaning, so a capability response never registers or
// unregisters anything.
func TestDASTOperationsDoNotChangeEnablement(t *testing.T) {
	for _, wiring := range []*DASTWiring{nil, {}, {Judgments: true, EgressEnforced: true}, {Judgments: true, DispatchOnly: true, DurableVerifier: true}} {
		on := dastCapability(t, Flags{Sandbox: true, Judgments: true, DAST: wiring})
		off := dastCapability(t, Flags{DAST: wiring})
		if !on.Enabled || off.Enabled || on.Switch != "SYNAPSE_SANDBOX_ENABLED" {
			t.Fatalf("wiring %+v changed enablement: on=%v off=%v switch=%q", wiring, on.Enabled, off.Enabled, on.Switch)
		}
	}
}

// TestDASTWiringRouteConditions pins the conditions the API uses to register routes.
func TestDASTWiringRouteConditions(t *testing.T) {
	cases := []struct {
		w            DASTWiring
		verify, scan bool
	}{
		{DASTWiring{}, false, false},
		{DASTWiring{Judgments: true}, false, false},
		{DASTWiring{Judgments: true, EgressEnforced: true}, true, true},
		{DASTWiring{EgressEnforced: true}, false, false},
		{DASTWiring{Judgments: true, DispatchOnly: true}, false, false},
		{DASTWiring{Judgments: true, DurableVerifier: true}, false, false},
		{DASTWiring{Judgments: true, DispatchOnly: true, DurableVerifier: true}, true, false},
	}
	for _, tc := range cases {
		if got := tc.w.VerificationRoutes(); got != tc.verify {
			t.Errorf("%+v VerificationRoutes = %v, want %v", tc.w, got, tc.verify)
		}
		if got := tc.w.ScanRoutes(); got != tc.scan {
			t.Errorf("%+v ScanRoutes = %v, want %v", tc.w, got, tc.scan)
		}
	}
}

func TestValidateOperationsRejectsMalformedEntries(t *testing.T) {
	cases := []struct {
		name string
		ops  []Operation
		ok   bool
	}{
		{"valid", []Operation{{Key: OperationHistory, State: OperationAvailable}, {Key: OperationExecution, State: OperationUnavailable, Reason: ReasonDispatchOnly}}, true},
		{"unknown key", []Operation{{Key: "delete", State: OperationAvailable}}, false},
		{"duplicate key", []Operation{{Key: OperationHistory, State: OperationAvailable}, {Key: OperationHistory, State: OperationAvailable}}, false},
		{"available with reason", []Operation{{Key: OperationHistory, State: OperationAvailable, Reason: ReasonDispatchOnly}}, false},
		{"unavailable without reason", []Operation{{Key: OperationExecution, State: OperationUnavailable}}, false},
		{"unknown without reason", []Operation{{Key: OperationExecution, State: OperationUnknown}}, false},
		{"free-text reason", []Operation{{Key: OperationExecution, State: OperationUnavailable, Reason: "worker at 10.0.0.4 is down"}}, false},
		{"unknown state", []Operation{{Key: OperationExecution, State: "maybe", Reason: ReasonNotReported}}, false},
	}
	for _, tc := range cases {
		err := validateOperations("dast", tc.ops)
		if tc.ok && err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", tc.name, err)
		}
	}
}

func TestListCopiesOperations(t *testing.T) {
	svc, err := NewService(Flags{Sandbox: true, Judgments: true, DAST: &DASTWiring{Judgments: true, EgressEnforced: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range svc.List() {
		for i := range c.Operations {
			c.Operations[i].State = OperationUnavailable
		}
	}
	dast := operationsByKey(dastCapability(t, Flags{Sandbox: true, Judgments: true, DAST: &DASTWiring{Judgments: true, EgressEnforced: true}}).Operations)
	for _, c := range svc.List() {
		if c.Key != "dast" {
			continue
		}
		for _, op := range c.Operations {
			if op.State != dast[op.Key].State {
				t.Fatalf("List leaked a mutable operation slice: %+v", c.Operations)
			}
		}
	}
}
