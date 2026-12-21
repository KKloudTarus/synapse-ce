package capabilities

import (
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// OperationKey names one kind of work a capability can offer. A subsystem being configured
// (Capability.Enabled) is not the same as every operation behind it being served: a dispatch-only
// API can keep DAST history readable and accept verifier runs while the scanner never runs in that
// process. Operations let a client offer exactly the actions the registered routes accept.
type OperationKey string

const (
	// OperationHistory is reading recorded outcomes from the evidence ledger. Reading never starts
	// work.
	OperationHistory OperationKey = "history"
	// OperationVerification is proposing, approving and running a bounded verifier against an
	// existing claim.
	OperationVerification OperationKey = "verification"
	// OperationExecution is starting new active work, such as a crawl-and-probe scan.
	OperationExecution OperationKey = "execution"
)

// OperationState is the availability of one operation in this process, resolved from the
// composition root's registration conditions. Unknown is conservative: a client must not offer
// an action whose state is unknown.
type OperationState string

const (
	OperationAvailable   OperationState = "available"
	OperationUnavailable OperationState = "unavailable"
	OperationUnknown     OperationState = "unknown"
)

// Operation reasons are a closed set so the wire never carries free text, a path or a host.
const (
	ReasonJudgmentsDisabled     = "judgments_disabled"
	ReasonNoEgressEnforcement   = "no_egress_enforcement"
	ReasonDispatchOnly          = "dispatch_only"
	ReasonVerifierNotConfigured = "durable_verifier_not_configured"
	ReasonNotReported           = "not_reported"
)

var operationReasons = map[string]bool{
	ReasonJudgmentsDisabled: true, ReasonNoEgressEnforcement: true, ReasonDispatchOnly: true,
	ReasonVerifierNotConfigured: true, ReasonNotReported: true,
}

// Operation is the availability of one operation behind a capability. Reason is empty when the
// operation is available and one of the closed reason codes otherwise. An operation state is
// descriptive only: it never grants a permission, and the routes keep their own authorization.
type Operation struct {
	Key    OperationKey
	State  OperationState
	Reason string
}

// DASTWiring carries the composition-root conditions that decide which DAST routes are
// registered. The API reads VerificationRoutes and ScanRoutes to decide what it registers, and the
// catalog reads the same methods, so the advertised operations cannot drift from the routes.
type DASTWiring struct {
	// Judgments is SYNAPSE_JUDGMENTS_ENABLED: the judgment read route and every DAST route live
	// inside the judgment lifecycle.
	Judgments bool
	// EgressEnforced reports that the sandbox can kernel-enforce scope egress in this process.
	EgressEnforced bool
	// DispatchOnly reports SYNAPSE_TOOL_EXECUTION=dispatch_only: this process never runs tools.
	DispatchOnly bool
	// DurableVerifier reports the durable job queue plus independent verifier grant authority,
	// which lets a dispatch-only API accept verifier runs that a worker executes.
	DurableVerifier bool
}

// VerificationRoutes reports whether the runtime-verification proposal, decision and run routes
// are registered.
func (w DASTWiring) VerificationRoutes() bool {
	return w.Judgments && (w.EgressEnforced || (w.DispatchOnly && w.DurableVerifier))
}

// ScanRoutes reports whether the authenticated scan proposal and run routes are registered. The
// scanner needs kernel egress enforcement in this process, so a dispatch-only API never serves it.
func (w DASTWiring) ScanRoutes() bool { return w.Judgments && w.EgressEnforced }

// dastOperations resolves the DAST operations. A nil wiring means the composition root did not
// report its conditions, so every action is unknown and history is unknown too.
func dastOperations(w *DASTWiring) []Operation {
	if w == nil {
		return []Operation{
			{Key: OperationHistory, State: OperationUnknown, Reason: ReasonNotReported},
			{Key: OperationVerification, State: OperationUnknown, Reason: ReasonNotReported},
			{Key: OperationExecution, State: OperationUnknown, Reason: ReasonNotReported},
		}
	}
	// The evidence ledger read route, where every DAST outcome is sealed, is registered
	// unconditionally, so recorded outcomes stay readable whatever new work this process accepts.
	history := Operation{Key: OperationHistory, State: OperationAvailable}
	verification := Operation{Key: OperationVerification, State: OperationAvailable}
	if !w.VerificationRoutes() {
		verification = Operation{Key: OperationVerification, State: OperationUnavailable, Reason: dastUnavailableReason(*w, true)}
	}
	execution := Operation{Key: OperationExecution, State: OperationAvailable}
	if !w.ScanRoutes() {
		execution = Operation{Key: OperationExecution, State: OperationUnavailable, Reason: dastUnavailableReason(*w, false)}
	}
	return []Operation{history, verification, execution}
}

func dastUnavailableReason(w DASTWiring, verification bool) string {
	switch {
	case !w.Judgments:
		return ReasonJudgmentsDisabled
	case w.DispatchOnly && verification:
		return ReasonVerifierNotConfigured
	case w.DispatchOnly:
		return ReasonDispatchOnly
	default:
		return ReasonNoEgressEnforcement
	}
}

// validateOperations rejects a duplicate key, an unknown state, an available operation that
// carries a reason, or an unavailable or unknown one without a closed-set reason.
func validateOperations(key string, ops []Operation) error {
	seen := make(map[OperationKey]bool, len(ops))
	for _, op := range ops {
		switch op.Key {
		case OperationHistory, OperationVerification, OperationExecution:
		default:
			return fmt.Errorf("%w: capability %q has unknown operation %q", shared.ErrValidation, key, op.Key)
		}
		if seen[op.Key] {
			return fmt.Errorf("%w: capability %q repeats operation %q", shared.ErrValidation, key, op.Key)
		}
		seen[op.Key] = true
		switch op.State {
		case OperationAvailable:
			if op.Reason != "" {
				return fmt.Errorf("%w: available operation %q of %q carries a reason", shared.ErrValidation, op.Key, key)
			}
		case OperationUnavailable, OperationUnknown:
			if !operationReasons[op.Reason] {
				return fmt.Errorf("%w: operation %q of %q needs a known reason", shared.ErrValidation, op.Key, key)
			}
		default:
			return fmt.Errorf("%w: operation %q of %q has unknown state %q", shared.ErrValidation, op.Key, key, op.State)
		}
	}
	return nil
}
