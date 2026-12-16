package ports

import (
	"github.com/KKloudTarus/synapse-ce/internal/domain/responsesaga"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// ResponseDispatchHaltState is what durable storage says about the tenant's response dispatch fence.
// Unknown means the fence could not be read or written with confirmation: it asserts neither a halt
// nor its absence.
type ResponseDispatchHaltState string

const (
	ResponseDispatchHaltConfirmed ResponseDispatchHaltState = "confirmed"
	ResponseDispatchHaltAbsent    ResponseDispatchHaltState = "absent"
	ResponseDispatchHaltUnknown   ResponseDispatchHaltState = "unknown"
)

// ResponsePendingVerification is one command dispatched before the halt whose effect still awaits
// independent verification. The halt cannot retract it, and it is not a confirmed endpoint success.
type ResponsePendingVerification struct {
	ActionID shared.ID
	Reversal bool
	State    responsesaga.SagaState
}

// ResponseHaltReport separates the three facts a response halt produces: whether the dispatch fence is
// durable, which earlier commands still need independent verification, and how many halt operations
// failed outright. The aggregate (every operation proven safe) is still the halt's error result.
type ResponseHaltReport struct {
	DispatchHalt ResponseDispatchHaltState
	Generation   int64
	// Halted counts the response actions this halt cancelled or fenced.
	Halted int
	// VerificationKnown is false when the halt could not finish reading the attempt journal, or could
	// not journal an attempt it meant to settle, so the pending list may be incomplete.
	VerificationKnown bool
	// PendingVerification lists unresolved commands in directions this halt touched, and earlier
	// unresolved commands it did not touch. Only the first kind fails the aggregate.
	PendingVerification []ResponsePendingVerification
	// Failures counts halt operations that failed for a reason other than pending verification.
	Failures int
}

// ResponseHaltStatus is the stored halt state read back after the fact, for example after a restart.
type ResponseHaltStatus struct {
	DispatchHalt        ResponseDispatchHaltState
	Generation          int64
	VerificationKnown   bool
	PendingVerification []ResponsePendingVerification
}
