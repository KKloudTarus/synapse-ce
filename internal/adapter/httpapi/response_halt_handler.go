package httpapi

import (
	"context"
	"net/http"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// responseHaltStatusReader is the read-only halt readback (#1918). The response service satisfies it;
// the route registers only when the wired service does.
type responseHaltStatusReader interface {
	HaltStatus(ctx context.Context, tenantID shared.ID) (ports.ResponseHaltStatus, error)
}

type responseHaltStatusDTO struct {
	DispatchHalt        string                     `json:"dispatch_halt"`
	Generation          int64                      `json:"generation"`
	PendingVerification []responsePendingVerifyDTO `json:"pending_verification"`
	VerificationKnown   bool                       `json:"verification_known"`
	Error               string                     `json:"error,omitempty"`
}

// getResponseHaltStatus reads the stored response halt state without changing it. A read that fails
// answers 503 with dispatch_halt "unknown" (or verification_known false), so the route never asserts a
// halt or its absence that storage did not confirm.
func (rt *Router) getResponseHaltStatus(w http.ResponseWriter, r *http.Request) {
	status, err := rt.responseHaltStatus.HaltStatus(r.Context(), requestTenant(r))
	body := responseHaltStatusDTO{
		DispatchHalt: string(status.DispatchHalt), Generation: status.Generation,
		PendingVerification: pendingVerificationDTOs(status.PendingVerification), VerificationKnown: status.VerificationKnown,
	}
	if body.DispatchHalt == "" {
		body.DispatchHalt = string(ports.ResponseDispatchHaltUnknown)
	}
	if err != nil {
		rt.log.Error("read response halt status", "err", err)
		body.VerificationKnown = false
		body.Error = "response halt status could not be read completely"
		writeJSON(w, http.StatusServiceUnavailable, body)
		return
	}
	writeJSON(w, http.StatusOK, body)
}
