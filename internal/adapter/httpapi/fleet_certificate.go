package httpapi

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetagentuc"
)

type fleetCertificateService interface {
	PrepareCertificate(ctx context.Context, currentPEM []byte) ([]byte, error)
	ActivateCertificate(ctx context.Context, previousPEM, candidatePEM []byte) (string, error)
}

// A candidate has to pass the mTLS ingress before it can become the stored
// identity. Only the activation route may present a pending leaf.
func (f *fleetRouter) requireFleetCertificate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values(f.clientCertHeader)
		if f.clientCertHeader == "" || len(values) != 1 {
			writeJSON(w, http.StatusUnauthorized, errorBody{Error: "unauthenticated"})
			return
		}
		cert, err := forwardedFleetCertificate(values[0])
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, errorBody{Error: "unauthenticated"})
			return
		}
		// The certificate is not checked yet, so it counts apart from the requests of the agent that it names.
		if !f.agentLim.allow("certificate:" + cert.Subject.CommonName) {
			writeRateLimited(w)
			return
		}
		ctx := context.WithValue(r.Context(), fleetCertificateKey{}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		next(w, r.WithContext(ctx))
	}
}

type fleetCertificateKey struct{}

func (f *fleetRouter) prepareCertificate(w http.ResponseWriter, r *http.Request) {
	var req *struct{}
	if !readCertificateRequest(w, r, &req) || req == nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid renewal request"})
		return
	}
	svc, ok := f.agents.(fleetCertificateService)
	if !ok {
		writeCertificateError(w, fleetagentuc.ErrRenewalUnavailable)
		return
	}
	current, _ := r.Context().Value(fleetCertificateKey{}).([]byte)
	candidate, err := svc.PrepareCertificate(r.Context(), current)
	if err != nil {
		writeCertificateError(w, err)
		return
	}
	f.refundAddress(r)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"certificate_pem": string(candidate)})
}

func (f *fleetRouter) activateCertificate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Previous string `json:"previous_certificate_pem"`
	}
	if !readCertificateRequest(w, r, &req) || req.Previous == "" {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid renewal request"})
		return
	}
	svc, ok := f.agents.(fleetCertificateService)
	if !ok {
		writeCertificateError(w, fleetagentuc.ErrRenewalUnavailable)
		return
	}
	candidate, _ := r.Context().Value(fleetCertificateKey{}).([]byte)
	fingerprint, err := svc.ActivateCertificate(r.Context(), []byte(req.Previous), candidate)
	if err != nil {
		writeCertificateError(w, err)
		return
	}
	f.refundAddress(r)
	writeJSON(w, http.StatusOK, map[string]string{"fingerprint": fingerprint})
}

func readCertificateRequest(w http.ResponseWriter, r *http.Request, out any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<10))
	return err == nil && decodeStrictFleetTelemetry(body, out) == nil
}

func writeCertificateError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, fleetagentuc.ErrRevoked), errors.Is(err, fleetagentuc.ErrDecommissioned):
		writeJSON(w, http.StatusForbidden, errorBody{Error: "inactive_agent"})
	case errors.Is(err, fleetagentuc.ErrUnauthenticated), errors.Is(err, shared.ErrNotFound):
		writeJSON(w, http.StatusUnauthorized, errorBody{Error: "unauthenticated"})
	case errors.Is(err, shared.ErrConflict):
		writeJSON(w, http.StatusConflict, errorBody{Error: "certificate_conflict"})
	case errors.Is(err, shared.ErrValidation):
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid renewal request"})
	default:
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Error: "renewal_unavailable"})
	}
}
