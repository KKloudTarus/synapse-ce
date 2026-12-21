package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
)

type captureEvidenceRequest struct {
	Kind     string `json:"kind"`           // screenshot|http|terminal_log|artifact|… (default: artifact)
	Filename string `json:"filename"`       // optional original name
	Note     string `json:"note"`           // optional operator note
	Content  string `json:"content_base64"` // base64 of the artifact bytes
}

// captureEvidence ingests a manual artifact into the engagement's tamper-evident
// vault: the bytes are stored content-addressed and a sealed, hash-chained
// link referencing them by sha256 is appended + audited. Not gated by scope/window
// – recording an observation is not running a tool.
//
// An optional Idempotency-Key header makes the capture retryable after a lost response: a repeat
// with the same key and data returns the original link (200, Idempotency-Replayed: true) without a
// second record or capture audit event; a repeat with different data under the same key is a 409.
// A 503 with Retry-After means the key is held by a concurrent request or the capture is not yet
// audited; the client retries with the same key. The key is validated before the body is decoded
// or any bytes are stored.
func (rt *Router) captureEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id") // engagement existence + tenant isolation enforced by withEngTenant
	key, keyed := "", false
	if values, present := r.Header[http.CanonicalHeaderKey("Idempotency-Key")]; present {
		keyed = true
		if len(values) != 1 {
			writeJSON(w, http.StatusBadRequest, errorBody{Error: "send at most one Idempotency-Key header"})
			return
		}
		// Strip only HTTP optional whitespace (space and tab). strings.TrimSpace would also drop
		// Unicode spaces such as U+00A0 and turn an invalid key into a different, valid one.
		key = strings.Trim(values[0], " \t")
		if err := evidenceuc.ValidateCaptureKey(key); err != nil {
			writeJSON(w, http.StatusBadRequest, errorBody{Error: fmt.Sprintf("Idempotency-Key must be 1 to %d visible ASCII characters", evidenceuc.MaxCaptureKeyLength)})
			return
		}
	}
	var req captureEvidenceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid json body"})
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.Content)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "content_base64 must be valid base64"})
		return
	}
	kind := req.Kind
	if kind == "" {
		kind = "artifact"
	}
	if keyed {
		link, replayed, err := rt.evidence.CaptureArtifactOnce(r.Context(), shared.ID(id), PrincipalFrom(r.Context()), key, kind, req.Filename, data, req.Note)
		if errors.Is(err, evidenceuc.ErrCaptureRetry) {
			// The key is held by another request or the audit event is not recorded yet. The
			// client keeps its key and retries; the reason stays in the server log.
			requestLogger(w, rt.log).Warn("keyed evidence capture not settled", "err", err)
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusServiceUnavailable, errorBody{Error: "capture is not settled yet; retry with the same Idempotency-Key"})
			return
		}
		if errors.Is(err, shared.ErrConflict) {
			writeJSON(w, http.StatusConflict, errorBody{Error: "Idempotency-Key was already used for a different capture"})
			return
		}
		if errors.Is(err, evdom.ErrChainBroken) {
			// The committed capture's stored bytes no longer match their hash. A retry cannot
			// fix that, so this is not a retry hint, and the object is left in place.
			requestLogger(w, rt.log).Error("keyed evidence capture names a corrupt artifact", "err", err)
			writeJSON(w, http.StatusConflict, errorBody{Error: "stored artifact for this capture failed integrity verification (tampered)"})
			return
		}
		if err != nil {
			writeError(w, rt.log, err)
			return
		}
		if replayed {
			w.Header().Set("Idempotency-Replayed", "true")
			writeJSON(w, http.StatusOK, link)
			return
		}
		writeJSON(w, http.StatusCreated, link)
		return
	}
	link, err := rt.evidence.CaptureArtifact(r.Context(), shared.ID(id), PrincipalFrom(r.Context()), kind, req.Filename, data, req.Note)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusCreated, link)
}

// downloadArtifact streams a captured artifact's bytes by blob sha256, verifying
// the bytes against that hash on read (tamper check). A mismatch is a 409.
func (rt *Router) downloadArtifact(w http.ResponseWriter, r *http.Request) {
	data, err := rt.evidence.ArtifactForEngagement(r.Context(), shared.ID(r.PathValue("id")), r.PathValue("sha"))
	if err != nil {
		if errors.Is(err, evdom.ErrChainBroken) {
			writeJSON(w, http.StatusConflict, errorBody{Error: "artifact failed integrity verification (tampered)"})
			return
		}
		writeError(w, rt.log, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}
