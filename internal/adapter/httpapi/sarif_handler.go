package httpapi

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/importedfinding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/observationbinding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sarifingest"
)

// sarifBodyCap bounds the request body before the usecase sees it, so an oversized upload is rejected
// at the edge rather than buffered whole.
const sarifBodyCap = sarifingest.DefaultMaxDocumentBytes

// importRunIDHeader carries the durable import receipt this request was recorded under. It is additive:
// the 200 body is unchanged, so a client written before the run ledger keeps working and a client that
// wants to follow the run up reads the header. It is absent when the ledger is not wired.
const importRunIDHeader = "X-Synapse-Import-Run-Id"

// sarifIngester is the narrow view of the ingest usecase the HTTP layer needs.
type sarifIngester interface {
	Ingest(ctx context.Context, req sarifingest.IngestRequest) (sarifingest.IngestResult, error)
}

// SetSARIFIngest wires the ingest usecase and enables the import route. Optional: when nil the route is
// not registered.
func (rt *Router) SetSARIFIngest(s sarifIngester) { rt.sarif = s }

// sarifIngestResponse mirrors the usecase result. Refusals are a LIST, never a count, because a silent
// refusal is indistinguishable from a clean ingest.
type sarifIngestResponse struct {
	Accepted      int                        `json:"accepted"`
	Deduplicated  int                        `json:"deduplicated"`
	Matched       int                        `json:"matched_first_party"`
	Disagreements []sarifDisagreementPayload `json:"disagreements"`
	Refused       []sarifRefusalPayload      `json:"refused"`
	// Coverage states what the ingest could not fully represent (an unmappable severity, a truncated
	// field). Without it a lossy ingest is indistinguishable from a complete one.
	Coverage []string `json:"coverage"`
}

type sarifRefusalPayload struct {
	RunIndex    int    `json:"run_index"`
	ResultIndex int    `json:"result_index"`
	Code        string `json:"code"`
	Detail      string `json:"detail"`
}

type sarifDisagreementPayload struct {
	FindingID       string `json:"finding_id"`
	Rule            string `json:"rule"`
	Tool            string `json:"tool"`
	FirstPartyLevel string `json:"first_party_severity"`
	ExternalLevel   string `json:"external_severity"`
}

// importSARIF ingests a third-party SARIF report into an engagement.
func (rt *Router) importSARIF(w http.ResponseWriter, r *http.Request) {
	document, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sarifBodyCap))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "sarif document could not be read or exceeds the size bound"})
		return
	}
	result, err := rt.sarif.Ingest(r.Context(), sarifingest.IngestRequest{
		// The RAW tenant is passed on. The use case resolves the engagement inside it and then takes the
		// row tenant from the ENGAGEMENT, so the value that authorizes the write and the value that
		// stamps it are always the same one. Normalizing here instead would let an empty-tenant
		// principal pass the gate for another tenant's engagement and land the rows in `default`.
		TenantID:     shared.ID(TenantFrom(r.Context())),
		EngagementID: shared.ID(r.PathValue("id")),
		Document:     document,
		Actor:        shared.ID(PrincipalFrom(r.Context())),
		AssetID:      shared.ID(r.URL.Query().Get("asset_id")),
	})
	if err != nil {
		writeError(w, rt.log, err)
		return
	}

	payload := sarifIngestResponse{
		Accepted:      result.Accepted,
		Deduplicated:  result.Deduped,
		Matched:       result.Matched,
		Disagreements: make([]sarifDisagreementPayload, 0, len(result.Disagreements)),
		Refused:       make([]sarifRefusalPayload, 0, len(result.Refused)),
		Coverage:      make([]string, 0, len(result.Coverage)),
	}
	for _, issue := range result.Coverage {
		payload.Coverage = append(payload.Coverage, issue.Detail)
	}
	for _, d := range result.Disagreements {
		payload.Disagreements = append(payload.Disagreements, sarifDisagreementPayload{
			FindingID:       d.FindingID.String(),
			Rule:            d.Rule,
			Tool:            d.Tool,
			FirstPartyLevel: string(d.FirstPartyLevel),
			ExternalLevel:   string(d.ExternalLevel),
		})
	}
	for _, refusal := range result.Refused {
		payload.Refused = append(payload.Refused, sarifRefusalPayload{
			RunIndex: refusal.RunIndex, ResultIndex: refusal.ResultIndex,
			Code: string(refusal.Code), Detail: refusal.Detail,
		})
	}
	if !result.RunID.IsZero() {
		w.Header().Set(importRunIDHeader, result.RunID.String())
	}
	writeJSON(w, http.StatusOK, payload)
}

// sarifReader is the narrow read the imported-finding listing needs.
type sarifReader interface {
	ListByEngagement(ctx context.Context, tenantID, engagementID shared.ID) ([]importedfinding.ImportedFinding, error)
}

// SetImportedFindings wires the imported-finding read. Optional: when nil the route is not registered.
func (rt *Router) SetImportedFindings(r sarifReader) { rt.importedFindings = r }

// importedFindingPayload renders one third-party finding.
//
// `external` and `can_self_promote` are on the wire deliberately. They are the type's own answers, not
// this handler's opinion, so every consumer — the UI, an export, another service — sees the governance
// position rather than having to infer it from the presence of a provenance block.
type importedFindingPayload struct {
	ID             string `json:"id"`
	FindingID      string `json:"finding_id,omitempty"`
	Severity       string `json:"severity"`
	Title          string `json:"title"`
	Message        string `json:"message"`
	Path           string `json:"path,omitempty"`
	StartLine      int    `json:"start_line,omitempty"`
	StartColumn    int    `json:"start_column,omitempty"`
	LogicalName    string `json:"logical_name,omitempty"`
	Suppressed     bool   `json:"suppressed_by_tool"`
	Fingerprint    string `json:"fingerprint,omitempty"`
	External       bool   `json:"external"`
	CanSelfPromote bool   `json:"can_self_promote"`
	Tool           string `json:"tool"`
	ToolVersion    string `json:"tool_version"`
	Rule           string `json:"rule"`
	SourceDigest   string `json:"source_digest"`
	IngestedBy     string `json:"ingested_by"`
	IngestedAt     string `json:"ingested_at"`
	// Binding says what finding_id means on this row (#1184). "approved" is a person's recorded
	// decision; "candidate" is the deduplicator's location match, which is evidence and not a decision;
	// "none" is no link at all. finding_id is populated for both of the first two, so a reader that
	// treats it as authority without reading this field is reading a coincidence of file and line as a
	// merge of two remediation workflows.
	Binding string `json:"binding"`
	// ApprovedFindingID and BindingVersion are set only when Binding is "approved".
	ApprovedFindingID string `json:"approved_finding_id,omitempty"`
	BindingVersion    int    `json:"binding_version,omitempty"`
	// ApprovedObservationID is the row the decision was actually made on. It differs from this row's id
	// when the report was imported again, because a binding is keyed on an identity that outlives the
	// row. Surfacing it means an approval inherited from another row is never invisible.
	ApprovedObservationID string `json:"approved_observation_id,omitempty"`
	// Image is what the uploaded document states about the scanned image. Nothing here verified it.
	Image *importedImagePayload `json:"image,omitempty"`
}

type importedImagePayload struct {
	Platform      string `json:"platform,omitempty"`
	Digest        string `json:"digest,omitempty"`
	IndexDigest   string `json:"index_digest,omitempty"`
	IndexPlatform string `json:"index_platform,omitempty"`
}

// Binding states for importedFindingPayload.Binding.
const (
	bindingApproved  = "approved"
	bindingCandidate = "candidate"
	bindingNone      = "none"
)

// listImportedFindings returns an engagement's third-party findings.
func (rt *Router) listImportedFindings(w http.ResponseWriter, r *http.Request) {
	if rt.importedFindings == nil {
		writeJSON(w, http.StatusOK, []importedFindingPayload{})
		return
	}
	// The tenant is normalized HERE, at the store boundary, because the RLS partition uses a non-empty
	// id — the engagement gate has already proven this caller may see this engagement.
	findings, err := rt.importedFindings.ListByEngagement(r.Context(),
		shared.TenantOrDefault(shared.ID(TenantFrom(r.Context()))), shared.ID(r.PathValue("id")))
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	// The approved bindings for the whole engagement, read once. Without the usecase there are no
	// decisions on record, so every link below is reported as the candidate it is.
	var approved map[observationbinding.Identity]observationbinding.Binding
	if rt.observationBindings != nil {
		approved, err = rt.observationBindings.Current(r.Context(), shared.ID(TenantFrom(r.Context())), shared.ID(r.PathValue("id")))
		if err != nil {
			writeError(w, rt.log, err)
			return
		}
	}

	out := make([]importedFindingPayload, 0, len(findings))
	for _, f := range findings {
		payload := importedFindingPayload{
			ID:             f.ID.String(),
			FindingID:      f.FindingID.String(),
			Severity:       string(f.Severity),
			Title:          f.Title,
			Message:        f.Message,
			Path:           f.Location.Path,
			StartLine:      f.Location.StartLine,
			StartColumn:    f.Location.StartColumn,
			LogicalName:    f.Location.LogicalName,
			Suppressed:     f.Suppressed,
			Fingerprint:    f.Fingerprint,
			External:       f.External(),
			CanSelfPromote: f.CanSelfPromote(),
			Tool:           f.Provenance.ToolName,
			ToolVersion:    f.Provenance.ToolVersion,
			Rule:           f.Provenance.RuleID,
			SourceDigest:   f.Provenance.SourceDigest,
			IngestedBy:     f.Provenance.IngestedBy.String(),
			IngestedAt:     f.Provenance.IngestedAt.UTC().Format(time.RFC3339),
		}
		if f.Image != (sbom.DeclaredImage{}) {
			image := importedImagePayload(f.Image)
			payload.Image = &image
		}
		payload.Binding = bindingNone
		if !f.FindingID.IsZero() {
			payload.Binding = bindingCandidate
		}
		// Deriving the identity allocates, and an engagement can hold tens of thousands of rows. With no
		// decision on record there is nothing to look it up in, which is every engagement until someone
		// approves something, so the whole derivation is skipped.
		if len(approved) > 0 {
			identity := observationbinding.Identity{Scope: f.BindingScope(), ExternalIdentity: f.BindingExternalIdentity()}
			if binding, ok := approved[identity]; ok {
				payload.Binding = bindingApproved
				payload.ApprovedFindingID = binding.FindingID.String()
				payload.BindingVersion = binding.Version
				payload.ApprovedObservationID = binding.ObservationID.String()
			}
		}
		out = append(out, payload)
	}
	writeJSON(w, http.StatusOK, out)
}
