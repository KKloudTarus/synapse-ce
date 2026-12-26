package httpapi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/export"
)

// findingView is a finding annotated for the UI read path with purely-additive, DETERMINISTIC
// augmentations (no LLM): the suspected-FP flag (a CONFIRMED, publishable "refuted" critique –
// advisory only, never suppresses the finding), the curated compliance controls the finding's CWE
// maps to (the same table the report uses – a lookup, not a model output), and the reachability evidence
// (a tagged, surface-derived label + call/exploit path, EPIC #1042 0.2). The embedded finding's JSON shape
// is unchanged; the added fields are omitempty (non-breaking).
type findingView struct {
	finding.Finding
	SuspectedFP  bool                         `json:"suspected_fp,omitempty"`
	Compliance   []compliance.Control         `json:"compliance_controls,omitempty"`
	Reachability *export.ReachabilityEvidence `json:"reachability_evidence,omitempty"`
}

// dastProofPresenter relabels DAST findings whose sealed proof does not support them.
type dastProofPresenter interface {
	PresentFindings(ctx context.Context, engagementID shared.ID, findings []finding.Finding) ([]finding.Finding, error)
}

// SetDASTProofs wires the review of stored DAST proofs into the findings list. nil lists them as stored.
func (rt *Router) SetDASTProofs(p dastProofPresenter) { rt.dastProofs = p }

// shownFinding presents one finding after a triage action, whose response replaces the listed row. The
// action is already stored, so a failed review reports the proof as unchecked instead of failing.
func (rt *Router) shownFinding(ctx context.Context, f finding.Finding) finding.Finding {
	if rt.dastProofs == nil {
		return f
	}
	shown, err := rt.dastProofs.PresentFindings(ctx, f.EngagementID, []finding.Finding{f})
	if err != nil {
		rt.log.Error("review DAST proof for a finding response", "finding", f.ID.String(), "err", err)
		return f.WithUncheckedProof("The proof review failed.")
	}
	return shown[0]
}

// listFindings returns the findings for an engagement (highest risk first), each annotated with the
// suspected-FP flag and its curated compliance controls.
func (rt *Router) listFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "engagement id is required"})
		return
	}
	list, err := rt.findings.List(r.Context(), shared.ID(id))
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	if rt.dastProofs != nil {
		if list, err = rt.dastProofs.PresentFindings(r.Context(), shared.ID(id), list); err != nil {
			writeError(w, rt.log, err)
			return
		}
	}
	fp := rt.suspectedFP(r.Context(), shared.ID(id))
	js, reachAvailable := rt.reachabilityJudgments(r.Context(), shared.ID(id))
	writeJSON(w, http.StatusOK, findingViews(list, fp, js, reachAvailable))
}

// findingViews annotates each finding with its UI read-path augmentations: the suspected-FP flag
// (from fp), the curated compliance controls it maps to (its CWE's OWASP/PCI/ISO controls plus, for a
// misconfiguration finding, its rule's CIS Benchmark controls), and its reachability evidence derived from
// judgments. All deterministic and additive; an unmapped CWE/rule simply yields no controls
// (compliance.ControlsForFinding fail-open). When the reachability judgment load succeeded, every finding
// gets a reachability evidence item (at least no_analysis) so absence of analysis is explicit; when the
// subsystem is unavailable the item is omitted rather than synthesized (see below).
func findingViews(list []finding.Finding, fp map[shared.ID]bool, judgments []judgment.Judgment, reachAvailable bool) []findingView {
	views := make([]findingView, len(list))
	byFinding := map[shared.ID][]judgment.Judgment{}
	for _, j := range judgments {
		byFinding[j.SubjectID] = append(byFinding[j.SubjectID], j)
	}
	for i, f := range list {
		views[i] = findingView{
			Finding:     f,
			SuspectedFP: fp[f.ID],
			Compliance:  compliance.ControlsForFinding(f.CWE, f.RuleKey),
		}
		// Derive reachability evidence ONLY when the judgment load succeeded. On a read failure (or the
		// judgment subsystem being disabled) the field is omitted rather than synthesized as no_analysis, so
		// a transient unavailability never mislabels a genuinely reachable finding as un-analyzed. When the
		// load succeeded, a finding with no reachability judgment correctly derives no_analysis.
		if reachAvailable {
			views[i].Reachability = export.DeriveReachabilityEvidence(byFinding[f.ID], f.ID.String())
		}
	}
	return views
}

// reachabilityJudgments loads the engagement's judgments for reachability-evidence derivation. It returns
// (judgments, true) only when the load SUCCEEDED; a disabled subsystem or a read error returns
// (nil, false) so the caller omits reachability evidence rather than asserting no_analysis, keeping
// "unavailable" distinct from "no conclusive analysis".
func (rt *Router) reachabilityJudgments(ctx context.Context, engagementID shared.ID) ([]judgment.Judgment, bool) {
	if rt.judgments == nil {
		return nil, false
	}
	js, err := rt.judgments.List(ctx, engagementID)
	if err != nil {
		return nil, false
	}
	return js, true
}

// suspectedFP returns the set of finding ids that have a CONFIRMED (publishable) "refuted" critique
// judgment. Best-effort: judgments disabled or a read error ⇒ no flags (never breaks the list).
func (rt *Router) suspectedFP(ctx context.Context, engagementID shared.ID) map[shared.ID]bool {
	if rt.judgments == nil {
		return nil
	}
	js, err := rt.judgments.List(ctx, engagementID)
	if err != nil {
		return nil
	}
	out := map[shared.ID]bool{}
	for _, j := range js {
		if !j.Publishable() || j.Capability != judgment.CapCritique {
			continue
		}
		if cc, ok := j.Claim.(judgment.CritiqueClaim); ok && cc.Verdict == judgment.CritiqueRefuted {
			out[j.SubjectID] = true
		}
	}
	return out
}

type createFindingRequest struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	CVSSVector  string `json:"cvss_vector"`
	CWE         string `json:"cwe"`
	AssetID     string `json:"asset_id"`
}

// createFinding authors a manual finding. If a CVSS vector is supplied,
// severity is derived from it server-side. Attributed to the principal + audited.
func (rt *Router) createFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id") // engagement existence + tenant isolation enforced by withEngTenant
	var req createFindingRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid request body"})
		return
	}
	in := finding.ManualInput{
		Title:       req.Title,
		Description: req.Description,
		Severity:    shared.Severity(req.Severity),
		CVSSVector:  req.CVSSVector,
		CWE:         req.CWE,
	}
	var f finding.Finding
	var err error
	if req.AssetID == "" {
		f, err = rt.findings.Create(r.Context(), PrincipalFrom(r.Context()), shared.ID(id), in)
	} else {
		f, err = rt.findings.CreateAttributed(r.Context(), PrincipalFrom(r.Context()), shared.ID(id), shared.ID(req.AssetID), in)
	}
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusCreated, f)
}

// verifyFinding applies a DISTINCT verifier's adversarial verdict to an exploitation finding
// it seals the verdict into the evidence chain and, if the score clears the bar, makes
// the finding promotable. Separation of duties is enforced two independent ways: the route requires
// PermReview (machine roles – mcp/agent – are granted nothing in the RBAC matrix, so they cannot
// verify) and the domain rejects verifier == proposed_by. A passing verdict still does not
// auto-confirm – a human PATCHes status=confirmed afterward (which the findings service blocks
// below the evidence bar).
func (rt *Router) verifyFinding(w http.ResponseWriter, r *http.Request) {
	engID, findID := r.PathValue("id"), r.PathValue("fid")
	if engID == "" || findID == "" {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "engagement id and finding id are required"})
		return
	}
	var body struct {
		Score     int    `json:"score"`
		Rationale string `json:"rationale"`
		Version   int    `json:"version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid request body"})
		return
	}
	updated, err := rt.exploitation.Confirm(r.Context(), PrincipalFrom(r.Context()), shared.ID(engID), shared.ID(findID), body.Score, body.Rationale, body.Version)
	if err != nil {
		writeError(w, rt.log, err) // verifier==proposer / bad score → ErrValidation → 400
		return
	}
	writeJSON(w, http.StatusOK, rt.shownFinding(r.Context(), updated))
}

// updateFindingStatus applies a triage status change with optimistic concurrency
// the client sends the version it last saw; a mismatch is 409. Audited.
func (rt *Router) updateFindingStatus(w http.ResponseWriter, r *http.Request) {
	engID, findID := r.PathValue("id"), r.PathValue("fid")
	if engID == "" || findID == "" {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "engagement id and finding id are required"})
		return
	}
	var body struct {
		Status  string `json:"status"`
		Note    string `json:"note"`
		Version int    `json:"version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid request body"})
		return
	}
	updated, err := rt.findings.UpdateStatus(
		r.Context(), shared.ID(engID), shared.ID(findID),
		finding.Status(body.Status), body.Note, PrincipalFrom(r.Context()), body.Version)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusOK, rt.shownFinding(r.Context(), updated))
}

type assigneeRequest struct {
	Assignee string `json:"assignee"`
	Version  int    `json:"version"`
}

// setFindingAssignee assigns/unassigns a finding, same optimistic guard.
func (rt *Router) setFindingAssignee(w http.ResponseWriter, r *http.Request) {
	if rt.ownership != nil {
		r = r.WithContext(shared.WithTenant(r.Context(), shared.TenantOrDefault(shared.ID(TenantFrom(r.Context())))))
	}
	var body assigneeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid request body"})
		return
	}
	updated, err := rt.findings.SetAssignee(
		r.Context(), shared.ID(r.PathValue("id")), shared.ID(r.PathValue("fid")),
		body.Assignee, PrincipalFrom(r.Context()), body.Version)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusOK, rt.shownFinding(r.Context(), updated))
}

// listFindingComments returns a finding's comment thread (oldest first).
func (rt *Router) listFindingComments(w http.ResponseWriter, r *http.Request) {
	list, err := rt.findings.Comments(r.Context(), shared.ID(r.PathValue("id")), shared.ID(r.PathValue("fid")))
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// addFindingComment appends a persisted, attributed comment to a finding.
func (rt *Router) addFindingComment(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Body           string   `json:"body"`
		MentionUserIDs []string `json:"mention_user_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid request body"})
		return
	}
	mentioned := make([]shared.ID, len(body.MentionUserIDs))
	for i, userID := range body.MentionUserIDs {
		mentioned[i] = shared.ID(userID)
	}
	c, err := rt.findings.AddCommentWithMentions(
		r.Context(), shared.ID(r.PathValue("id")), shared.ID(r.PathValue("fid")),
		body.Body, PrincipalFrom(r.Context()), mentioned)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

// listRetests returns a finding's retest history, engagement-scoped.
func (rt *Router) listRetests(w http.ResponseWriter, r *http.Request) {
	rs, err := rt.findings.Retests(r.Context(), shared.ID(r.PathValue("id")), shared.ID(r.PathValue("fid")))
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusOK, rs)
}

// recordRetest appends a retest and moves the finding to the implied status (under
// the optimistic-concurrency version). Returns the retest + the updated finding.
func (rt *Router) recordRetest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Outcome string `json:"outcome"`
		Note    string `json:"note"`
		Version int    `json:"version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid request body"})
		return
	}
	rt2, f, err := rt.findings.RecordRetest(
		r.Context(), shared.ID(r.PathValue("id")), shared.ID(r.PathValue("fid")),
		finding.RetestOutcome(body.Outcome), body.Note, PrincipalFrom(r.Context()), body.Version)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"retest": rt2, "finding": rt.shownFinding(r.Context(), f)})
}

// cvssScore computes a CVSS v3.1 base score + severity from a vector, for the UI
// vector builder (one authoritative formula, server-side).
func (rt *Router) cvssScore(w http.ResponseWriter, r *http.Request) {
	vector := r.URL.Query().Get("vector")
	score, ok := shared.CVSSv3BaseScore(vector)
	if !ok {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid CVSS v3.1 vector"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vector":   vector,
		"score":    score,
		"severity": shared.SeverityFromScore(score),
	})
}
