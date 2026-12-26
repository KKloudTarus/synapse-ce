package dastworkflow

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsession"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/verdict"
	"github.com/KKloudTarus/synapse-ce/internal/platform/redact"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

const (
	ToolActiveScan = "run_active_dast"
	// ActionActiveScan has its own rules-of-engagement tool class, dast_active, so an engagement
	// can allow passive DAST and still forbid active payloads.
	ActionActiveScan        = "dast_active.scan"
	evidenceKindActiveProof = "dast_active_proof"
	evidenceKindActiveSet   = EvidenceKindActiveSet
)

// ErrActiveUnavailable is returned when this process was composed without the active suite.
// Production composition never enables it (ADR 0008).
var ErrActiveUnavailable = fmt.Errorf("%w: active DAST checks are not enabled in this process", shared.ErrForbidden)

type activeScanSession interface {
	CrawlAndProbe(context.Context, safety.AdmittedAction, string, string, dastsession.Config, dastcrawl.Input, dastcrawl.Limits, int, int, ports.DASTActivePlan) (dastcrawl.Result, ports.DASTActiveOutcome, error)
}

// ActiveScanResult reports the active phase. Confirmed proofs cleared independent
// re-verification from sealed evidence; unconfirmed ones stay proposed judgments.
type ActiveScanResult struct {
	Requests        int    `json:"requests"`
	InsertionPoints int    `json:"insertion_points"`
	Skipped         int    `json:"skipped"`
	Incomplete      bool   `json:"incomplete"`
	Reason          string `json:"reason,omitempty"`
	// PassiveEvidenceID points to this scan's sealed passive outcome. Legacy records have no link.
	PassiveEvidenceID shared.ID `json:"passive_evidence_id,omitempty"`
	// Accounting is the helper's split of Requests, kept as reported. Activity is its reconciled
	// projection: a helper that reported no accounting, or one that does not add up, is unknown.
	Accounting *dastcheck.ActiveAccounting `json:"accounting,omitempty"`
	Activity   dastcheck.ActiveActivity    `json:"activity"`
	Proofs     []ports.DASTActiveProof     `json:"proofs"`
	Findings   []ActiveFinding             `json:"findings"`
	Rejected   int                         `json:"rejected"`
}

// ActiveFinding links one sealed proof to its judgment.
type ActiveFinding struct {
	CheckID         string    `json:"check_id"`
	Endpoint        string    `json:"endpoint"`
	Parameter       string    `json:"parameter"`
	JudgmentID      shared.ID `json:"judgment_id"`
	ProofEvidenceID shared.ID `json:"proof_evidence_id"`
	Confirmed       bool      `json:"confirmed"`
	// VerifyError says why the verifier did not confirm the sealed proof.
	VerifyError string `json:"verify_error,omitempty"`
}

// SetActiveChecks enables the active check suite on an already configured scan workflow. The
// composition root calls it only outside production.
func (s *Service) SetActiveChecks(session activeScanSession, verifier ports.DASTActiveProofVerifier) error {
	if s.session == nil {
		return fmt.Errorf("%w: active DAST requires the authenticated scan workflow", shared.ErrValidation)
	}
	if session == nil || verifier == nil {
		return fmt.Errorf("%w: active DAST requires a session and a proof verifier", shared.ErrValidation)
	}
	if err := dastcheck.ValidateActive(dastcheck.ActiveCatalog, dastcheck.ActiveChecks); err != nil {
		return err
	}
	s.activeSession, s.activeVerifier = session, verifier
	return nil
}

const activeSessionPrefix = "dast-active:"

// activeSessionID records the proposer in the persisted approval, so Decide can refuse a
// self-approval. The digest is fixed-length, so the proposer is everything after it.
func activeSessionID(digest, proposer string) shared.ID {
	return shared.ID(activeSessionPrefix + digest + ":" + proposer)
}

func activeProposer(session shared.ID) (string, bool) {
	rest, ok := strings.CutPrefix(session.String(), activeSessionPrefix)
	if !ok || len(rest) < 66 || rest[64] != ':' || rest[65:] == "" {
		return "", false
	}
	return rest[65:], true
}

// scanApproval names the approval a configuration needs. An active configuration needs its own
// tool and action, so the approver sees what will be sent and a passive approval cannot run it.
func scanApproval(config ScanConfig) (tool, action, rationale string) {
	if config.Active == nil {
		return ToolAuthenticatedScan, ActionAuthenticatedScan, "authenticated DAST scan"
	}
	checks := append([]string(nil), config.Active.CheckIDs...)
	sort.Strings(checks)
	return ToolActiveScan, ActionActiveScan, fmt.Sprintf("active DAST scan sending benign payloads (%s); at most %d requests, %d per parameter; POST forms %s",
		strings.Join(checks, ", "), config.Active.MaxRequests, config.Active.MaxRequestsPerParameter, map[bool]string{true: "submitted", false: "not submitted"}[config.Active.SubmitPostForms])
}

// activeMargin is the share of the helper process timeout kept free of both phases, for login,
// session checks, and result encoding.
func activeMargin(ceiling time.Duration) time.Duration {
	// Login and each session check may each take a full client timeout before any phase clock runs.
	return min(max(2*ports.DefaultDASTTimeout, ceiling/10), ceiling/3)
}

// activeDefaults fills every unset active limit with its default.
func activeDefaults(plan ports.DASTActivePlan) ports.DASTActivePlan {
	if plan.MaxRequestsPerParameter == 0 {
		plan.MaxRequestsPerParameter = ports.DefaultDASTActiveRequestsPerParameter
	}
	if plan.MaxRequests == 0 {
		plan.MaxRequests = ports.DefaultDASTActiveRequests
	}
	if plan.MaxResponseBytes == 0 {
		plan.MaxResponseBytes = ports.DefaultDASTActiveResponseBytes
	}
	if plan.RequestTimeout == 0 {
		plan.RequestTimeout = ports.DefaultDASTActiveRequestTimeout
	}
	if plan.WallClock == 0 {
		plan.WallClock = ports.DefaultDASTActiveWallClock
	}
	plan.CheckIDs = append([]string(nil), plan.CheckIDs...)
	sort.Strings(plan.CheckIDs)
	return plan
}

// canonicalActive fills defaults and refuses a plan above any ceiling. crawlWallClock is the
// crawl budget; both phases share the helper's single process timeout.
func canonicalActive(plan ports.DASTActivePlan, crawlWallClock time.Duration, ceilings ScanCeilings) (ports.DASTActivePlan, error) {
	plan = activeDefaults(plan)
	if plan.MaxRequestsPerParameter < 1 || plan.MaxRequestsPerParameter > ports.MaxDASTActiveRequestsPerParameter ||
		plan.MaxRequests < 1 || plan.MaxRequests > ports.MaxDASTActiveRequests ||
		plan.MaxResponseBytes < 1024 || plan.MaxResponseBytes > ports.MaxDASTActiveResponseBytes ||
		plan.RequestTimeout < time.Second || plan.RequestTimeout > ports.MaxDASTActiveRequestTimeout ||
		plan.WallClock < time.Second || crawlWallClock+plan.WallClock+activeMargin(ceilings.Limits.WallClock) > ceilings.Limits.WallClock {
		return ports.DASTActivePlan{}, fmt.Errorf("%w: active DAST configuration exceeds configured ceilings", shared.ErrValidation)
	}
	if len(plan.CheckIDs) == 0 {
		return ports.DASTActivePlan{}, fmt.Errorf("%w: active DAST configuration selects no check", shared.ErrValidation)
	}
	for i, id := range plan.CheckIDs {
		if _, ok := dastcheck.ActiveCheck(id); !ok || (i > 0 && plan.CheckIDs[i-1] == id) {
			return ports.DASTActivePlan{}, fmt.Errorf("%w: unknown or duplicate active DAST check %q", shared.ErrValidation, id)
		}
	}
	return plan, nil
}

// promoteActive seals each active proof, proposes it as a judgment under the engine identity,
// re-reads the sealed record, and lets the distinct verifier identity confirm it only when the
// independent re-evaluation passes. A proof that fails stays a proposed, unconfirmed judgment.
func (s *Service) promoteActive(ctx context.Context, engagementID shared.ID, target, decidedBy string, passiveEvidenceID shared.ID, outcome ports.DASTActiveOutcome) (ActiveScanResult, error) {
	result := ActiveScanResult{Requests: outcome.Requests, InsertionPoints: outcome.InsertionPoints, Skipped: outcome.Skipped,
		Incomplete: outcome.Incomplete, Reason: outcome.Reason, Proofs: []ports.DASTActiveProof{}, Findings: []ActiveFinding{},
		PassiveEvidenceID: passiveEvidenceID,
		Activity:          dastcheck.ClassifyActiveActivity(outcome.Requests, outcome.InsertionPoints, outcome.Accounting)}
	if !outcome.Incomplete {
		// A reason explains an early stop; a complete outcome has none to keep.
		result.Reason = ""
	}
	if outcome.Accounting != nil {
		accounting := *outcome.Accounting
		result.Accounting = &accounting
	}
	proofs := outcome.Proofs
	if len(proofs) > ports.MaxDASTActiveFindings {
		result.Rejected += len(proofs) - ports.MaxDASTActiveFindings
		proofs = proofs[:ports.MaxDASTActiveFindings]
	}
	for _, proof := range proofs {
		check, known := dastcheck.ActiveCheck(proof.CheckID)
		if !known || !sameOrigin(target, proof.Endpoint) || !evidenceClean(proof) || !wellFormed(proof) {
			result.Rejected++
			continue
		}
		payload, err := json.Marshal(proof)
		if err != nil {
			return ActiveScanResult{}, fmt.Errorf("marshal active DAST proof: %w", err)
		}
		sealed, err := s.evidence.Seal(ctx, engagementID, evidenceKindActiveProof, payload, scanProposerIdentity)
		if err != nil {
			return ActiveScanResult{}, fmt.Errorf("seal active DAST proof: %w", err)
		}
		claim := judgment.DASTClaim{
			CWE: check.CWE, Location: fmt.Sprintf("%s %s [%s:%s]", proof.Method, proof.Endpoint, proof.Location, proof.Parameter), Rule: proof.CheckID,
			Source: scanClaimSource, Fingerprint: dastcheck.ActiveFingerprint(proof.CheckID, proof.Method, proof.Endpoint, proof.Location, proof.Parameter),
			ProofEvidenceID: sealed.ID.String(),
		}
		proposed, err := s.judgments.Propose(ctx, scanProposerIdentity, engagementID, judgment.CapDAST, judgment.SubjectEngagement, engagementID, claim)
		if err != nil {
			return ActiveScanResult{}, fmt.Errorf("propose active DAST judgment: %w", err)
		}
		finding := ActiveFinding{CheckID: proof.CheckID, Endpoint: proof.Endpoint, Parameter: proof.Parameter, JudgmentID: proposed.ID, ProofEvidenceID: sealed.ID}
		// The verifier reads the sealed record, never the helper's in-memory proof.
		reloaded, found, err := s.evidence.LookupSealedByID(ctx, engagementID, sealed.ID)
		if err != nil {
			return ActiveScanResult{}, fmt.Errorf("load sealed active DAST proof: %w", err)
		}
		if !found {
			return ActiveScanResult{}, fmt.Errorf("%w: sealed active DAST proof %s", shared.ErrNotFound, sealed.ID)
		}
		var sealedProof ports.DASTActiveProof
		if err := json.Unmarshal(reloaded.Content, &sealedProof); err != nil {
			return ActiveScanResult{}, fmt.Errorf("decode sealed active DAST proof: %w", err)
		}
		if err := s.activeVerifier.VerifyActiveProof(sealedProof); err != nil {
			finding.VerifyError = err.Error()
		} else {
			if _, err := s.verifier.Apply(ctx, engagementID, dastverifier.Result{
				JudgmentID: proposed.ID, Verifier: scanVerifierIdentity, Score: verdict.EvidenceThreshold,
				ProofClass: dastverifier.ProofClassRuntimeConfirmed,
				Rationale:  "active proof re-evaluated from sealed evidence " + sealed.ID.String(), ExpectedVersion: proposed.Version,
			}); err != nil {
				return ActiveScanResult{}, fmt.Errorf("apply active DAST verifier judgment: %w", err)
			}
			finding.Confirmed = true
		}
		result.Findings = append(result.Findings, finding)
		result.Proofs = append(result.Proofs, sealedProof)
	}
	sealedResult := result
	if result.Incomplete {
		sealedResult.Reason = activePresentationReason(result.Reason)
	}
	summary, err := json.Marshal(sealedResult)
	if err != nil {
		return ActiveScanResult{}, fmt.Errorf("marshal active DAST result: %w", err)
	}
	if _, err := s.evidence.Seal(ctx, engagementID, evidenceKindActiveSet, summary, decidedBy); err != nil {
		return ActiveScanResult{}, fmt.Errorf("seal active DAST result: %w", err)
	}
	return result, nil
}

// evidenceClean refuses a proof whose excerpts or Location still carry URL credentials. The
// helper already redacted them; this is the second check before anything is sealed.
func evidenceClean(proof ports.DASTActiveProof) bool {
	for _, ex := range proof.Exchanges {
		for _, text := range []string{ex.Excerpt, ex.Location, ex.URL, ex.Body} {
			if redact.URLCreds(text) != text {
				return false
			}
		}
	}
	return true
}

// wellFormed refuses target-controlled names that cannot be a parameter or an endpoint, before
// they reach a judgment claim or a report.
func wellFormed(proof ports.DASTActiveProof) bool {
	u, err := url.Parse(proof.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || len(proof.Endpoint) > 2048 {
		return false
	}
	if proof.Parameter == "" || len(proof.Parameter) > 256 || strings.IndexFunc(proof.Parameter, unicode.IsControl) >= 0 {
		return false
	}
	return (proof.Method == "GET" && proof.Location == "query") || (proof.Method == "POST" && proof.Location == "form")
}

func sameOrigin(target, endpoint string) bool {
	a, errA := url.Parse(target)
	b, errB := url.Parse(endpoint)
	return errA == nil && errB == nil && b.User == nil && origin(a) == origin(b)
}

// origin canonicalizes scheme, host, and the default port, as the helper does.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + port
}
