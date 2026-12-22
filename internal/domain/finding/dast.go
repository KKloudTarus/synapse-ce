package finding

import (
	"fmt"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// DASTInput is the content for a finding promoted from a RUNTIME-verifier-confirmed judgment: a safe HTTP
// probe (governed by scope + sandbox egress + HITL approval upstream) confirmed the exploitability of an
// existing gated CapSAST hypothesis. It is filled DETERMINISTICALLY from the confirmed judgment (no LLM):
// the CWE, the location, and the taint rule, anchored to the source judgment id for dedup. It is the
// runtime twin of SASTInput — the SAME structured claim, but confirmed at runtime rather than by a static
// verifier, so it earns a distinct Kind (stronger, dynamically-proven evidence).
type DASTInput struct {
	JudgmentID  string          // confirmed judgment ID; legacy CapSAST runtime projections use this as the dedup anchor
	CWE         string          // the weakness, e.g. "CWE-89"
	Location    string          // where: URL path or deterministic check location
	Rule        string          // the check or taint rule that fired
	Source      string          // stable check source token for native CapDAST findings
	Fingerprint string          // stable check fingerprint for native CapDAST findings
	Severity    shared.Severity // optional; defaults to Unknown (re-triaged via the normal finding workflow)
}

// NewDAST builds a runtime-confirmed DAST finding (Kind=dast) from a judgment a DISTINCT runtime verifier
// confirmed via a safe probe. The title + description are TEMPLATED from the structured CWE/rule/location
// (never LLM prose). It is idempotent by the dast:ai:<judgmentID> dedup key — a re-confirm updates in place
// rather than duplicating; the key is distinct from the SAST projection's "sast:ai:<id>" so a claim confirmed
// statically (Kind=sast) and one confirmed at runtime (Kind=dast) never collide, and the runtime finding is
// its own row. Reachability is "reachable": unlike a static SAST hit, a runtime probe DEMONSTRATED the sink
// is reachable and exploitable. Severity defaults to Unknown so a human triages it through the standard
// workflow (a probe carries no CVSS). ProposedBy is deliberately LEFT EMPTY: the evidence gate already ran
// at the judgment layer (a distinct verifier sealed a verdict ≥ threshold), so this projection is publishable
// like a manual finding — setting it to the agent proposer would wrongly re-gate it stuck-at-score-0.
func NewDAST(id, engagementID shared.ID, in DASTInput, now time.Time) (Finding, error) {
	cwe := strings.TrimSpace(in.CWE)
	loc := strings.TrimSpace(in.Location)
	rule := strings.TrimSpace(in.Rule)
	anchor := strings.TrimSpace(in.JudgmentID)
	source := strings.TrimSpace(in.Source)
	fingerprint := strings.TrimSpace(in.Fingerprint)
	if cwe == "" || loc == "" || rule == "" {
		return Finding{}, fmt.Errorf("%w: dast finding needs a CWE, location, and rule", shared.ErrValidation)
	}
	if (source == "") != (fingerprint == "") {
		return Finding{}, fmt.Errorf("%w: dast finding source and fingerprint must be supplied together", shared.ErrValidation)
	}
	if source == "" && anchor == "" {
		return Finding{}, fmt.Errorf("%w: dast finding needs a source judgment id or a source and fingerprint", shared.ErrValidation)
	}
	sev := in.Severity
	if sev == "" {
		sev = shared.SeverityUnknown
	}
	if !sev.Valid() {
		return Finding{}, fmt.Errorf("%w: unknown severity %q", shared.ErrValidation, sev)
	}
	return Finding{
		ID:           id,
		EngagementID: engagementID,
		Title:        dastConfirmedTitle + rule + " (" + cwe + ") at " + loc,
		Description:  "A safe runtime probe (scope- and egress-governed, HITL-approved) confirmed a " + cwe + " is exploitable at runtime. Promoted from a runtime-verifier-confirmed judgment (rule " + rule + ").",
		Severity:     sev,
		CWE:          cwe,
		Sources:      []string{"synapse-dast"},
		Class:        ClassFirstParty, // a runtime issue in the project's OWN application
		Scope:        "unknown",
		Reachability: "reachable", // a runtime probe DEMONSTRATED reachability/exploitability (stronger than a static hit)
		Priority:     priorityForSeverity(sev),
		Status:       StatusOpen,
		Kind:         KindDAST,
		DedupKey:     DASTDedupKey(anchor, source, fingerprint),
		// ProposedBy LEFT EMPTY (the judgment-layer gate already ran) – see the doc above.
		Version:      1,
		PagerEpisode: 1,
		Audit:        shared.Audit{CreatedAt: now, UpdatedAt: now},
	}, nil
}

const (
	dastConfirmedTitle = "Runtime-confirmed: "
	dastProbeKeyPrefix = "dast:ai:"
)

// DASTDedupKey is the identity of a finding built by NewDAST: the check fingerprint for a scan proof,
// otherwise the judgment that a runtime probe confirmed.
func DASTDedupKey(judgmentID, source, fingerprint string) string {
	if source != "" {
		return "dast:" + source + ":" + fingerprint
	}
	return dastProbeKeyPrefix + judgmentID
}

// FromDASTScan reports whether the finding was created from a DAST scan proof.
func (f Finding) FromDASTScan() bool {
	return f.Kind == KindDAST && !strings.HasPrefix(f.DedupKey, dastProbeKeyPrefix)
}

// WithInvalidProof returns a copy that says the stored proof does not support the finding. The result is
// for presentation and must not be stored.
func (f Finding) WithInvalidProof() Finding {
	return f.withoutConfirmation("Proof not valid: ", "but the evidence does not support that. The stored proof contradicts itself or the claim it was used for.")
}

// WithUncheckedProof returns a copy that says the confirmation could not be checked, which is not the
// same as a proof that failed. The result is for presentation and must not be stored.
func (f Finding) WithUncheckedProof(explanation string) Finding {
	return f.withoutConfirmation("Proof not available: ", "but that could not be checked. "+explanation)
}

func (f Finding) withoutConfirmation(label, explanation string) Finding {
	f.Title = label + strings.TrimPrefix(f.Title, dastConfirmedTitle)
	f.Description = "An earlier scan recorded this " + f.CWE + " as confirmed at runtime, " + explanation +
		" Scan the target again before relying on this finding."
	f.Reachability = "unknown"
	return f
}
