package judgment

import (
	"slices"
	"strings"
)

// Codes of a call that the scanner saw but could not tie to a function, because the source alone does not hold the
// compiler information. They are stored in claims, so a value never changes.
const (
	UnresolvedUnknownReceiver = "unknown_receiver_type"
	UnresolvedUsingNamespace  = "using_namespace_only"
	UnresolvedChainedMember   = "chained_member"
	UnresolvedUnqualifiedCall = "unqualified_call"
)

var unresolvedReasonText = map[string]string{
	UnresolvedUnknownReceiver: "the source calls a member of this name on a value of unknown type",
	UnresolvedUsingNamespace:  "the source calls this name without its namespace, after a using-directive",
	UnresolvedChainedMember:   "the source calls a member of this name through another member",
	UnresolvedUnqualifiedCall: "the source calls this name without naming its library",
}

// UnresolvedReasonText returns the fixed text of a reason code, or "" for an unknown one.
func UnresolvedReasonText(code string) string { return unresolvedReasonText[code] }

// UndecidedReachabilityText returns the sentence that a document prints for the reasons, or "" without any.
func UndecidedReachabilityText(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	texts := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		texts = append(texts, UnresolvedReasonText(reason))
	}
	return "Reachability: undecided (" + strings.Join(texts, "; ") + ")"
}

const unresolvedReferenceMarker = ":unresolved_reference:"

// UnresolvedReferenceLabel is the blind construct that records an unresolved reference of a language.
func UnresolvedReferenceLabel(language, reason string) string {
	return language + unresolvedReferenceMarker + reason
}

// Undecided returns the claim to record instead of an unproven negative. It supports no verdict and keeps only the
// unresolved references, if there are any.
func (c ReachabilityClaim) Undecided() ReachabilityClaim {
	out := ReachabilityClaim{Reachable: ReachUnknown, Tier: c.Tier}
	for _, label := range c.BlindConstructs {
		if reason, ok := strings.CutPrefix(label, "cpp"+unresolvedReferenceMarker); ok && UnresolvedReasonText(reason) != "" {
			out.BlindConstructs = append(out.BlindConstructs, label)
		}
	}
	return out
}

// UnresolvedReasons returns the sorted reason codes of an undecided claim, and nil for any other claim.
func (c ReachabilityClaim) UnresolvedReasons() []string {
	if c.Reachable != ReachUnknown {
		return nil
	}
	var out []string
	for _, label := range c.BlindConstructs {
		if reason, ok := strings.CutPrefix(label, "cpp"+unresolvedReferenceMarker); ok && UnresolvedReasonText(reason) != "" {
			out = append(out, reason)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// UnresolvedReachability returns, by finding, the reasons why its reachability could not be decided. A finding with
// a verdict from any analysis is left out. The latest publishable claim of each proposer counts, so one without a
// reason withdraws the earlier ones of the same proposer only.
func UnresolvedReachability(js []Judgment) map[string][]string {
	type key struct{ finding, proposer string }
	latest := map[key]Judgment{}
	for _, j := range js {
		if !j.Publishable() || j.Capability != CapReachability || j.SubjectKind != SubjectFinding {
			continue
		}
		if claim, ok := j.Claim.(ReachabilityClaim); !ok || claim.Reachable != ReachUnknown {
			continue
		}
		k := key{j.SubjectID.String(), j.ProposedBy}
		current, exists := latest[k]
		if !exists || j.Audit.CreatedAt.After(current.Audit.CreatedAt) || j.Audit.CreatedAt.Equal(current.Audit.CreatedAt) && j.ID > current.ID {
			latest[k] = j
		}
	}
	if len(latest) == 0 {
		return nil
	}
	winners := WinningReachabilityClaims(js)
	out := make(map[string][]string, len(latest))
	for k, j := range latest {
		if reasons := j.Claim.(ReachabilityClaim).UnresolvedReasons(); len(reasons) > 0 && !winners[k.finding].Decided() {
			reasons = append(reasons, out[k.finding]...)
			slices.Sort(reasons)
			out[k.finding] = slices.Compact(reasons)
		}
	}
	return out
}

// Decided reports whether the claim carries a verdict: reached, or soundly proven not reached.
func (c ReachabilityClaim) Decided() bool {
	tier, _ := ReachabilitySignalRank(c.Tier, c.Reachable, c.SuppressesFinding())
	return tier > 0
}
