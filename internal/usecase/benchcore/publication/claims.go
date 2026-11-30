package publication

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// Claim is one sentence a publication may state about a comparison. Claimed is true only for a
// difference the core decided superior, noninferior or equivalent in a verified, complete comparison
// under a preregistered plan; every other case yields one unclaimed statement that says why there is no
// comparative claim. Text names engines by their neutral labels.
type Claim struct {
	Claimed     bool     `json:"claimed"`
	UnitKind    string   `json:"unit_kind,omitempty"`
	Endpoint    string   `json:"endpoint,omitempty"`
	Decision    string   `json:"decision,omitempty"`
	Participant string   `json:"participant,omitempty"`
	Reference   string   `json:"reference,omitempty"`
	Favors      string   `json:"favors,omitempty"`
	Difference  *float64 `json:"difference,omitempty"`
	Lower       *float64 `json:"lower,omitempty"`
	Upper       *float64 `json:"upper,omitempty"`
	Text        string   `json:"text"`
}

// NoMarketClaim is the publication's statement on market readiness. No manifest field defines a
// market-readiness criterion, so the core derives none and states none.
const NoMarketClaim = "No market-readiness claim: the manifest publishes no market-readiness criterion, and the core derives none from accuracy or comparison results."

var claimDecisions = map[string]bool{
	benchcore.DecisionSuperior:    true,
	benchcore.DecisionNoninferior: true,
	benchcore.DecisionEquivalent:  true,
}

// Claims is the claims guard. A comparative claim is stated only when the comparison was reproduced by
// the core from its reports (verified), is complete, carries the profile's preregistered plan, and the
// difference carries a claim decision with its interval. Otherwise it returns a single statement with
// no claim and the reason.
func Claims(c benchcore.Comparison, verified bool, names Names) []Claim {
	label := func(participant string) string {
		if c.Mode == benchcore.ModeRegression {
			return participant // baseline and candidate name roles, not engines
		}
		return names.Label(participant)
	}
	none := func(reason string) []Claim {
		return []Claim{{Text: names.Neutralize("No comparative claim: " + reason + ".")}}
	}
	switch {
	case !verified:
		return none("the core could not reproduce the comparison from its reports")
	case c.Status != benchcore.ComparisonComplete:
		return none("the comparison is " + c.Status + " (" + strings.Join(c.Reasons, "; ") + ")")
	case c.Plan == nil:
		return none("the profile preregisters no comparison plan, so every difference is descriptive")
	}
	var out []Claim
	undecided := map[string]int{}
	for _, d := range c.Differences {
		if !claimDecisions[d.Decision] || d.Lower == nil || d.Upper == nil || d.Difference == nil {
			undecided[d.Decision]++
			continue
		}
		if d.Decision != benchcore.DecisionEquivalent && d.Favors != d.Participant && d.Favors != d.Reference {
			undecided["unattributed "+d.Decision]++
			continue
		}
		cl := Claim{Claimed: true, UnitKind: d.UnitKind, Endpoint: d.Endpoint, Decision: d.Decision,
			Participant: label(d.Participant), Reference: label(d.Reference), Difference: d.Difference, Lower: d.Lower, Upper: d.Upper}
		if d.Favors != "" {
			cl.Favors = label(d.Favors)
		}
		other := cl.Reference
		if cl.Favors == cl.Reference {
			other = cl.Participant
		}
		subject := fmt.Sprintf("%s end-to-end %s on profile %s", d.UnitKind, d.Endpoint, c.ProfileID)
		switch d.Decision {
		case benchcore.DecisionSuperior:
			cl.Text = fmt.Sprintf("%s is superior to %s on %s, beyond the superiority margin %s.", cl.Favors, other, subject, plain(c.Plan.SuperiorityMargin))
		case benchcore.DecisionNoninferior:
			cl.Text = fmt.Sprintf("%s is noninferior to %s on %s, within the noninferiority margin %s.", cl.Favors, other, subject, plain(c.Plan.NoninferiorityMargin))
		case benchcore.DecisionEquivalent:
			cl.Text = fmt.Sprintf("%s and %s are equivalent on %s, within the noninferiority margin %s on both sides.", cl.Participant, cl.Reference, subject, plain(c.Plan.NoninferiorityMargin))
		}
		cl.Text += fmt.Sprintf(" Difference (%s minus %s) %s, interval [%s, %s], paired cluster bootstrap over %d subjects, %d resamples, seed %d, per-test confidence %s (family-wise %s, %s over %d tests).",
			cl.Participant, cl.Reference, fixed(*d.Difference), fixed(*d.Lower), fixed(*d.Upper), d.Clusters, c.Method.Resamples, c.Method.Seed,
			strconv.FormatFloat(c.Method.PerTestConfidence, 'f', 6, 64), plain(c.Plan.Confidence), c.Plan.Multiplicity, c.Method.Tests)
		cl.Text = names.Neutralize(cl.Text)
		out = append(out, cl)
	}
	if len(out) == 0 {
		var parts []string
		for _, k := range sortedKeys(undecided) {
			parts = append(parts, strconv.Itoa(undecided[k])+" "+k)
		}
		if len(parts) == 0 {
			return none("the comparison has no difference")
		}
		return none("no difference cleared its preregistered margin with a passing favored side (" + strings.Join(parts, ", ") + ")")
	}
	return out
}

func plain(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
func fixed(v float64) string { return strconv.FormatFloat(v, 'f', 6, 64) }

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type decodedComparison struct {
	path       string
	comparison benchcore.Comparison
}

// verifyComparison recomputes a supplied comparison with Compare from the reports it names and the
// profile's frozen truth, and accepts it only when the recomputed document is byte-identical. Every
// multi-engine participant and every regression candidate must be its engine's closure run; only a
// regression baseline may be a further run. A hand-made or edited comparison, one whose reports are not
// supplied, or one over a run other than the closure run is never verified and supports no claim.
func verifyComparison(m benchcore.ClosureManifest, ref benchcore.ManifestRef, c benchcore.Comparison, truths map[string]benchcore.TruthSet,
	pool map[string]benchcore.Report, closureRun map[[2]string]string, names Names) (ComparisonStatus, benchcore.Comparison, bool) {
	s := ComparisonStatus{ID: c.ID, Mode: c.Mode, ProfileID: c.ProfileID, Status: c.Status, Reasons: []string{}}
	fail := func(reason string) (ComparisonStatus, benchcore.Comparison, bool) {
		s.Reasons = append(s.Reasons, reason)
		s.Claims = Claims(c, false, names)
		return s, benchcore.Comparison{}, false
	}
	if c.Manifest != ref {
		return fail("it is bound to manifest " + c.Manifest.ID + " revision " + strconv.Itoa(c.Manifest.Revision) + " at " + c.Manifest.Digest)
	}
	truth, ok := truths[c.ProfileID]
	if !ok {
		return fail("no truth set for profile " + c.ProfileID + " was supplied")
	}
	req := benchcore.ComparisonRequest{Mode: c.Mode, ProfileID: c.ProfileID, Truth: truth}
	for _, p := range c.Participants {
		var r *benchcore.Report
		if p.ReportID != "" {
			found, ok := pool[p.ReportID]
			if !ok {
				return fail("report " + p.ReportID + " of participant " + p.Label + " was not supplied as a valid report")
			}
			r = &found
			// A multi-engine participant and a regression candidate must be the engine's closure run: a
			// further run supplied for a comparison could otherwise be chosen after its result is known.
			// Only a regression baseline may be another run.
			own := closureRun[[2]string{c.ProfileID, found.Scorecard.Engine.EngineID}]
			switch {
			case p.Label == benchcore.RoleBaseline && c.Mode == benchcore.ModeRegression:
				if own == found.ID {
					return fail("the regression baseline is the engine's closure run; the closure run is the candidate")
				}
			case own != found.ID:
				return fail("participant " + p.Label + " uses report " + found.ID + ", which is not its engine's closure run")
			}
		}
		switch c.Mode {
		case benchcore.ModeMultiEngine:
			req.Engines = append(req.Engines, p.Label)
			if r != nil {
				req.Reports = append(req.Reports, *r)
			}
		case benchcore.ModeRegression:
			switch p.Label {
			case benchcore.RoleBaseline:
				req.Baseline = r
			case benchcore.RoleCandidate:
				req.Candidate = r
			default:
				return fail("participant " + p.Label + " is not a regression role")
			}
		default:
			return fail("mode " + c.Mode + " is unknown")
		}
	}
	recomputed, err := benchcore.Compare(m, req)
	if err != nil {
		return fail(err.Error())
	}
	want, errW := benchmark.CanonicalJSON(recomputed)
	got, errG := benchmark.CanonicalJSON(c)
	if errW != nil || errG != nil || !bytes.Equal(want, got) {
		return fail("recomputing it from its reports gives comparison " + recomputed.ID + ", not the supplied document")
	}
	s.Verified = true
	s.Claims = Claims(recomputed, true, names)
	return s, recomputed, true
}
