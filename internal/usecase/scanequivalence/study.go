package scanequivalence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

// AssessmentSchemaVersion names the assessment document.
const AssessmentSchemaVersion = "synapse-scan-equivalence-assessment-v1"

// Input roles. A claim needs the original metadata input and at least one separate panel, so a change
// tuned to one input cannot earn credit from that input alone.
const (
	RoleOriginal = "original"
	RolePanel    = "panel"
)

// Pair statuses. Only an eligible pair enters the paired differences.
const (
	PairEligible      = "eligible"
	PairNotEquivalent = "not_equivalent"
	PairIncomplete    = "incomplete"
)

// Decisions. Claimed means every input showed equivalent output on every pair and met the frozen
// criterion. Anything else is unmeasured: the baseline stays the reference and the gain is not claimed.
const (
	DecisionClaimed    = "claimed"
	DecisionUnmeasured = "unmeasured"
)

// MetricWallSeconds is the only metric a criterion may be stated on; the other costs are reported but
// carry no claim.
const MetricWallSeconds = "wall_seconds"

// Criterion is the performance rule frozen before any result is read.
type Criterion struct {
	Metric string `json:"metric"`
	// MaxMedianRatio is the largest median of candidate over baseline wall time, per input, that counts
	// as faster. 0.9 means at least a 10% median reduction.
	MaxMedianRatio float64 `json:"max_median_ratio"`
	// MinPairs is the fewest eligible pairs each input needs.
	MinPairs int `json:"min_pairs"`
}

// Validate rejects a criterion that cannot support a claim.
func (c Criterion) Validate() error {
	if c.Metric != MetricWallSeconds {
		return fmt.Errorf("scanequivalence: criterion metric %q is not supported (want %s)", c.Metric, MetricWallSeconds)
	}
	if !(c.MaxMedianRatio > 0 && c.MaxMedianRatio < 1) {
		return fmt.Errorf("scanequivalence: criterion max_median_ratio %v must be above 0 and below 1", c.MaxMedianRatio)
	}
	if c.MinPairs < 3 {
		return fmt.Errorf("scanequivalence: criterion min_pairs %d must be at least 3", c.MinPairs)
	}
	return nil
}

// Digest identifies the criterion.
func (c Criterion) Digest() string {
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Observation is one measured run: its costs and the full result it printed.
type Observation struct {
	// Completed is false for a run that failed, timed out or was interrupted. It is kept, not dropped.
	Completed    bool     `json:"completed"`
	WallSeconds  float64  `json:"wall_seconds"`
	CPUSeconds   *float64 `json:"cpu_seconds,omitempty"`
	PeakRSSBytes *float64 `json:"peak_rss_bytes,omitempty"`
	// Output is the full `scan --json` result. Its length is the output bytes cost.
	Output json.RawMessage `json:"output"`
}

// Pair is one baseline run and one candidate run on the same input and configuration.
type Pair struct {
	Repetition int         `json:"repetition"`
	Baseline   Observation `json:"baseline"`
	Candidate  Observation `json:"candidate"`
}

// Input is one dependency input and its pairs.
type Input struct {
	ID    string `json:"id"`
	Role  string `json:"role"`
	Pairs []Pair `json:"pairs"`
}

// Study is the frozen comparison: the policy, the criterion and the paired runs.
type Study struct {
	Policy    Policy    `json:"policy"`
	Criterion Criterion `json:"criterion"`
	Inputs    []Input   `json:"inputs"`
}

// Cost is one side's measured costs on a pair.
type Cost struct {
	WallSeconds  float64  `json:"wall_seconds"`
	CPUSeconds   *float64 `json:"cpu_seconds,omitempty"`
	PeakRSSBytes *float64 `json:"peak_rss_bytes,omitempty"`
	OutputBytes  float64  `json:"output_bytes"`
}

// PairOutcome is what became of one pair. Both sides' full costs are kept whatever the status.
type PairOutcome struct {
	Repetition  int     `json:"repetition"`
	Status      string  `json:"status"`
	Reason      string  `json:"reason,omitempty"`
	Baseline    Cost    `json:"baseline"`
	Candidate   Cost    `json:"candidate"`
	Equivalence *Result `json:"equivalence,omitempty"`
	// WallRatio is candidate over baseline wall time; absent when the baseline took no measurable time.
	WallRatio *float64 `json:"wall_ratio,omitempty"`
}

// Spread is the median and range of one paired difference (candidate minus baseline) over eligible pairs.
type Spread struct {
	Metric string  `json:"metric"`
	N      int     `json:"n"`
	Median float64 `json:"median"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
}

// InputOutcome is the assessment of one input.
type InputOutcome struct {
	ID             string        `json:"id"`
	Role           string        `json:"role"`
	Pairs          []PairOutcome `json:"pairs"`
	Eligible       int           `json:"eligible"`
	NotEquivalent  int           `json:"not_equivalent"`
	Incomplete     int           `json:"incomplete"`
	MedianRatio    *float64      `json:"median_wall_ratio,omitempty"`
	Differences    []Spread      `json:"differences"`
	CriterionMet   bool          `json:"criterion_met"`
	CriterionNotes []string      `json:"criterion_notes,omitempty"`
}

// ReducedWork records a pair whose candidate did different work. It is an observation about the
// candidate, never evidence for a speedup.
type ReducedWork struct {
	Input       string       `json:"input"`
	Repetition  int          `json:"repetition"`
	WallRatio   *float64     `json:"wall_ratio,omitempty"`
	Differences []Difference `json:"differences"`
}

// Assessment is the decision on a study.
type Assessment struct {
	SchemaVersion   string         `json:"schema_version"`
	PolicyDigest    string         `json:"policy_digest"`
	CriterionDigest string         `json:"criterion_digest"`
	Criterion       Criterion      `json:"criterion"`
	Decision        string         `json:"decision"`
	Reasons         []string       `json:"reasons,omitempty"`
	Inputs          []InputOutcome `json:"inputs"`
	ReducedWork     []ReducedWork  `json:"reduced_work"`
}

// Assess applies the equivalence check to every pair and the criterion to every input.
//
// A pair is eligible only when both runs completed and their results are equivalent. A non-equivalent
// pair is listed under ReducedWork and invalidates its input's comparison. The decision is claimed only
// when there is an original input and a panel, and every input has at least MinPairs eligible pairs, no
// non-equivalent pair and a median wall ratio at or below MaxMedianRatio. Otherwise it is unmeasured.
//
// Cost is that of Compare for each pair plus O(P log P) per input for the medians.
func Assess(s Study) (Assessment, error) {
	if err := s.Policy.Validate(); err != nil {
		return Assessment{}, err
	}
	if err := s.Criterion.Validate(); err != nil {
		return Assessment{}, err
	}
	if len(s.Inputs) == 0 {
		return Assessment{}, errors.New("scanequivalence: a study needs at least one input")
	}
	out := Assessment{
		SchemaVersion:   AssessmentSchemaVersion,
		PolicyDigest:    s.Policy.Digest(),
		CriterionDigest: s.Criterion.Digest(),
		Criterion:       s.Criterion,
		Decision:        DecisionClaimed,
		Inputs:          []InputOutcome{},
		ReducedWork:     []ReducedWork{},
	}
	seen := map[string]struct{}{}
	roles := map[string]int{}
	// originalResults maps each original input's normalized baseline digest to the input, so a panel that
	// repeats an original input is not counted as a separate one.
	originalResults := map[string]string{}
	var panels []InputOutcome
	for _, in := range s.Inputs {
		if strings.TrimSpace(in.ID) == "" {
			return Assessment{}, errors.New("scanequivalence: every input needs an id")
		}
		if _, dup := seen[in.ID]; dup {
			return Assessment{}, fmt.Errorf("scanequivalence: input %q appears twice", in.ID)
		}
		seen[in.ID] = struct{}{}
		if in.Role != RoleOriginal && in.Role != RolePanel {
			return Assessment{}, fmt.Errorf("scanequivalence: input %q has role %q (want %s or %s)", in.ID, in.Role, RoleOriginal, RolePanel)
		}
		roles[in.Role]++
		outcome, reduced, err := assessInput(in, s.Policy, s.Criterion)
		if err != nil {
			return Assessment{}, err
		}
		out.Inputs = append(out.Inputs, outcome)
		out.ReducedWork = append(out.ReducedWork, reduced...)
		if in.Role == RolePanel {
			panels = append(panels, outcome)
		}
		for _, po := range outcome.Pairs {
			if po.Equivalence != nil && in.Role == RoleOriginal {
				originalResults[po.Equivalence.BaselineDigest] = in.ID
			}
		}
		if !outcome.CriterionMet {
			out.Reasons = append(out.Reasons, fmt.Sprintf("input %s: %s", in.ID, strings.Join(outcome.CriterionNotes, "; ")))
		}
	}
	if roles[RoleOriginal] == 0 {
		out.Reasons = append(out.Reasons, "no original metadata input was measured")
	}
	if roles[RolePanel] == 0 {
		out.Reasons = append(out.Reasons, "no separate panel was measured")
	}
	for _, panel := range panels {
		for _, po := range panel.Pairs {
			if po.Equivalence == nil {
				continue
			}
			if original, same := originalResults[po.Equivalence.BaselineDigest]; same {
				out.Reasons = append(out.Reasons, fmt.Sprintf("panel %s produced the same normalized result as original input %s, so it is not a separate panel", panel.ID, original))
				break
			}
		}
	}
	if len(out.Reasons) > 0 {
		out.Decision = DecisionUnmeasured
	}
	return out, nil
}

func assessInput(in Input, p Policy, c Criterion) (InputOutcome, []ReducedWork, error) {
	out := InputOutcome{ID: in.ID, Role: in.Role, Pairs: []PairOutcome{}, Differences: []Spread{}}
	var reduced []ReducedWork
	reps := map[int]struct{}{}
	var ratios []float64
	deltas := map[string][]float64{}
	for _, pair := range in.Pairs {
		if _, dup := reps[pair.Repetition]; dup {
			return InputOutcome{}, nil, fmt.Errorf("scanequivalence: input %s repeats repetition %d", in.ID, pair.Repetition)
		}
		reps[pair.Repetition] = struct{}{}
		po := PairOutcome{Repetition: pair.Repetition, Baseline: costOf(pair.Baseline), Candidate: costOf(pair.Candidate)}
		if pair.Baseline.WallSeconds > 0 && !math.IsInf(pair.Baseline.WallSeconds, 0) {
			r := pair.Candidate.WallSeconds / pair.Baseline.WallSeconds
			po.WallRatio = &r
		}
		switch {
		case !pair.Baseline.Completed || !pair.Candidate.Completed:
			po.Status = PairIncomplete
			po.Reason = incompleteReason(pair)
			out.Incomplete++
		case !measured(pair.Baseline.WallSeconds) || !measured(pair.Candidate.WallSeconds):
			// A completed run without a positive, finite wall time is a broken measurement, not a speedup.
			po.Status = PairIncomplete
			po.Reason = "a run reported no positive, finite wall time"
			out.Incomplete++
		default:
			res, err := Compare(pair.Baseline.Output, pair.Candidate.Output, p)
			if err != nil {
				po.Status = PairIncomplete
				po.Reason = err.Error()
				out.Incomplete++
				break
			}
			po.Equivalence = &res
			if !reportsEngineOutcomes(pair.Baseline.Output) {
				// A result with no engine outcomes shows no work was done, so it cannot carry a speedup.
				po.Status = PairIncomplete
				po.Reason = "the baseline result reports no engine outcomes"
				out.Incomplete++
				break
			}
			if !res.Equivalent {
				po.Status = PairNotEquivalent
				out.NotEquivalent++
				reduced = append(reduced, ReducedWork{Input: in.ID, Repetition: pair.Repetition, WallRatio: po.WallRatio, Differences: res.Differences})
				break
			}
			po.Status = PairEligible
			out.Eligible++
			if po.WallRatio != nil {
				ratios = append(ratios, *po.WallRatio)
			}
			addDelta(deltas, MetricWallSeconds, &po.Baseline.WallSeconds, &po.Candidate.WallSeconds)
			addDelta(deltas, "cpu_seconds", po.Baseline.CPUSeconds, po.Candidate.CPUSeconds)
			addDelta(deltas, "peak_rss_bytes", po.Baseline.PeakRSSBytes, po.Candidate.PeakRSSBytes)
			addDelta(deltas, "output_bytes", &po.Baseline.OutputBytes, &po.Candidate.OutputBytes)
		}
		out.Pairs = append(out.Pairs, po)
	}
	sort.Slice(out.Pairs, func(i, j int) bool { return out.Pairs[i].Repetition < out.Pairs[j].Repetition })
	for _, metric := range []string{MetricWallSeconds, "cpu_seconds", "peak_rss_bytes", "output_bytes"} {
		// A metric enters only when every eligible pair measured it, so its spread covers all of them.
		if values := deltas[metric]; len(values) > 0 && len(values) == out.Eligible {
			out.Differences = append(out.Differences, spreadOf(metric, values))
		}
	}
	if len(ratios) > 0 && len(ratios) == out.Eligible {
		m := median(ratios)
		out.MedianRatio = &m
	}
	out.CriterionMet = true
	if out.NotEquivalent > 0 {
		out.CriterionMet = false
		out.CriterionNotes = append(out.CriterionNotes, fmt.Sprintf("%d pair(s) produced different output, so the comparison is invalid", out.NotEquivalent))
	}
	if out.Eligible < c.MinPairs {
		out.CriterionMet = false
		out.CriterionNotes = append(out.CriterionNotes, fmt.Sprintf("%d eligible pair(s), %d required", out.Eligible, c.MinPairs))
	}
	switch {
	case out.MedianRatio == nil:
		out.CriterionMet = false
		out.CriterionNotes = append(out.CriterionNotes, "no median wall ratio could be computed")
	case *out.MedianRatio > c.MaxMedianRatio:
		out.CriterionMet = false
		out.CriterionNotes = append(out.CriterionNotes, fmt.Sprintf("median wall ratio %.4f is above %.4f", *out.MedianRatio, c.MaxMedianRatio))
	}
	return out, reduced, nil
}

func incompleteReason(p Pair) string {
	switch {
	case !p.Baseline.Completed && !p.Candidate.Completed:
		return "neither run completed"
	case !p.Baseline.Completed:
		return "the baseline run did not complete"
	default:
		return "the candidate run did not complete"
	}
}

// reportsEngineOutcomes is true when the result names at least one engine that reported an outcome.
func reportsEngineOutcomes(raw json.RawMessage) bool {
	var doc struct {
		EngineOutcomes []struct {
			Engine string `json:"engine"`
		} `json:"engine_outcomes"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	for _, o := range doc.EngineOutcomes {
		if strings.TrimSpace(o.Engine) != "" {
			return true
		}
	}
	return false
}

func measured(wall float64) bool { return wall > 0 && !math.IsInf(wall, 0) }

func costOf(o Observation) Cost {
	return Cost{WallSeconds: o.WallSeconds, CPUSeconds: o.CPUSeconds, PeakRSSBytes: o.PeakRSSBytes, OutputBytes: float64(len(o.Output))}
}

func addDelta(deltas map[string][]float64, metric string, baseline, candidate *float64) {
	if baseline == nil || candidate == nil {
		return
	}
	deltas[metric] = append(deltas[metric], *candidate-*baseline)
}

func spreadOf(metric string, values []float64) Spread {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	return Spread{Metric: metric, N: len(sorted), Median: median(sorted), Min: sorted[0], Max: sorted[len(sorted)-1]}
}

func median(values []float64) float64 {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}
