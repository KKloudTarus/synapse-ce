package benchcore

import (
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strconv"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// ComparisonSchemaVersion names the comparison document.
const ComparisonSchemaVersion = "synapse-benchmark-comparison-v1"

// Comparison modes. Multi-engine compares different enrolled engines on the same input; regression
// compares two runs of one enrolled engine, such as a previous and a current version.
const (
	ModeMultiEngine = "multi-engine"
	ModeRegression  = "regression"
)

// Regression roles. The difference is candidate minus baseline.
const (
	RoleBaseline  = "baseline"
	RoleCandidate = "candidate"
)

// Participant statuses. Only an included participant enters a difference; every other one stays listed
// and makes the comparison incomplete.
const (
	ParticipantIncluded = "included"
	ParticipantMissing  = "missing"
	ParticipantRejected = "rejected"
	ParticipantInvalid  = "invalid"
)

// Comparison statuses.
const (
	ComparisonComplete     = "complete"
	ComparisonIncomplete   = "incomplete"
	ComparisonIncomparable = "incomparable"
)

// Decisions on one difference. Superior, noninferior and equivalent are claims, and the difference's
// Favors names the side a superior or noninferior claim is about; the other decisions say why no claim
// is made. The rules are symmetric, so which side is the participant and which the reference never
// changes a claim.
const (
	DecisionSuperior        = "superior"
	DecisionNoninferior     = "noninferior"
	DecisionEquivalent      = "equivalent"
	DecisionInconclusive    = "inconclusive"
	DecisionDescriptiveOnly = "descriptive_only"
	DecisionWithheld        = "withheld"
)

// MinimumTailResamples is the fewest resamples each tail of a percentile interval must cut. Below it
// the bound rests on a handful of extreme resamples and the comparison is inconclusive.
const MinimumTailResamples = 10

// ComparisonRequest names the participants a caller asked for. A requested participant without a report
// is retained as missing, never dropped.
type ComparisonRequest struct {
	Mode      string
	ProfileID string
	// Engines are the requested engine ids in multi-engine mode; Reports are matched to them by the
	// engine their scorecard names.
	Engines []string
	Reports []Report
	// Truth is the profile's frozen truth set. Compare checks it against the profile's truth digest and
	// holds every report's support and subject cells to it.
	Truth TruthSet
	// Baseline and Candidate are the two runs of one engine in regression mode; nil means missing.
	Baseline  *Report
	Candidate *Report
}

// ComparisonParticipant is one requested participant and what became of it.
type ComparisonParticipant struct {
	Label                string          `json:"label"`
	Status               string          `json:"status"`
	Reasons              []string        `json:"reasons,omitempty"`
	ReportID             string          `json:"report_id,omitempty"`
	ScorecardID          string          `json:"scorecard_id,omitempty"`
	Engine               *EngineIdentity `json:"engine,omitempty"`
	Track                string          `json:"track,omitempty"`
	ImplementationCommit string          `json:"implementation_commit,omitempty"`
	Validity             string          `json:"validity,omitempty"`
	Grade                string          `json:"grade,omitempty"`
	// Performance is the report's performance status and PerformanceGrade its grade when measured.
	Performance      string `json:"performance,omitempty"`
	PerformanceGrade string `json:"performance_grade,omitempty"`
}

// ResamplingMethod records how intervals were computed, with everything needed to reproduce them.
type ResamplingMethod struct {
	Name              string  `json:"name"`
	Cluster           string  `json:"cluster"`
	Generator         string  `json:"generator"`
	Seed              uint64  `json:"seed"`
	Resamples         int     `json:"resamples"`
	Tests             int     `json:"tests"`
	PerTestConfidence float64 `json:"per_test_confidence"`
}

// Difference is one endpoint on one unit kind for one pair: participant minus reference, both end to end.
type Difference struct {
	UnitKind           string   `json:"unit_kind"`
	Endpoint           string   `json:"endpoint"`
	Participant        string   `json:"participant"`
	Reference          string   `json:"reference"`
	Clusters           int      `json:"clusters"`
	ParticipantValue   *float64 `json:"participant_value"`
	ReferenceValue     *float64 `json:"reference_value"`
	Difference         *float64 `json:"difference"`
	Lower              *float64 `json:"lower,omitempty"`
	Upper              *float64 `json:"upper,omitempty"`
	UndefinedResamples int      `json:"undefined_resamples"`
	Decision           string   `json:"decision"`
	Favors             string   `json:"favors,omitempty"`
	Reasons            []string `json:"reasons,omitempty"`
}

// Comparison is the result of an optional comparison. It consumes standalone reports that are each valid
// on their own and never changes them; it names no overall winner, only per-difference decisions.
type Comparison struct {
	SchemaVersion string                  `json:"schema_version"`
	ID            string                  `json:"id"`
	Mode          string                  `json:"mode"`
	Manifest      ManifestRef             `json:"manifest"`
	ProfileID     string                  `json:"profile_id"`
	TruthDigest   string                  `json:"truth_digest"`
	CorpusDigest  string                  `json:"corpus_digest"`
	Plan          *ComparisonPlan         `json:"plan"`
	Method        ResamplingMethod        `json:"method"`
	Status        string                  `json:"status"`
	Reasons       []string                `json:"reasons,omitempty"`
	Participants  []ComparisonParticipant `json:"participants"`
	Differences   []Difference            `json:"differences"`
	Limitations   []string                `json:"limitations"`
}

// ErrInvalidComparison is wrapped by every comparison request failure. A missing or failed participant
// is not one: it is a result.
var ErrInvalidComparison = errors.New("invalid comparison request")

// Compare runs an optional comparison over standalone reports bound to one manifest and profile.
//
// Every included report is validated against the manifest, so all of them share the manifest, corpus,
// truth, scorer and matching policy digests, and against the frozen truth set, so each one's support and
// per-subject units are the truth's. A requested participant with no report is missing; one whose
// report does not validate is rejected; one whose measurement is invalid is invalid. Any of them makes
// the comparison incomplete, and an incomplete comparison makes no claim. Multi-engine participants must
// share one track.
//
// Each difference is participant minus reference on one unit kind's end-to-end recall or precision.
// Its interval is a paired percentile bootstrap over subjects as clusters: every resample draws subjects
// with replacement, and both sides of every difference are summed over the same draws, so the pairing
// and the within-subject correlation are both kept. The family-wise confidence is split over every test
// the request could make (Bonferroni). A claim needs a complete comparison, a preregistered plan, truth
// support at the profile minimum, enough clusters, enough resamples in each tail, no undefined
// resample, an interval that clears the margin, and a favored side that passes the absolute criteria.
//
// Its cost is O(T * B * S) for T tests, B resamples and S subjects.
func Compare(m ClosureManifest, req ComparisonRequest) (Comparison, error) {
	if err := m.Validate(); err != nil {
		return Comparison{}, err
	}
	profile, ok := m.Profile(req.ProfileID)
	if !ok {
		return Comparison{}, fmt.Errorf("%w: profile %q is not in the manifest", ErrInvalidComparison, req.ProfileID)
	}
	digest, err := DigestManifest(m)
	if err != nil {
		return Comparison{}, err
	}
	labels, reports, err := requestedParticipants(profile, req)
	if err != nil {
		return Comparison{}, err
	}
	truthDigest, err := DigestTruth(req.Truth)
	if err != nil || truthDigest != profile.Truth.Digest {
		return Comparison{}, fmt.Errorf("%w: the truth set is not the one profile %s froze (%s)", ErrInvalidComparison, profile.ID, profile.Truth.Digest)
	}
	layout := layoutOf(profile, req.Truth)
	out := Comparison{
		SchemaVersion: ComparisonSchemaVersion,
		Mode:          req.Mode,
		Manifest:      ManifestRef{ID: m.ManifestID, Revision: m.Revision, Digest: digest},
		ProfileID:     profile.ID,
		TruthDigest:   profile.Truth.Digest,
		CorpusDigest:  profile.Corpus.Digest,
		Plan:          profile.canonical().Comparison,
		Status:        ComparisonComplete,
		Differences:   []Difference{},
	}
	// Every reason is kept. A participant that is not included makes the comparison incomplete, which
	// takes precedence over participants that are present but cannot be compared.
	included := map[string]Report{}
	incomplete, incomparable := false, false
	for _, label := range labels {
		p := participant(m, profile, layout, label, reports[label])
		if p.Status == ParticipantIncluded {
			included[label] = *reports[label]
		} else {
			incomplete = true
			out.Reasons = append(out.Reasons, "participant "+label+" is "+p.Status)
		}
		out.Participants = append(out.Participants, p)
	}
	if req.Mode == ModeRegression && reports[RoleBaseline] != nil && reports[RoleCandidate] != nil {
		base, cand := reports[RoleBaseline].Scorecard, reports[RoleCandidate].Scorecard
		b, c := base.Engine, cand.Engine
		if b.EngineID != c.EngineID || b.AdapterID != c.AdapterID || b.ScoredComponent.ID != c.ScoredComponent.ID {
			incomparable = true
			out.Reasons = append(out.Reasons, "a regression compares one enrolled engine with itself; baseline is "+b.EngineID+" and candidate is "+c.EngineID)
		}
		if base.ID == cand.ID || base.ObservationDigest == cand.ObservationDigest {
			incomparable = true
			out.Reasons = append(out.Reasons, "baseline and candidate are the same observations; a regression needs two runs")
		}
	}
	tracks := map[string]bool{}
	for _, label := range labels {
		if r := reports[label]; r != nil {
			tracks[r.Track] = true
		}
	}
	if len(tracks) > 1 {
		incomparable = true
		out.Reasons = append(out.Reasons, "participants are measured on different tracks: "+joinSorted(tracks))
	}
	measured, operational := operationalComparability(labels, reports)
	if len(operational) > 0 {
		incomparable = true
		out.Reasons = append(out.Reasons, operational...)
	}
	switch {
	case incomplete:
		out.Status = ComparisonIncomplete
	case incomparable:
		out.Status = ComparisonIncomparable
	}
	subjects := layout.subjects

	endpoints := []string{EndpointRecall, EndpointPrecision}
	if out.Plan != nil {
		endpoints = out.Plan.Endpoints
	}
	kinds := sortedStrings(profile.UnitKinds)
	var pairs [][2]string // participant, reference
	if req.Mode == ModeRegression {
		pairs = [][2]string{{RoleCandidate, RoleBaseline}}
	} else {
		for i := range labels {
			for j := i + 1; j < len(labels); j++ {
				pairs = append(pairs, [2]string{labels[i], labels[j]})
			}
		}
	}
	tests := len(pairs) * len(kinds) * len(endpoints)
	out.Method = ResamplingMethod{Name: "paired cluster percentile bootstrap", Cluster: "subject", Generator: "splitmix64", Tests: tests}
	if out.Plan != nil {
		out.Method.Seed = out.Plan.Seed
		out.Method.Resamples = out.Plan.Resamples
		out.Method.PerTestConfidence = 1 - (1-out.Plan.Confidence)/float64(tests)
	}
	for _, pair := range pairs {
		a, aok := included[pair[0]]
		b, bok := included[pair[1]]
		if !aok || !bok {
			continue // the participant list records why; there is nothing to difference
		}
		for _, kind := range kinds {
			for _, endpoint := range endpoints {
				out.Differences = append(out.Differences, difference(out, req.Mode, pair, a, b, subjects, kind, endpoint))
			}
		}
	}
	sort.Slice(out.Differences, func(i, j int) bool {
		x, y := out.Differences[i], out.Differences[j]
		if x.Participant != y.Participant {
			return x.Participant < y.Participant
		}
		if x.Reference != y.Reference {
			return x.Reference < y.Reference
		}
		if x.UnitKind != y.UnitKind {
			return x.UnitKind < y.UnitKind
		}
		return x.Endpoint < y.Endpoint
	})
	sort.Strings(out.Reasons)
	out.Limitations = []string{
		"subjects are the resampling clusters; units that share a repository, package family or template across subjects are treated as independent",
		operationalLimitation(measured),
		"a claim on one difference says nothing about the other kinds or endpoints, and no overall winner is named",
	}
	id, err := digestComparison(out)
	if err != nil {
		return Comparison{}, err
	}
	out.ID = id
	return out, nil
}

// operationalComparability checks that the supplied reports were measured under one protocol and budget
// on one runner class. When no report carries a measurement set there is nothing to check; when some do,
// a report without one cannot be shown comparable and makes the comparison incomparable. It returns
// whether any report was measured and every reason the reports are not comparable.
func operationalComparability(labels []string, reports map[string]*Report) (bool, []string) {
	measured := false
	for _, label := range labels {
		if r := reports[label]; r != nil && r.Performance.Status == PerformanceMeasured {
			measured = true
		}
	}
	if !measured {
		return false, nil
	}
	var reasons []string
	runners, budgets := map[string]bool{}, map[string]bool{}
	for _, label := range labels {
		r := reports[label]
		if r == nil {
			continue // missing, which already makes the comparison incomplete
		}
		if r.Performance.Status != PerformanceMeasured || r.Performance.Runner == nil {
			reasons = append(reasons, "participant "+label+" carries no measurement set, so its runner class and budget cannot be checked against the others")
			continue
		}
		runners[runnerClassKey(*r.Performance.Runner)] = true
		budgets[budgetKey(r.Performance)] = true
	}
	if len(runners) > 1 {
		reasons = append(reasons, "participants were measured on different runner classes: "+joinSorted(runners))
	}
	if len(budgets) > 1 {
		reasons = append(reasons, "participants were measured under different protocols or budgets: "+joinSorted(budgets))
	}
	return true, reasons
}

// runnerClassKey is the part of a runner identity two measurements must share to be compared. The tool
// digest is not part of it: a regression compares two tools on one runner class.
func runnerClassKey(r RunnerIdentity) string {
	return fmt.Sprintf("%q/%q/%d cores/%d bytes/%q/%q", r.HostClass, r.CPUModel, r.Cores, r.MemoryBytes, r.OS, r.Kernel)
}

// budgetKey names the protocol and the per-run budget a measurement was held to.
func budgetKey(p Performance) string {
	key := "protocol " + p.ProtocolDigest
	for _, b := range p.Budget {
		key += " " + b.Metric + "<=" + strconv.FormatInt(b.Ceiling, 10)
	}
	return key
}

func operationalLimitation(measured bool) string {
	if !measured {
		return "no participant carries a measurement set, so runner class and resource budget comparability is not checked"
	}
	return "runner class, protocol and budget comparability is checked; performance values are reported per participant and not differenced"
}

// requestedParticipants returns the requested labels in order and the report for each, nil when missing.
func requestedParticipants(profile Profile, req ComparisonRequest) ([]string, map[string]*Report, error) {
	reports := map[string]*Report{}
	switch req.Mode {
	case ModeRegression:
		if len(req.Engines) > 0 || len(req.Reports) > 0 {
			return nil, nil, fmt.Errorf("%w: a regression takes a baseline and a candidate, not an engine list", ErrInvalidComparison)
		}
		reports[RoleBaseline], reports[RoleCandidate] = req.Baseline, req.Candidate
		return []string{RoleBaseline, RoleCandidate}, reports, nil
	case ModeMultiEngine:
		if req.Baseline != nil || req.Candidate != nil {
			return nil, nil, fmt.Errorf("%w: a multi-engine comparison takes reports per engine, not a baseline and a candidate", ErrInvalidComparison)
		}
		labels := sortedStrings(req.Engines)
		if len(labels) < 2 {
			return nil, nil, fmt.Errorf("%w: a multi-engine comparison needs at least two requested engines", ErrInvalidComparison)
		}
		for i, label := range labels {
			if i > 0 && labels[i-1] == label {
				return nil, nil, fmt.Errorf("%w: engine %s is requested twice", ErrInvalidComparison, label)
			}
			if _, ok := profile.Enrollment(label); !ok {
				return nil, nil, fmt.Errorf("%w: engine %s is not enrolled in profile %s", ErrInvalidComparison, label, profile.ID)
			}
			reports[label] = nil
		}
		for i := range req.Reports {
			r := &req.Reports[i]
			label := r.Scorecard.Engine.EngineID
			existing, requested := reports[label]
			if !requested {
				return nil, nil, fmt.Errorf("%w: a report names engine %q, which was not requested", ErrInvalidComparison, label)
			}
			if existing != nil {
				return nil, nil, fmt.Errorf("%w: engine %s has more than one report; a comparison takes one run per participant", ErrInvalidComparison, label)
			}
			reports[label] = r
		}
		return labels, reports, nil
	default:
		return nil, nil, fmt.Errorf("%w: mode %q is not %s or %s", ErrInvalidComparison, req.Mode, ModeMultiEngine, ModeRegression)
	}
}

func participant(m ClosureManifest, profile Profile, layout truthLayout, label string, r *Report) ComparisonParticipant {
	p := ComparisonParticipant{Label: label}
	if r == nil {
		p.Status = ParticipantMissing
		p.Reasons = []string{"no report was supplied for a requested participant"}
		return p
	}
	engine := r.Scorecard.Engine
	p.ReportID, p.ScorecardID, p.Engine, p.Track = r.ID, r.Scorecard.ID, &engine, r.Track
	p.ImplementationCommit, p.Validity, p.Grade = r.Receipt.ImplementationCommit, r.Scorecard.Validity.Status, r.Scorecard.EngineGrade
	p.Performance, p.PerformanceGrade = r.Performance.Status, r.Performance.Grade
	if err := ValidateReport(m, *r); err != nil {
		p.Status = ParticipantRejected
		p.Reasons = append(p.Reasons, err.Error())
	}
	if r.Scorecard.ProfileID != profile.ID {
		p.Status = ParticipantRejected
		p.Reasons = append(p.Reasons, "report is for profile "+r.Scorecard.ProfileID+", not "+profile.ID)
	}
	if problems := layout.check(*r); len(problems) > 0 {
		p.Status = ParticipantRejected
		p.Reasons = append(p.Reasons, problems...)
	}
	if p.Status == "" && r.Scorecard.Validity.Status != "valid" {
		p.Status = ParticipantInvalid
		p.Reasons = append(p.Reasons, r.Scorecard.Validity.Reasons...)
	}
	if p.Status == "" {
		p.Status = ParticipantIncluded
	}
	return p
}

// clusterCounts are one participant's end-to-end counts of one kind per subject, in subject order.
func clusterCounts(r Report, kind string, subjects []string) []Counts {
	bySubject := map[string]Counts{}
	for _, s := range r.Subjects {
		for _, c := range s.Cells {
			if c.UnitKind == kind {
				bySubject[s.SubjectID] = c.EndToEnd
			}
		}
	}
	out := make([]Counts, len(subjects))
	for i, s := range subjects {
		out[i] = bySubject[s]
	}
	return out
}

// endpointParts returns the numerator and denominator an endpoint takes from a cell.
func endpointParts(endpoint string, c Counts) (int, int) {
	if endpoint == EndpointPrecision {
		return c.TruePositives, c.TruePositives + c.FalsePositives + c.UnmatchedFindings
	}
	return c.TruePositives, c.Positives
}

// truthLayout is what the frozen truth fixes for every report bound to it: each unit kind's labelled
// support, and each subject's units and positives per kind. Subjects are the ones carrying a unit.
type truthLayout struct {
	support  []KindSupport
	cells    map[[2]string][2]int // subject, kind -> units, positives
	subjects []string
}

func layoutOf(profile Profile, truth TruthSet) truthLayout {
	l := truthLayout{support: truthSupport(profile, truth), cells: map[[2]string][2]int{}}
	set := map[string]bool{}
	for _, u := range truth.Units {
		k := [2]string{u.SubjectID, u.UnitKind}
		v := l.cells[k]
		v[0]++
		if u.Label == LabelPositive {
			v[1]++
		}
		l.cells[k] = v
		set[u.SubjectID] = true
	}
	l.subjects = sortedStrings(keys(set))
	return l
}

// check returns why a report's support or subject cells disagree with the truth. A report whose subjects
// were renamed, split, merged or duplicated, or whose support was raised, cannot be paired with others.
func (l truthLayout) check(r Report) []string {
	var problems []string
	if !reflect.DeepEqual(r.Scorecard.TruthSupport, l.support) {
		problems = append(problems, "truth support differs from the frozen truth")
	}
	seen := map[string]bool{}
	cells := map[[2]string][2]int{}
	for _, s := range r.Subjects {
		if seen[s.SubjectID] {
			problems = append(problems, "subject "+s.SubjectID+" is listed twice")
		}
		seen[s.SubjectID] = true
		for _, c := range s.Cells {
			if c.EndToEnd.Denominator > 0 {
				cells[[2]string{s.SubjectID, c.UnitKind}] = [2]int{c.EndToEnd.Denominator, c.EndToEnd.Positives}
			}
		}
	}
	if !reflect.DeepEqual(cells, l.cells) {
		problems = append(problems, "subject cells do not place the frozen truth's units on their subjects")
	}
	return problems
}

func difference(cmp Comparison, mode string, pair [2]string, a, b Report, subjects []string, kind, endpoint string) Difference {
	d := Difference{UnitKind: kind, Endpoint: endpoint, Participant: pair[0], Reference: pair[1]}
	ca, cb := clusterCounts(a, kind, subjects), clusterCounts(b, kind, subjects)
	for i := range subjects {
		if ca[i].Denominator > 0 || cb[i].Denominator > 0 {
			d.Clusters++
		}
	}
	ratio := func(cells []Counts, weights []int) *float64 {
		num, den := 0, 0
		for i, c := range cells {
			n, k := endpointParts(endpoint, c)
			num += weights[i] * n
			den += weights[i] * k
		}
		if den == 0 {
			return nil
		}
		v := float64(num) / float64(den)
		return &v
	}
	ones := make([]int, len(subjects))
	for i := range ones {
		ones[i] = 1
	}
	pa, pb := ratio(ca, ones), ratio(cb, ones)
	if pa != nil {
		v := round6(*pa)
		d.ParticipantValue = &v
	}
	if pb != nil {
		v := round6(*pb)
		d.ReferenceValue = &v
	}
	if pa != nil && pb != nil {
		v := round6(*pa - *pb)
		d.Difference = &v
	}

	plan := cmp.Plan
	withhold := func(decision, reason string) Difference {
		d.Decision = decision
		d.Reasons = append(d.Reasons, reason)
		return d
	}
	switch {
	case cmp.Status != ComparisonComplete:
		return withhold(DecisionWithheld, "the comparison is "+cmp.Status)
	case plan == nil:
		return withhold(DecisionDescriptiveOnly, "the profile preregisters no comparison plan")
	case a.Scorecard.EngineGrade == GradeNoCriteria || b.Scorecard.EngineGrade == GradeNoCriteria:
		return withhold(DecisionDescriptiveOnly, "the profile publishes no absolute criteria")
	case a.Scorecard.EngineGrade == GradeDescriptive || b.Scorecard.EngineGrade == GradeDescriptive:
		return withhold(DecisionDescriptiveOnly, "truth support is below the profile minimum")
	case mode == ModeMultiEngine && a.Track == TrackUndeclared:
		return withhold(DecisionDescriptiveOnly, "the manifest declares no track, so the participants may be measured in different configurations")
	case d.Clusters < plan.MinimumClusters:
		return withhold(DecisionDescriptiveOnly, strconv.Itoa(d.Clusters)+" subject(s) carry this kind; the plan needs "+strconv.Itoa(plan.MinimumClusters))
	case d.Difference == nil:
		return withhold(DecisionInconclusive, "the endpoint is undefined on the full sample")
	}
	if tail := tailCut(plan.Resamples, cmp.Method.PerTestConfidence); tail < MinimumTailResamples {
		return withhold(DecisionInconclusive, strconv.Itoa(plan.Resamples)+" resamples leave "+strconv.Itoa(tail)+" in each tail at the adjusted confidence; "+strconv.Itoa(MinimumTailResamples)+" are needed")
	}

	// Every test replays the same resamples from the recorded seed over the same subjects, so the
	// pairing holds across tests.
	rng := splitMix64{state: plan.Seed}
	n := uint64(len(subjects))
	weights := make([]int, len(subjects))
	values := make([]float64, 0, plan.Resamples)
	for range plan.Resamples {
		clear(weights)
		for range subjects {
			weights[rng.below(n)]++
		}
		ra, rb := ratio(ca, weights), ratio(cb, weights)
		if ra == nil || rb == nil {
			d.UndefinedResamples++
			continue
		}
		values = append(values, *ra-*rb)
	}
	if d.UndefinedResamples > 0 {
		return withhold(DecisionInconclusive, strconv.Itoa(d.UndefinedResamples)+" resample(s) left the endpoint undefined")
	}
	sort.Float64s(values)
	lower, upper, ok := percentileBounds(values, cmp.Method.PerTestConfidence)
	if !ok {
		return withhold(DecisionInconclusive, "the resamples are too few for the adjusted confidence")
	}
	lower, upper = round6(lower), round6(upper)
	d.Lower, d.Upper = &lower, &upper

	// The rules are mirror images: superiority of either side, equivalence, then noninferiority of
	// either side. Margins have at most six decimals, so deciding on rounded bounds never loosens them.
	grades := map[string]string{pair[0]: a.Scorecard.EngineGrade, pair[1]: b.Scorecard.EngineGrade}
	var favored []string
	decision := DecisionInconclusive
	switch {
	case lower > plan.SuperiorityMargin:
		decision, favored = DecisionSuperior, []string{pair[0]}
	case upper < -plan.SuperiorityMargin:
		decision, favored = DecisionSuperior, []string{pair[1]}
	case lower > -plan.NoninferiorityMargin && upper < plan.NoninferiorityMargin:
		decision, favored = DecisionEquivalent, []string{pair[0], pair[1]}
	case lower > -plan.NoninferiorityMargin:
		decision, favored = DecisionNoninferior, []string{pair[0]}
	case upper < plan.NoninferiorityMargin:
		decision, favored = DecisionNoninferior, []string{pair[1]}
	}
	if decision == DecisionInconclusive {
		return withhold(DecisionInconclusive, "the interval does not clear the margin")
	}
	for _, side := range favored {
		if grades[side] != GradePass {
			return withhold(DecisionWithheld, "the interval supports a "+decision+" claim for "+side+", which grades "+grades[side]+" against the absolute criteria; a relative result does not substitute for them")
		}
	}
	d.Decision = decision
	if len(favored) == 1 {
		d.Favors = favored[0]
	}
	return d
}

// tailCut is how many resamples a two-sided percentile interval at confidence cuts from each tail.
func tailCut(resamples int, confidence float64) int {
	// The explicit conversion stops a platform from fusing the product and the sum into one rounding,
	// which would cut a different number of resamples than amd64 for some confidences.
	return int(math.Floor(float64((1-confidence)/2*float64(resamples)) + 1e-9))
}

func joinSorted(set map[string]bool) string {
	out := ""
	for i, k := range sortedStrings(keys(set)) {
		if i > 0 {
			out += ", "
		}
		out += k
	}
	return out
}

func keys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

func digestComparison(c Comparison) (string, error) {
	c.ID = ""
	encoded, err := benchmark.CanonicalJSON(c)
	if err != nil {
		return "", err
	}
	return benchmark.SHA256Digest(encoded), nil
}

// DecodeComparison strictly decodes a comparison document.
func DecodeComparison(r io.Reader) (Comparison, error) {
	var out Comparison
	if err := benchmark.StrictDecode(r, &out); err != nil {
		return Comparison{}, fmt.Errorf("%w: %v", ErrInvalidComparison, err)
	}
	return out, nil
}
