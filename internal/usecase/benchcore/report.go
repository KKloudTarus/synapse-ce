package benchcore

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// ReportSchemaVersion names the standalone evaluation report.
const ReportSchemaVersion = "synapse-benchmark-standalone-report-v1"

// TrackUndeclared is the track a report shows when the manifest enrolls the engine without one.
const TrackUndeclared = "undeclared"

// Coverage places every unit of a kind in one coverage state. Assessed units are the ones the engine
// judged (true and false positives and negatives); the others are kept apart by why they were not.
type Coverage struct {
	Units           int `json:"units"`
	Assessed        int `json:"assessed"`
	Unsupported     int `json:"unsupported"`
	Unknown         int `json:"unknown"`
	NotExecuted     int `json:"not_executed"`
	Incomplete      int `json:"incomplete"`
	ExecutionFailed int `json:"execution_failed"`
	// PositivesNotAssessed are labelled positives the engine never judged. End to end they are misses;
	// they are the units a reader of an assessed-only recall would not see.
	PositivesNotAssessed int `json:"positives_not_assessed"`
}

func coverage(c Counts) Coverage {
	return Coverage{
		Units:                c.Denominator,
		Assessed:             c.TruePositives + c.FalseNegatives + c.FalsePositives + c.TrueNegatives,
		Unsupported:          c.Unsupported,
		Unknown:              c.Unknown,
		NotExecuted:          c.Abstained,
		Incomplete:           c.Incomplete,
		ExecutionFailed:      c.ExecutionFailed,
		PositivesNotAssessed: c.Positives - c.TruePositives - c.FalseNegatives,
	}
}

// Metrics are one cell's counts with interval estimates. Recall is over every labelled positive in the
// cell; precision over everything the engine reported that the truth can judge.
type Metrics struct {
	Counts    Counts    `json:"counts"`
	Recall    *Estimate `json:"recall"`
	Precision *Estimate `json:"precision"`
	Coverage  Coverage  `json:"coverage"`
}

func metrics(c Counts) Metrics {
	return Metrics{
		Counts:    c,
		Recall:    wilson(c.TruePositives, c.Positives),
		Precision: wilson(c.TruePositives, c.TruePositives+c.FalsePositives+c.UnmatchedFindings),
		Coverage:  coverage(c),
	}
}

// KindReport is one unit kind measured end to end and assessed only, side by side.
type KindReport struct {
	UnitKind     string  `json:"unit_kind"`
	EndToEnd     Metrics `json:"end_to_end"`
	AssessedOnly Metrics `json:"assessed_only"`
}

// IntervalMethod names how the report's intervals were computed and what they assume.
type IntervalMethod struct {
	Method     string  `json:"method"`
	Confidence float64 `json:"confidence"`
	Assumption string  `json:"assumption"`
}

// Report is the standalone evaluation of one engine on one profile. It embeds the bound scorecard and
// the run-start receipt it came from, so it can be checked against the manifest without other files, and
// it never names or needs another engine. Evidence validity (the scorecard's validity, its control suites
// and digests) and the engine grade are separate sections: a valid report may carry a failing grade.
type Report struct {
	SchemaVersion string          `json:"schema_version"`
	ID            string          `json:"id"`
	Scorecard     Scorecard       `json:"scorecard"`
	Receipt       RunStartReceipt `json:"receipt"`
	Track         string          `json:"track"`
	Thresholds    Thresholds      `json:"thresholds"`
	Support       Support         `json:"minimum_truth_support"`
	Assessment    Assessment      `json:"assessment"`
	Kinds         []KindReport    `json:"kinds"`
	// Subjects are the per-subject end-to-end and assessed-only cells. They sum to the scorecard's cells
	// and are what a comparison resamples.
	Subjects       []SubjectCells `json:"subjects"`
	IntervalMethod IntervalMethod `json:"interval_method"`
	Performance    Performance    `json:"performance"`
	// Measurements is the measurement set the performance section was derived from, embedded so the
	// section can be recomputed from the report alone. It is absent when performance was not measured.
	Measurements *MeasurementSet `json:"measurements,omitempty"`
	Limitations  []string        `json:"limitations"`
}

// ErrInvalidReport is wrapped by every report failure.
var ErrInvalidReport = errors.New("invalid standalone report")

// BuildReport scores and binds the engine's observations exactly as BindScorecard does and derives the
// standalone report from the result. It accepts no scorecard: every number in the report is computed
// here from the truth and the observations.
func BuildReport(m ClosureManifest, receipt RunStartReceipt, b Binding) (Report, error) {
	card, err := BindScorecard(m, receipt, b)
	if err != nil {
		return Report{}, err
	}
	profile, _ := m.Profile(card.ProfileID)
	enrollment, _ := profile.Enrollment(card.Engine.EngineID)
	subjects, err := ScoreSubjects(ScoringInput{Truth: b.Truth, Observations: b.Observations, Capabilities: enrollment.DeclaredCapabilities})
	if err != nil {
		return Report{}, fmt.Errorf("%w: %v", ErrInvalidReport, err)
	}
	track := enrollment.Track
	if track == "" {
		track = TrackUndeclared
	}
	perf, err := measuredPerformance(m, receipt, profile, card.Engine, b.Measurements)
	if err != nil {
		return Report{}, err
	}
	r := Report{
		SchemaVersion:  ReportSchemaVersion,
		Scorecard:      card,
		Receipt:        receipt,
		Track:          track,
		Thresholds:     profile.Thresholds,
		Support:        profile.MinimumTruthSupport,
		Assessment:     Assess(profile, b.Truth, card),
		Subjects:       subjects,
		IntervalMethod: reportIntervalMethod,
		Performance:    perf,
		Measurements:   b.Measurements,
	}
	for _, c := range card.Cells {
		r.Kinds = append(r.Kinds, KindReport{UnitKind: c.UnitKind, EndToEnd: metrics(c.EndToEnd), AssessedOnly: metrics(c.AssessedOnly)})
	}
	r.Limitations = reportLimitations(profile, card, len(subjects))
	if r.Assessment.Grade != card.EngineGrade {
		return Report{}, fmt.Errorf("%w: assessment grade %s disagrees with scorecard grade %s", ErrInvalidReport, r.Assessment.Grade, card.EngineGrade)
	}
	id, err := digestReport(r)
	if err != nil {
		return Report{}, err
	}
	r.ID = id
	return r, nil
}

var (
	reportIntervalMethod = IntervalMethod{Method: "wilson-score", Confidence: 0.95,
		Assumption: "units are independent samples; units that share a subject are not, so the interval is narrower than the subject-level uncertainty"}
)

func reportLimitations(profile Profile, card Scorecard, subjects int) []string {
	out := []string{
		"the units sit on " + strconv.Itoa(subjects) + " subject(s); a unit-level interval treats them as independent",
	}
	if !profile.ClosedWorld {
		out = append(out, "open world: a finding that matches no unit waits for adjudication and is not counted against precision")
	}
	if card.UnmappedCount > 0 {
		out = append(out, strconv.Itoa(card.UnmappedCount)+" raw detection(s) could not be normalized and are not scored")
	}
	return out
}

func digestReport(r Report) (string, error) {
	r.ID = ""
	encoded, err := benchmark.CanonicalJSON(r)
	if err != nil {
		return "", err
	}
	return benchmark.SHA256Digest(encoded), nil
}

// DecodeReport strictly decodes a standalone report.
func DecodeReport(r io.Reader) (Report, error) {
	var out Report
	if err := benchmark.StrictDecode(r, &out); err != nil {
		return Report{}, fmt.Errorf("%w: %v", ErrInvalidReport, err)
	}
	return out, nil
}

// ValidateReport checks a report against the manifest: its embedded scorecard binds to this manifest and
// to its embedded receipt, every derived section equals what the scorecard implies, the per-subject cells
// sum to the scorecard's cells, and its id matches its content. Reports are content-addressed, not
// signed: rerunning the scorecard command over the same inputs and comparing ids attests that the core
// computed it.
func ValidateReport(m ClosureManifest, r Report) error {
	var problems []string
	if r.SchemaVersion != ReportSchemaVersion {
		problems = append(problems, "schema_version "+r.SchemaVersion)
	}
	if err := ValidateScorecard(m, r.Receipt, r.Scorecard); err != nil {
		problems = append(problems, err.Error())
	}
	profile, ok := m.Profile(r.Scorecard.ProfileID)
	if ok {
		enrollment, enrolled := profile.Enrollment(r.Scorecard.Engine.EngineID)
		track := enrollment.Track
		if track == "" {
			track = TrackUndeclared
		}
		if !enrolled || enrollment.AdapterID != r.Scorecard.Engine.AdapterID || enrollment.ScoredComponent.ID != r.Scorecard.Engine.ScoredComponent.ID {
			problems = append(problems, "engine "+r.Scorecard.Engine.EngineID+" is not enrolled in profile "+profile.ID+" with this adapter and component")
		}
		if r.Track != track {
			problems = append(problems, "track "+r.Track+" is not the enrolled track "+track)
		}
		if !reflect.DeepEqual(r.Thresholds, profile.Thresholds) || !reflect.DeepEqual(r.Support, profile.MinimumTruthSupport) {
			problems = append(problems, "thresholds or minimum truth support differ from the profile")
		}
		if !reflect.DeepEqual(r.Limitations, reportLimitations(profile, r.Scorecard, len(r.Subjects))) {
			problems = append(problems, "limitations differ from the ones the profile and scorecard imply")
		}
	}
	if r.Assessment.Grade != r.Scorecard.EngineGrade {
		problems = append(problems, "assessment grade "+r.Assessment.Grade+" is not the scorecard grade "+r.Scorecard.EngineGrade)
	}
	if ok {
		// The assessment is recomputed from the profile and the scorecard, whose truth support must be
		// consistent with its own cells: a kind's positives are the positives its end-to-end cell
		// counted, and its negatives lie between the negatives the engine judged and the units that are
		// not positive.
		support := supportMap(r.Scorecard.TruthSupport)
		if !reflect.DeepEqual(assess(profile, support, r.Scorecard), r.Assessment) {
			problems = append(problems, "assessment is not what the profile's criteria give for the scorecard")
		}
		cells := map[string]Counts{}
		for _, c := range r.Scorecard.Cells {
			cells[c.UnitKind] = c.EndToEnd
		}
		if len(r.Scorecard.TruthSupport) != len(profile.UnitKinds) {
			problems = append(problems, "the scorecard does not state the truth support of every unit kind")
		}
		for _, s := range r.Scorecard.TruthSupport {
			c := cells[s.UnitKind]
			if s.Positives != c.Positives || s.Negatives < c.TrueNegatives+c.FalsePositives || s.Negatives > c.Denominator-c.Positives {
				problems = append(problems, "kind "+s.UnitKind+" truth support "+strconv.Itoa(s.Positives)+"/"+strconv.Itoa(s.Negatives)+" is inconsistent with its cell")
			}
		}
	}
	if r.IntervalMethod != reportIntervalMethod {
		problems = append(problems, "interval method is not the core's")
	}
	if ok {
		perf, err := measuredPerformance(m, r.Receipt, profile, r.Scorecard.Engine, r.Measurements)
		switch {
		case err != nil:
			problems = append(problems, err.Error())
		case !reflect.DeepEqual(perf, r.Performance):
			problems = append(problems, "performance section is not what the embedded measurement set gives under the profile's protocol")
		}
	}
	seenSubjects := map[string]bool{}
	for _, s := range r.Subjects {
		if seenSubjects[s.SubjectID] {
			problems = append(problems, "subject "+s.SubjectID+" is listed twice")
		}
		seenSubjects[s.SubjectID] = true
		for _, c := range s.Cells {
			if c.EndToEnd.unitSum() != c.EndToEnd.Denominator || c.AssessedOnly.unitSum() != c.AssessedOnly.Denominator {
				problems = append(problems, "subject "+s.SubjectID+" cell "+c.UnitKind+" does not place every unit in one state")
			}
		}
	}
	if !reflect.DeepEqual(SumSubjects(r.Subjects), normalizedCells(r.Scorecard.Cells)) {
		problems = append(problems, "per-subject cells do not sum to the scorecard's cells")
	}
	var kinds []KindReport
	for _, c := range r.Scorecard.Cells {
		kinds = append(kinds, KindReport{UnitKind: c.UnitKind, EndToEnd: metrics(c.EndToEnd), AssessedOnly: metrics(c.AssessedOnly)})
	}
	if !reflect.DeepEqual(kinds, r.Kinds) {
		problems = append(problems, "kind metrics differ from the scorecard's cells")
	}
	if self, err := digestReport(r); err != nil || self != r.ID {
		problems = append(problems, "report id does not match its content")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidReport, strings.Join(problems, "; "))
	}
	return nil
}

// measuredPerformance checks a measurement set against the manifest, the receipt and the scored engine,
// and derives the performance section from it. A nil set is not measured.
func measuredPerformance(m ClosureManifest, receipt RunStartReceipt, profile Profile, engine EngineIdentity, set *MeasurementSet) (Performance, error) {
	if set == nil {
		return performance(profile, nil)
	}
	if err := ValidateMeasurementSet(m, receipt, *set); err != nil {
		return Performance{}, err
	}
	if set.Engine != (MeasuredEngine{EngineID: engine.EngineID, AdapterID: engine.AdapterID, ScoredComponentID: engine.ScoredComponent.ID}) {
		return Performance{}, fmt.Errorf("%w: the measurement set measured engine %s, not the scored engine %s", ErrInvalidMeasurement, set.Engine.EngineID, engine.EngineID)
	}
	// The measured tool must be the scored one. A set never carries an empty tool digest, so observations
	// that name no binary fail this too.
	if set.ToolVersionDigest != engine.BinaryDigest {
		return Performance{}, fmt.Errorf("%w: the measured tool %s is not the binary %q the observations name; a measured engine's observations must name their binary digest", ErrInvalidMeasurement, set.ToolVersionDigest, engine.BinaryDigest)
	}
	return performance(profile, set)
}

// normalizedCells returns cells with an empty slice in place of nil, so a comparison with SumSubjects
// is not defeated by the difference.
func normalizedCells(cells []CellMetrics) []CellMetrics {
	if cells == nil {
		return []CellMetrics{}
	}
	return cells
}
