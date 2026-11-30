package benchcore

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// Measurement schemas. A run measurement is what an operator's runner writes for one scheduled run; a
// measurement set is what the core builds from all of them after checking the schedule is complete.
// Neither is an observation: observations keep their schema, and a report built without a measurement
// set says its performance was not measured.
const (
	RunMeasurementSchemaVersion = "synapse-benchmark-run-measurement-v1"
	MeasurementSetSchemaVersion = "synapse-benchmark-measurement-set-v1"
)

// Run outcomes. Only a completed run's metrics are summarized; the others are counted and breach any
// published budget.
const (
	RunCompleted = "completed"
	RunFailed    = "failed"
	RunTimedOut  = "timed_out"
)

// MaximumMetricValue is the largest value a metric may record: 2^52, so every value, and the mean of
// any two, is exact in a float64. It is 4.5 PB, or 142 thousand years in milliseconds.
const MaximumMetricValue = 1 << 52

// maximumRunsPerSet bounds a measurement set: conditions times repetitions.
const maximumRunsPerSet = MaximumConditions * MaximumRepetitions

// MeasuredEngine names the enrolled engine a run measured.
type MeasuredEngine struct {
	EngineID          string `json:"engine_id"`
	AdapterID         string `json:"adapter_id"`
	ScoredComponentID string `json:"scored_component_id"`
}

// RunnerIdentity is the host a run executed on. Every field is required.
type RunnerIdentity struct {
	HostClass   string `json:"host_class"`
	CPUModel    string `json:"cpu_model"`
	Cores       int    `json:"cores"`
	MemoryBytes int64  `json:"memory_bytes"`
	OS          string `json:"os"`
	Kernel      string `json:"kernel"`
}

// AssetRef is one asset a run loaded.
type AssetRef struct {
	ID     string `json:"id"`
	Digest string `json:"digest"`
}

// RunMeasurement is one scheduled run, written by the operator's runner. It binds the run to the
// run-start receipt by digest, names the slot it fills (condition, repetition and order position), the
// runner it executed on, the tool it executed by digest, the workload and assets it loaded, and the
// metrics it recorded.
type RunMeasurement struct {
	SchemaVersion         string           `json:"schema_version"`
	RunStartReceiptDigest string           `json:"run_start_receipt_digest"`
	ProfileID             string           `json:"profile_id"`
	Engine                MeasuredEngine   `json:"engine"`
	ToolVersionDigest     string           `json:"tool_version_digest"`
	WorkloadDigest        string           `json:"workload_digest"`
	Assets                []AssetRef       `json:"assets"`
	Condition             string           `json:"condition"`
	Repetition            int              `json:"repetition"`
	OrderPosition         int              `json:"order_position"`
	Concurrency           int              `json:"concurrency"`
	Runner                RunnerIdentity   `json:"runner"`
	Outcome               string           `json:"outcome"`
	Failure               string           `json:"failure,omitempty"`
	Metrics               map[string]int64 `json:"metrics"`
}

// MeasurementSet is every scheduled run of one engine under one profile's protocol, bound to the
// run-start receipt and the protocol digest, with runs sorted by order position.
type MeasurementSet struct {
	SchemaVersion         string           `json:"schema_version"`
	Manifest              ManifestRef      `json:"manifest"`
	RunStartReceiptDigest string           `json:"run_start_receipt_digest"`
	ProfileID             string           `json:"profile_id"`
	ProtocolDigest        string           `json:"protocol_digest"`
	Engine                MeasuredEngine   `json:"engine"`
	ToolVersionDigest     string           `json:"tool_version_digest"`
	Runner                RunnerIdentity   `json:"runner"`
	Runs                  []RunMeasurement `json:"runs"`
}

// ErrInvalidMeasurement is wrapped by every measurement failure. A measurement set is never built from
// an incomplete or inconsistent schedule.
var ErrInvalidMeasurement = errors.New("invalid measurement")

// DecodeRunMeasurement strictly decodes one run measurement file.
func DecodeRunMeasurement(r io.Reader) (RunMeasurement, error) {
	var out RunMeasurement
	if err := benchmark.StrictDecode(r, &out); err != nil {
		return RunMeasurement{}, fmt.Errorf("%w: %v", ErrInvalidMeasurement, err)
	}
	return out, nil
}

// DecodeMeasurementSet strictly decodes a measurement set. It is checked against the manifest and the
// receipt when a report is built from it.
func DecodeMeasurementSet(r io.Reader) (MeasurementSet, error) {
	var out MeasurementSet
	if err := benchmark.StrictDecode(r, &out); err != nil {
		return MeasurementSet{}, fmt.Errorf("%w: %v", ErrInvalidMeasurement, err)
	}
	return out, nil
}

// DigestMeasurementSet is the measurement set's identity.
func DigestMeasurementSet(s MeasurementSet) (string, error) {
	encoded, err := benchmark.CanonicalJSON(s)
	if err != nil {
		return "", err
	}
	return benchmark.SHA256Digest(encoded), nil
}

// NewMeasurementSet checks every run against the profile's published protocol and the run-start receipt
// and builds the set. It fails closed, listing every problem: a scheduled run that is missing or
// duplicated, a run outside the schedule or at another order position, a run bound to another receipt,
// profile, engine, tool, workload or runner, a declared asset that is missing or different, an
// undeclared asset or metric, or a completed run without a declared metric. It runs nothing; it is
// O(R log R) for R runs.
func NewMeasurementSet(m ClosureManifest, receipt RunStartReceipt, runs []RunMeasurement) (MeasurementSet, error) {
	if err := m.Validate(); err != nil {
		return MeasurementSet{}, err
	}
	digest, err := DigestManifest(m)
	if err != nil {
		return MeasurementSet{}, err
	}
	if receipt.Manifest.Digest != digest || receipt.Manifest.ID != m.ManifestID || receipt.Manifest.Revision != m.Revision {
		return MeasurementSet{}, fmt.Errorf("%w: the receipt is bound to manifest %s revision %d at %s, not this manifest", ErrInvalidMeasurement, receipt.Manifest.ID, receipt.Manifest.Revision, receipt.Manifest.Digest)
	}
	profile, ok := m.Profile(receipt.ProfileID)
	if !ok {
		return MeasurementSet{}, fmt.Errorf("%w: receipt profile %q is not in the manifest", ErrInvalidMeasurement, receipt.ProfileID)
	}
	if profile.Operational == nil {
		return MeasurementSet{}, fmt.Errorf("%w: profile %s publishes no operational protocol; a measurement made without one is not bound to anything published before the run", ErrInvalidMeasurement, profile.ID)
	}
	protocol := *profile.Operational
	receiptDigest, err := DigestReceipt(receipt)
	if err != nil {
		return MeasurementSet{}, err
	}
	protocolDigest, err := DigestProtocol(protocol)
	if err != nil {
		return MeasurementSet{}, err
	}
	if len(runs) == 0 {
		return MeasurementSet{}, fmt.Errorf("%w: no run measurements; the protocol schedules %d runs", ErrInvalidMeasurement, len(protocol.Conditions)*protocol.Repetitions)
	}
	if len(runs) > maximumRunsPerSet {
		return MeasurementSet{}, fmt.Errorf("%w: %d run measurements exceed the %d any protocol can schedule", ErrInvalidMeasurement, len(runs), maximumRunsPerSet)
	}
	first := runs[0]
	if _, enrolled := enrolledAs(profile, first.Engine); !enrolled {
		return MeasurementSet{}, fmt.Errorf("%w: engine %s with adapter %s and component %s is not enrolled in profile %s", ErrInvalidMeasurement, first.Engine.EngineID, first.Engine.AdapterID, first.Engine.ScoredComponentID, profile.ID)
	}
	type slot struct {
		condition  string
		repetition int
	}
	scheduled := map[slot]ScheduledRun{}
	for _, s := range protocol.Schedule() {
		scheduled[slot{s.Condition, s.Repetition}] = s
	}
	metrics := map[string]bool{}
	for _, metric := range protocol.Metrics {
		metrics[metric] = true
	}
	declaredAssets := map[string]string{}
	for _, a := range protocol.Assets {
		declaredAssets[a.ID] = a.Digest
	}
	var problems []string
	seen := map[slot]bool{}
	for i, r := range runs {
		where := "run " + strconv.Itoa(i+1) + " (" + r.Condition + " repetition " + strconv.Itoa(r.Repetition) + ")"
		add := func(problem string) { problems = append(problems, where+": "+problem) }
		if r.SchemaVersion != RunMeasurementSchemaVersion {
			add("schema_version " + strconv.Quote(r.SchemaVersion))
		}
		if r.RunStartReceiptDigest != receiptDigest {
			add("is bound to receipt " + r.RunStartReceiptDigest + ", not " + receiptDigest)
		}
		if r.ProfileID != profile.ID {
			add("is for profile " + r.ProfileID + ", not " + profile.ID)
		}
		if r.Engine != first.Engine {
			add("measured engine " + r.Engine.EngineID + "; a set measures one engine")
		}
		if r.ToolVersionDigest == "" || r.ToolVersionDigest != first.ToolVersionDigest {
			add("tool_version_digest " + strconv.Quote(r.ToolVersionDigest) + " differs from the set's or is empty")
		}
		if r.WorkloadDigest != protocol.Workload.Digest {
			add("workload " + r.WorkloadDigest + " is not the protocol's " + protocol.Workload.Digest)
		}
		problems = append(problems, prefixAll(where+": ", runnerProblems(protocol.RunnerClass, r.Runner))...)
		if r.Runner != first.Runner {
			add("ran on another runner than the set's first run; one set is one runner")
		}
		problems = append(problems, prefixAll(where+": ", assetProblems(declaredAssets, r.Assets))...)
		key := slot{r.Condition, r.Repetition}
		s, inSchedule := scheduled[key]
		switch {
		case !inSchedule:
			add("is not a scheduled run")
		case seen[key]:
			add("fills a slot another run already filled")
		default:
			if r.OrderPosition != s.OrderPosition {
				add("ran at order position " + strconv.Itoa(r.OrderPosition) + "; the preregistered " + protocol.Order.Design + " order puts it at " + strconv.Itoa(s.OrderPosition))
			}
			if r.Concurrency != s.Concurrency {
				add("ran at concurrency " + strconv.Itoa(r.Concurrency) + "; the condition declares " + strconv.Itoa(s.Concurrency))
			}
		}
		seen[key] = true
		switch r.Outcome {
		case RunCompleted:
			if r.Failure != "" {
				add("a completed run names no failure")
			}
			for _, metric := range protocol.Metrics {
				if _, ok := r.Metrics[metric]; !ok {
					add("records no " + metric + ", which the protocol requires of a completed run")
				}
			}
		case RunFailed, RunTimedOut:
			if strings.TrimSpace(r.Failure) == "" {
				add("a run that did not complete names its failure")
			}
		default:
			add("outcome " + strconv.Quote(r.Outcome) + " is not completed, failed or timed_out")
		}
		for metric, v := range r.Metrics {
			if !metrics[metric] {
				add("records " + metric + ", which the protocol does not declare")
			}
			if v < 0 || v > MaximumMetricValue {
				add(metric + " lies outside [0, 2^52]")
			}
		}
	}
	for _, s := range protocol.Schedule() {
		if !seen[slot{s.Condition, s.Repetition}] {
			problems = append(problems, "scheduled run "+s.Condition+" repetition "+strconv.Itoa(s.Repetition)+" at order position "+strconv.Itoa(s.OrderPosition)+" is missing")
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return MeasurementSet{}, fmt.Errorf("%w: %s", ErrInvalidMeasurement, strings.Join(problems, "; "))
	}
	set := MeasurementSet{
		SchemaVersion:         MeasurementSetSchemaVersion,
		Manifest:              receipt.Manifest,
		RunStartReceiptDigest: receiptDigest,
		ProfileID:             profile.ID,
		ProtocolDigest:        protocolDigest,
		Engine:                first.Engine,
		ToolVersionDigest:     first.ToolVersionDigest,
		Runner:                first.Runner,
	}
	for _, r := range runs {
		r.Assets = append([]AssetRef(nil), r.Assets...)
		sort.Slice(r.Assets, func(i, j int) bool { return r.Assets[i].ID < r.Assets[j].ID })
		if r.Assets == nil {
			r.Assets = []AssetRef{}
		}
		if r.Metrics == nil {
			r.Metrics = map[string]int64{}
		}
		set.Runs = append(set.Runs, r)
	}
	sort.Slice(set.Runs, func(i, j int) bool { return set.Runs[i].OrderPosition < set.Runs[j].OrderPosition })
	return set, nil
}

// ValidateMeasurementSet rebuilds a set from its runs and requires the same document, so a set edited
// after it was built is refused.
func ValidateMeasurementSet(m ClosureManifest, receipt RunStartReceipt, s MeasurementSet) error {
	rebuilt, err := NewMeasurementSet(m, receipt, s.Runs)
	if err != nil {
		return err
	}
	want, err := DigestMeasurementSet(rebuilt)
	if err != nil {
		return err
	}
	got, err := DigestMeasurementSet(s)
	if err != nil {
		return err
	}
	if want != got {
		return fmt.Errorf("%w: the measurement set is not the one its runs build", ErrInvalidMeasurement)
	}
	return nil
}

func enrolledAs(profile Profile, e MeasuredEngine) (Enrollment, bool) {
	enrollment, ok := profile.Enrollment(e.EngineID)
	if !ok || enrollment.AdapterID != e.AdapterID || enrollment.ScoredComponent.ID != e.ScoredComponentID {
		return Enrollment{}, false
	}
	return enrollment, true
}

func runnerProblems(class RunnerClass, r RunnerIdentity) []string {
	var problems []string
	if r.HostClass == "" || r.CPUModel == "" || r.Cores <= 0 || r.MemoryBytes <= 0 || r.OS == "" || r.Kernel == "" {
		problems = append(problems, "runner needs host_class, cpu_model, cores, memory_bytes, os and kernel")
	}
	if class.HostClass != "" && r.HostClass != class.HostClass {
		problems = append(problems, "runner host_class "+r.HostClass+" is not the protocol's "+class.HostClass)
	}
	if class.CPUModel != "" && r.CPUModel != class.CPUModel {
		problems = append(problems, "runner cpu_model "+r.CPUModel+" is not the protocol's "+class.CPUModel)
	}
	if class.Cores != 0 && r.Cores != class.Cores {
		problems = append(problems, "runner has "+strconv.Itoa(r.Cores)+" cores; the protocol declares "+strconv.Itoa(class.Cores))
	}
	if class.MemoryBytes != 0 && r.MemoryBytes != class.MemoryBytes {
		problems = append(problems, "runner has "+strconv.FormatInt(r.MemoryBytes, 10)+" bytes of memory; the protocol declares "+strconv.FormatInt(class.MemoryBytes, 10))
	}
	if class.OS != "" && r.OS != class.OS {
		problems = append(problems, "runner os "+r.OS+" is not the protocol's "+class.OS)
	}
	return problems
}

func assetProblems(declared map[string]string, loaded []AssetRef) []string {
	var problems []string
	got := map[string]bool{}
	for _, a := range loaded {
		if got[a.ID] {
			problems = append(problems, "asset "+a.ID+" is listed twice")
		}
		got[a.ID] = true
		want, ok := declared[a.ID]
		switch {
		case !ok:
			problems = append(problems, "loaded asset "+a.ID+", which the protocol does not declare")
		case a.Digest != want:
			problems = append(problems, "asset "+a.ID+" has digest "+a.Digest+"; the protocol declares "+want)
		}
	}
	for _, id := range sortedStrings(keysOf(declared)) {
		if !got[id] {
			problems = append(problems, "declared asset "+id+" is missing")
		}
	}
	return problems
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func prefixAll(prefix string, in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, prefix+s)
	}
	return out
}
