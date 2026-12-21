package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fptriage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	aiEvaluationReplayPanelSchema  = "synapse-ai-triage-replay-panel-v1"
	aiEvaluationReplayReportSchema = "synapse-ai-triage-replay-report-v1"

	// maxAIEvaluationReplayRounds bounds one panel. A replay panel freezes a handful of recorded
	// rounds; more is a malformed fixture, not a larger sample.
	maxAIEvaluationReplayRounds = 32

	aiEvaluationClassSound     = string(judgment.CritiqueSound)
	aiEvaluationClassRefuted   = string(judgment.CritiqueRefuted)
	aiEvaluationClassUncertain = string(judgment.CritiqueUncertain)
	aiEvaluationDecisionMissed = "missing"
	aiEvaluationDecisionBad    = "invalid"
)

// AIEvaluationReplayPanel is a sanitized, versioned fixture that replays recorded model replies
// through the production triager and evaluator without a live provider. Each round holds one raw
// proposer reply (and optionally one verifier reply) per dataset case. Expected freezes the outcomes
// the replay must reproduce: a case, class, citation total or rubric digest that differs is reported
// as a mismatch.
//
// A panel checks the evaluator, not the model. Replaying the same synthetic inputs in more rounds
// does not enlarge the independent sample, so Scope must say what the panel can and cannot show.
type AIEvaluationReplayPanel struct {
	SchemaVersion string                     `json:"schema_version"`
	PanelVersion  string                     `json:"panel_version"`
	RubricVersion string                     `json:"rubric_version"`
	Scope         string                     `json:"scope"`
	Run           AIEvaluationRun            `json:"run"`
	Dataset       AIEvaluationDataset        `json:"dataset"`
	Rounds        []AIEvaluationReplayRound  `json:"rounds"`
	Expected      AIEvaluationReplayExpected `json:"expected"`
}

// AIEvaluationReplayRound is one recorded pass over every dataset case.
type AIEvaluationReplayRound struct {
	ID      string                    `json:"id"`
	Replies []AIEvaluationReplayReply `json:"replies"`
}

// AIEvaluationReplayReply is the raw text a model returned for one case. An empty Proposer records
// that no reply was received, which the evaluator scores as a missing decision. A case may not be
// left out of a round: absence and a recorded missing reply are different facts.
type AIEvaluationReplayReply struct {
	CaseID   string `json:"case_id"`
	Proposer string `json:"proposer"`
	Verifier string `json:"verifier,omitempty"`
}

// AIEvaluationReplayExpected is the frozen outcome a replay is reconciled against.
type AIEvaluationReplayExpected struct {
	RubricSHA256 string                           `json:"rubric_sha256"`
	Rounds       []AIEvaluationReplayRoundOutcome `json:"rounds"`
	Totals       AIEvaluationReplayTally          `json:"totals"`
}

// AIEvaluationReplayReport is the deterministic result of replaying a panel. Rounds and cases are
// sorted by identifier, so reordering the fixture leaves the report bytes unchanged. Only case
// identity, class and citation outcomes are kept; critique rationale and remediation text never
// enter the report.
type AIEvaluationReplayReport struct {
	SchemaVersion  string                           `json:"schema_version"`
	PanelVersion   string                           `json:"panel_version"`
	RubricVersion  string                           `json:"rubric_version"`
	RubricSHA256   string                           `json:"rubric_sha256"`
	Scope          string                           `json:"scope"`
	DatasetVersion string                           `json:"dataset_version"`
	DatasetSHA256  string                           `json:"dataset_sha256"`
	Run            AIEvaluationRun                  `json:"run"`
	Rounds         []AIEvaluationReplayRoundOutcome `json:"rounds"`
	Totals         AIEvaluationReplayTally          `json:"totals"`
	Reconciled     bool                             `json:"reconciled"`
	Mismatches     []string                         `json:"mismatches"`
}

// AIEvaluationReplayRoundOutcome is the scored result of one round.
type AIEvaluationReplayRoundOutcome struct {
	Round string                          `json:"round"`
	Cases []AIEvaluationReplayCaseOutcome `json:"cases"`
	Tally AIEvaluationReplayTally         `json:"tally"`
}

// AIEvaluationReplayCaseOutcome compares one case's proposer decision with its reviewed label.
// Label and Decision use the proposer's verdict vocabulary: a true positive is "sound", a false
// positive "refuted". Decision is "missing" when the case produced no critique and "invalid" when
// the critique carried a verdict outside that vocabulary.
type AIEvaluationReplayCaseOutcome struct {
	CaseID   string                            `json:"case_id"`
	Label    string                            `json:"label"`
	Decision string                            `json:"decision"`
	Correct  bool                              `json:"correct"`
	Citation AIEvaluationReplayCitationOutcome `json:"citation"`
}

// AIEvaluationReplayCitationOutcome is the citation score of one case. Scored is false when the case
// carries no citation rubric; every counter is then zero.
type AIEvaluationReplayCitationOutcome struct {
	Scored        bool `json:"scored"`
	Cited         int  `json:"cited"`
	Valid         int  `json:"valid"`
	Invalid       int  `json:"invalid"`
	Duplicate     int  `json:"duplicate"`
	Relevant      int  `json:"relevant"`
	Incidental    int  `json:"incidental"`
	RequiredCited int  `json:"required_cited"`
	Complete      bool `json:"complete"`
	StrictPass    bool `json:"strict_pass"`
}

// AIEvaluationReplayTally holds exact counters only, so reconciliation never compares floats.
// AlwaysSoundCorrect is the score of a baseline that answers "sound" for every case.
type AIEvaluationReplayTally struct {
	Cases              int                                     `json:"cases"`
	Decided            int                                     `json:"decided"`
	Missing            int                                     `json:"missing"`
	Invalid            int                                     `json:"invalid"`
	Correct            int                                     `json:"correct"`
	AlwaysSoundCorrect int                                     `json:"always_sound_correct"`
	Classes            map[string]AIEvaluationReplayClassTally `json:"classes"`
	Citations          AIEvaluationReplayCitationTally         `json:"citations"`
}

// AIEvaluationReplayClassTally counts one verdict class: Support from labels, Predicted from
// decisions, Correct where both agree.
type AIEvaluationReplayClassTally struct {
	Support   int `json:"support"`
	Predicted int `json:"predicted"`
	Correct   int `json:"correct"`
}

// AIEvaluationReplayCitationTally sums the citation outcomes of the scored cases.
type AIEvaluationReplayCitationTally struct {
	Cases         int `json:"cases"`
	Citations     int `json:"citations"`
	Valid         int `json:"valid"`
	Invalid       int `json:"invalid"`
	Duplicate     int `json:"duplicate"`
	Relevant      int `json:"relevant"`
	Incidental    int `json:"incidental"`
	RequiredFacts int `json:"required_facts"`
	RequiredCited int `json:"required_cited"`
	CompleteCases int `json:"complete_cases"`
	StrictPasses  int `json:"strict_passes"`
}

// LoadAIEvaluationReplayPanel decodes and validates a replay panel. Unknown fields are rejected so a
// misspelled key cannot silently drop a frozen expectation.
func LoadAIEvaluationReplayPanel(data []byte) (AIEvaluationReplayPanel, error) {
	var panel AIEvaluationReplayPanel
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&panel); err != nil {
		return panel, fmt.Errorf("decode AI evaluation replay panel: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return panel, fmt.Errorf("decode AI evaluation replay panel: trailing JSON content")
	}
	if err := panel.Validate(); err != nil {
		return panel, err
	}
	return panel, nil
}

// Validate rejects a panel whose rounds do not cover every case exactly once. A repeated case is
// rejected rather than counted, because a duplicate would read as additional support.
func (p AIEvaluationReplayPanel) Validate() error {
	if p.SchemaVersion != aiEvaluationReplayPanelSchema {
		return fmt.Errorf("AI evaluation replay panel requires schema %q", aiEvaluationReplayPanelSchema)
	}
	if strings.TrimSpace(p.PanelVersion) == "" || strings.TrimSpace(p.RubricVersion) == "" || strings.TrimSpace(p.Scope) == "" {
		return fmt.Errorf("AI evaluation replay panel requires a panel version, a rubric version and a scope statement")
	}
	if err := p.Dataset.Validate(); err != nil {
		return err
	}
	cases := make(map[string]struct{}, len(p.Dataset.Cases))
	for _, c := range p.Dataset.Cases {
		cases[strings.TrimSpace(c.ID)] = struct{}{}
	}
	if len(p.Rounds) == 0 || len(p.Rounds) > maxAIEvaluationReplayRounds {
		return fmt.Errorf("AI evaluation replay panel needs between 1 and %d rounds", maxAIEvaluationReplayRounds)
	}
	rounds := make(map[string]struct{}, len(p.Rounds))
	for i, round := range p.Rounds {
		id := strings.TrimSpace(round.ID)
		if id == "" || id != round.ID {
			return fmt.Errorf("AI evaluation replay round %d has an empty or padded id", i)
		}
		if _, dup := rounds[id]; dup {
			return fmt.Errorf("AI evaluation replay round %q is repeated", id)
		}
		rounds[id] = struct{}{}
		seen := make(map[string]struct{}, len(round.Replies))
		for _, reply := range round.Replies {
			if _, known := cases[reply.CaseID]; !known {
				return fmt.Errorf("AI evaluation replay round %q names unknown case %q", id, reply.CaseID)
			}
			if _, dup := seen[reply.CaseID]; dup {
				return fmt.Errorf("AI evaluation replay round %q repeats case %q", id, reply.CaseID)
			}
			seen[reply.CaseID] = struct{}{}
		}
		for caseID := range cases {
			if _, ok := seen[caseID]; !ok {
				return fmt.Errorf("AI evaluation replay round %q has no recorded reply for case %q", id, caseID)
			}
		}
	}
	return validateReplayExpected(p.Expected, rounds, cases)
}

func validateReplayExpected(expected AIEvaluationReplayExpected, rounds, cases map[string]struct{}) error {
	if len(expected.Rounds) == 0 {
		return fmt.Errorf("AI evaluation replay panel has no frozen expected outcome")
	}
	seenRounds := make(map[string]struct{}, len(expected.Rounds))
	for _, round := range expected.Rounds {
		if _, known := rounds[round.Round]; !known {
			return fmt.Errorf("AI evaluation replay expected outcome names unknown round %q", round.Round)
		}
		if _, dup := seenRounds[round.Round]; dup {
			return fmt.Errorf("AI evaluation replay expected outcome repeats round %q", round.Round)
		}
		seenRounds[round.Round] = struct{}{}
		seenCases := make(map[string]struct{}, len(round.Cases))
		for _, c := range round.Cases {
			if _, known := cases[c.CaseID]; !known {
				return fmt.Errorf("AI evaluation replay expected round %q names unknown case %q", round.Round, c.CaseID)
			}
			if _, dup := seenCases[c.CaseID]; dup {
				return fmt.Errorf("AI evaluation replay expected round %q repeats case %q", round.Round, c.CaseID)
			}
			seenCases[c.CaseID] = struct{}{}
		}
	}
	return nil
}

// ReplayAIEvaluationPanel runs every recorded round through the production triager and evaluator,
// then reconciles the result with the panel's frozen expectations. It makes no network call.
func ReplayAIEvaluationPanel(ctx context.Context, panel AIEvaluationReplayPanel) (AIEvaluationReplayReport, error) {
	if err := panel.Validate(); err != nil {
		return AIEvaluationReplayReport{}, err
	}
	report := AIEvaluationReplayReport{
		SchemaVersion: aiEvaluationReplayReportSchema, PanelVersion: panel.PanelVersion,
		RubricVersion: panel.RubricVersion, Scope: panel.Scope,
		DatasetVersion: panel.Dataset.Version, DatasetSHA256: evaluationDatasetDigest(panel.Dataset),
		Run: panel.Run, Mismatches: []string{},
	}
	rounds := append([]AIEvaluationReplayRound(nil), panel.Rounds...)
	sort.Slice(rounds, func(i, j int) bool { return rounds[i].ID < rounds[j].ID })
	for i, round := range rounds {
		evaluation, err := EvaluateFPTriage(ctx, panel.Dataset, panel.Run, replayTriager(panel, round))
		if err != nil {
			return AIEvaluationReplayReport{}, fmt.Errorf("replay round %q: %w", round.ID, err)
		}
		outcome := replayRoundOutcome(round.ID, evaluation.Results)
		if err := checkReplayCitations(outcome.Tally.Citations, evaluation.Citations); err != nil {
			return AIEvaluationReplayReport{}, fmt.Errorf("replay round %q: %w", round.ID, err)
		}
		if err := checkReplayDecisions(outcome.Tally, evaluation.Decisions); err != nil {
			return AIEvaluationReplayReport{}, fmt.Errorf("replay round %q: %w", round.ID, err)
		}
		digest := ""
		if evaluation.Citations != nil {
			digest = evaluation.Citations.RubricSHA256
		}
		if i == 0 {
			report.RubricSHA256 = digest
		} else if digest != report.RubricSHA256 {
			return AIEvaluationReplayReport{}, fmt.Errorf("replay round %q scored against a different rubric", round.ID)
		}
		report.Rounds = append(report.Rounds, outcome)
	}
	report.Totals = sumReplayTallies(report.Rounds)
	report.Mismatches = reconcileReplay(report, panel.Expected)
	report.Reconciled = len(report.Mismatches) == 0
	return report, nil
}

// replayTriager wires one round's recorded replies into the production coordinator and triager.
// Concurrency is one so the circuit breaker sees replies in a fixed order.
func replayTriager(panel AIEvaluationReplayPanel, round AIEvaluationReplayRound) ports.FPTriager {
	proposer := replayLLM{replies: map[string]string{}}
	verifier := replayLLM{replies: map[string]string{}}
	for _, reply := range round.Replies {
		proposer.replies[evaluationPromptMarker(reply.CaseID)] = reply.Proposer
		verifier.replies[evaluationPromptMarker(reply.CaseID)] = reply.Verifier
	}
	run := panel.Run
	// No provider is called, so the live circuit breaker and request budget must never refuse a
	// recorded reply: a refusal would score it as missing and make the result depend on case order.
	coord := fptriage.NewWithIdentity(proposer, run.ProposerProvider, run.ProposerModel).
		WithOperationalPolicy(ports.FPTriageOperationalPolicy{
			MaxTokens: math.MaxInt64, CircuitFailureThreshold: len(panel.Dataset.Cases) + 1,
		}).
		WithConcurrency(1).
		WithIndependentVerifier(verifier, run.VerifierProvider, run.VerifierModel, run.IndependencePolicy)
	reader := NewAIEvaluationSourceReader(panel.Dataset)
	return fptriage.NewTriager(coord, func(string) ports.SourceSnippetReader { return reader })
}

// evaluationPromptMarker is the case tag EvaluateFPTriage puts in each finding title, which both the
// proposer and the verifier prompt carry.
func evaluationPromptMarker(caseID string) string { return "[eval:" + strings.TrimSpace(caseID) + "]" }

// replayLLM answers with the recorded reply for the case named in the prompt. An empty recorded
// reply returns empty content, which the reply parser rejects, so the case has no critique.
type replayLLM struct{ replies map[string]string }

func (l replayLLM) Chat(_ context.Context, req ports.ChatRequest) (ports.ChatResponse, error) {
	if len(req.Messages) == 0 {
		return ports.ChatResponse{}, fmt.Errorf("replay request has no messages")
	}
	prompt := req.Messages[len(req.Messages)-1].Content
	match, found := "", false
	for marker, reply := range l.replies {
		if strings.Contains(prompt, marker) {
			if found {
				return ports.ChatResponse{}, fmt.Errorf("replay prompt names more than one case")
			}
			match, found = reply, true
		}
	}
	if !found {
		return ports.ChatResponse{}, fmt.Errorf("replay prompt names no recorded case")
	}
	return ports.ChatResponse{Content: match, FinishReason: "stop"}, nil
}

// replayLabelClass and replayDecision use the same label and verdict mapping as the evaluation
// report's decisions block, so a replayed case is classified exactly as the evaluator counts it. A
// validated dataset carries only the three labels, so the empty class is unreachable.
func replayLabelClass(label AIEvaluationLabel) string {
	class, _ := decisionClassForLabel(label)
	return string(class)
}

func replayDecision(r AIEvaluationResult) string {
	if !r.Covered {
		return aiEvaluationDecisionMissed
	}
	class, ok := decisionClassForVerdict(r.Critique.Verdict)
	if !ok {
		return aiEvaluationDecisionBad
	}
	return string(class)
}

func replayRoundOutcome(roundID string, results []AIEvaluationResult) AIEvaluationReplayRoundOutcome {
	outcome := AIEvaluationReplayRoundOutcome{Round: roundID, Cases: make([]AIEvaluationReplayCaseOutcome, 0, len(results))}
	for _, r := range results {
		c := AIEvaluationReplayCaseOutcome{CaseID: r.CaseID, Label: replayLabelClass(r.Label), Decision: replayDecision(r)}
		c.Correct = c.Decision == c.Label
		if cite := r.Citation; cite != nil {
			c.Citation = AIEvaluationReplayCitationOutcome{
				Scored: true, Cited: cite.Cited, Valid: cite.Valid, Invalid: cite.Invalid, Duplicate: cite.Duplicate,
				Relevant: cite.Relevant, Incidental: cite.Incidental, RequiredCited: cite.RequiredCited,
				Complete: cite.Complete, StrictPass: cite.StrictPass,
			}
			outcome.Tally.Citations.RequiredFacts += len(cite.Required)
		}
		outcome.Cases = append(outcome.Cases, c)
	}
	sort.Slice(outcome.Cases, func(i, j int) bool { return outcome.Cases[i].CaseID < outcome.Cases[j].CaseID })
	requiredFacts := outcome.Tally.Citations.RequiredFacts
	outcome.Tally = tallyReplayCases(outcome.Cases)
	outcome.Tally.Citations.RequiredFacts = requiredFacts
	return outcome
}

func newReplayTally() AIEvaluationReplayTally {
	return AIEvaluationReplayTally{Classes: map[string]AIEvaluationReplayClassTally{
		aiEvaluationClassSound: {}, aiEvaluationClassRefuted: {}, aiEvaluationClassUncertain: {},
	}}
}

func tallyReplayCases(cases []AIEvaluationReplayCaseOutcome) AIEvaluationReplayTally {
	t := newReplayTally()
	for _, c := range cases {
		t.Cases++
		switch c.Decision {
		case aiEvaluationDecisionMissed:
			t.Missing++
		case aiEvaluationDecisionBad:
			t.Invalid++
		default:
			t.Decided++
		}
		if c.Correct {
			t.Correct++
		}
		if c.Label == aiEvaluationClassSound {
			t.AlwaysSoundCorrect++
		}
		label := t.Classes[c.Label]
		label.Support++
		if c.Correct {
			label.Correct++
		}
		t.Classes[c.Label] = label
		if predicted, ok := t.Classes[c.Decision]; ok {
			predicted.Predicted++
			t.Classes[c.Decision] = predicted
		}
		if cite := c.Citation; cite.Scored {
			t.Citations.Cases++
			t.Citations.Citations += cite.Cited
			t.Citations.Valid += cite.Valid
			t.Citations.Invalid += cite.Invalid
			t.Citations.Duplicate += cite.Duplicate
			t.Citations.Relevant += cite.Relevant
			t.Citations.Incidental += cite.Incidental
			t.Citations.RequiredCited += cite.RequiredCited
			if cite.Complete {
				t.Citations.CompleteCases++
			}
			if cite.StrictPass {
				t.Citations.StrictPasses++
			}
		}
	}
	return t
}

func sumReplayTallies(rounds []AIEvaluationReplayRoundOutcome) AIEvaluationReplayTally {
	total := newReplayTally()
	for _, r := range rounds {
		t := r.Tally
		total.Cases += t.Cases
		total.Decided += t.Decided
		total.Missing += t.Missing
		total.Invalid += t.Invalid
		total.Correct += t.Correct
		total.AlwaysSoundCorrect += t.AlwaysSoundCorrect
		for class, c := range t.Classes {
			sum := total.Classes[class]
			sum.Support += c.Support
			sum.Predicted += c.Predicted
			sum.Correct += c.Correct
			total.Classes[class] = sum
		}
		total.Citations.Cases += t.Citations.Cases
		total.Citations.Citations += t.Citations.Citations
		total.Citations.Valid += t.Citations.Valid
		total.Citations.Invalid += t.Citations.Invalid
		total.Citations.Duplicate += t.Citations.Duplicate
		total.Citations.Relevant += t.Citations.Relevant
		total.Citations.Incidental += t.Citations.Incidental
		total.Citations.RequiredFacts += t.Citations.RequiredFacts
		total.Citations.RequiredCited += t.Citations.RequiredCited
		total.Citations.CompleteCases += t.Citations.CompleteCases
		total.Citations.StrictPasses += t.Citations.StrictPasses
	}
	return total
}

// checkReplayCitations confirms the per-case outcomes add up to the evaluator's own citation
// metrics, so the replay cannot drift from what the evaluation report states.
func checkReplayCitations(t AIEvaluationReplayCitationTally, m *AIEvaluationCitationMetrics) error {
	if m == nil {
		if t != (AIEvaluationReplayCitationTally{}) {
			return fmt.Errorf("replayed citation outcomes have no evaluator citation metrics")
		}
		return nil
	}
	got := [...]int{t.Cases, t.Citations, t.Valid, t.Invalid, t.Duplicate, t.Relevant, t.Incidental, t.RequiredFacts, t.RequiredCited, t.CompleteCases, t.StrictPasses}
	want := [...]int{m.Cases, m.Citations, m.Valid, m.Invalid, m.Duplicate, m.Relevant, m.Incidental, m.RequiredFacts, m.RequiredCited, m.CompleteCases, m.StrictPasses}
	if got != want {
		return fmt.Errorf("replayed citation outcomes %v do not add up to the evaluator metrics %v", got, want)
	}
	return nil
}

// checkReplayDecisions confirms the per-case outcomes add up to the evaluator's own decisions block,
// class by class, so the replay and the evaluation report cannot disagree about what was predicted.
func checkReplayDecisions(t AIEvaluationReplayTally, d *AIEvaluationDecisionMetrics) error {
	if d == nil {
		return fmt.Errorf("the evaluation report has no decisions block to reconcile against")
	}
	got := [...]int{t.Cases, t.Decided, t.Missing, t.Invalid, t.Correct}
	want := [...]int{d.Total, d.Decided, d.Missing, d.Invalid, d.Correct}
	if got != want {
		return fmt.Errorf("replayed cases, decided, missing, invalid and correct %v do not match the evaluator decisions %v", got, want)
	}
	if len(t.Classes) != len(d.Classes) {
		return fmt.Errorf("replayed classes %d do not match the evaluator decision classes %d", len(t.Classes), len(d.Classes))
	}
	for class, c := range t.Classes {
		e, ok := d.Classes[class]
		if !ok {
			return fmt.Errorf("replayed class %q is not in the evaluator decisions", class)
		}
		if c.Support != e.Support || c.Predicted != e.Predicted || c.Correct != e.Correct {
			return fmt.Errorf("replayed class %q support, predicted and correct %d/%d/%d do not match the evaluator decisions %d/%d/%d",
				class, c.Support, c.Predicted, c.Correct, e.Support, e.Predicted, e.Correct)
		}
	}
	return nil
}

// reconcileReplay lists every difference between a replay and the frozen expectation, in a fixed
// order. Comparison is by round and case identifier, so the order of either side does not matter.
func reconcileReplay(report AIEvaluationReplayReport, expected AIEvaluationReplayExpected) []string {
	mismatches := []string{}
	if report.RubricSHA256 != expected.RubricSHA256 {
		mismatches = append(mismatches, fmt.Sprintf("rubric_sha256: frozen %q, replayed %q", expected.RubricSHA256, report.RubricSHA256))
	}
	frozen := make(map[string]AIEvaluationReplayRoundOutcome, len(expected.Rounds))
	for _, r := range expected.Rounds {
		frozen[r.Round] = r
	}
	for _, replayed := range report.Rounds {
		want, ok := frozen[replayed.Round]
		if !ok {
			mismatches = append(mismatches, fmt.Sprintf("round %s: no frozen outcome", replayed.Round))
			continue
		}
		delete(frozen, replayed.Round)
		wantCases := make(map[string]AIEvaluationReplayCaseOutcome, len(want.Cases))
		for _, c := range want.Cases {
			wantCases[c.CaseID] = c
		}
		for _, got := range replayed.Cases {
			w, ok := wantCases[got.CaseID]
			if !ok {
				mismatches = append(mismatches, fmt.Sprintf("round %s case %s: no frozen outcome", replayed.Round, got.CaseID))
				continue
			}
			delete(wantCases, got.CaseID)
			if w != got {
				mismatches = append(mismatches, fmt.Sprintf("round %s case %s: frozen %s, replayed %s", replayed.Round, got.CaseID, compactJSON(w), compactJSON(got)))
			}
		}
		for _, id := range sortedKeys(wantCases) {
			mismatches = append(mismatches, fmt.Sprintf("round %s case %s: frozen but not replayed", replayed.Round, id))
		}
		if !reflect.DeepEqual(want.Tally, replayed.Tally) {
			mismatches = append(mismatches, fmt.Sprintf("round %s tally: frozen %s, replayed %s", replayed.Round, compactJSON(want.Tally), compactJSON(replayed.Tally)))
		}
	}
	for _, id := range sortedKeys(frozen) {
		mismatches = append(mismatches, fmt.Sprintf("round %s: frozen but not replayed", id))
	}
	if !reflect.DeepEqual(expected.Totals, report.Totals) {
		mismatches = append(mismatches, fmt.Sprintf("totals: frozen %s, replayed %s", compactJSON(expected.Totals), compactJSON(report.Totals)))
	}
	return mismatches
}

func compactJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%+v", v)
	}
	return string(b)
}
