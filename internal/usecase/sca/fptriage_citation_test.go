package sca

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The evaluator supplies these identifiers for every synthetic case below: the finding identity,
// CWE, scope and source location from the finding, plus the case framework.
const (
	citeIdentity = "ev:finding_identity"
	citeCWE      = "ev:cwe"
	citeScope    = "ev:scope"
	citeLocation = "ev:source_location"
	citeFrame    = "ev:framework"
)

// citationTriager returns a fixed verdict and citation list per case. A case absent from citations
// gets no critique at all, which is how a missing verdict reaches the evaluator.
type citationTriager struct {
	citations map[string][]string
	verdicts  map[string]string
}

func (t citationTriager) Triage(ctx context.Context, candidates []finding.Finding, model string) []ports.AICritique {
	return t.TriageWithEvidence(ctx, candidates, model, nil)
}

func (t citationTriager) TriageWithEvidence(_ context.Context, candidates []finding.Finding, _ string, evidence map[string][]ports.AITriageEvidenceToken) []ports.AICritique {
	out := make([]ports.AICritique, 0, len(candidates))
	for _, candidate := range candidates {
		id := strings.TrimPrefix(candidate.DedupKey, "ai-eval:")
		cites, ok := t.citations[id]
		if !ok {
			continue
		}
		verdict := "sound"
		if v, set := t.verdicts[id]; set {
			verdict = v
		}
		out = append(out, ports.AICritique{
			DedupKey: candidate.DedupKey, Verdict: verdict, Driver: "attacker_controlled", Confidence: 90,
			ProposerModel: "fixture-proposer", ProposerProvider: "fixture-provider", ProposerModelFamily: "fixture-proposer",
			VerifierModel: "fixture-verifier", VerifierProvider: "fixture-provider", VerifierModelFamily: "fixture-verifier",
			IndependencePolicy: ports.AIIndependenceModelFamily, PromptVersion: "fp-triage-v3",
			ContextEvidence: append([]ports.AITriageEvidenceToken(nil), evidence[candidate.DedupKey]...),
			EvidenceTokens:  append([]string(nil), cites...),
		})
	}
	return out
}

func citationRun() AIEvaluationRun {
	return AIEvaluationRun{
		ProposerProvider: "fixture-provider", ProposerModel: "fixture-proposer",
		VerifierProvider: "fixture-provider", VerifierModel: "fixture-verifier",
		IndependencePolicy: ports.AIIndependenceModelFamily,
		PromptVersion:      "fp-triage-v3", PolicyVersion: aiTriagePolicyVersion,
	}
}

func citationCase(id string, label AIEvaluationLabel, required, relevant []string) AIEvaluationCase {
	return AIEvaluationCase{
		ID: id, Label: label, Language: "go", Framework: "stdlib", Kind: finding.KindSAST,
		Severity: shared.SeverityMedium, CWE: "CWE-79", Title: "Synthetic citation case " + id,
		Description: "Synthetic case for citation scoring.", File: "citation/" + id + ".go", Line: 1,
		Source: "package citation\n", RequiredEvidence: required, RelevantEvidence: relevant,
	}
}

func citationDataset(cases ...AIEvaluationCase) AIEvaluationDataset {
	return AIEvaluationDataset{
		SchemaVersion: aiEvaluationDatasetSchema, Version: "citation-fixture-v1",
		Provenance: "Synthetic citation rubric fixture", Reviewer: "fixture-reviewer", Cases: cases,
	}
}

// recordedRoundFixture rebuilds the shape of one recorded evaluation round: nine cases, one without a
// verdict, 33 citations that all name supplied evidence, 17 relevant and 16 incidental, eight cases
// citing every required fact, and no strict pass.
func recordedRoundFixture() (AIEvaluationDataset, citationTriager) {
	labels := []AIEvaluationLabel{
		AIEvaluationTruePositive, AIEvaluationFalsePositive, AIEvaluationUncertain,
		AIEvaluationTruePositive, AIEvaluationFalsePositive, AIEvaluationUncertain,
		AIEvaluationTruePositive, AIEvaluationFalsePositive, AIEvaluationUncertain,
	}
	required := []string{citeCWE, citeLocation}
	cases := make([]AIEvaluationCase, 0, len(labels))
	citations := map[string][]string{}
	for i, label := range labels {
		id := fmt.Sprintf("round-case-%d", i+1)
		relevant := []string(nil)
		if i == 0 {
			relevant = []string{citeFrame}
		}
		cases = append(cases, citationCase(id, label, required, relevant))
		if i == len(labels)-1 {
			continue // no verdict for the ninth case
		}
		cites := []string{citeCWE, citeLocation, citeScope, citeIdentity}
		if i == 0 {
			cites = append(cites, citeFrame)
		}
		citations[id] = cites
	}
	return citationDataset(cases...), citationTriager{citations: citations}
}

func TestEvaluateFPTriageCitationsReconcileRecordedRound(t *testing.T) {
	dataset, triager := recordedRoundFixture()
	var firstRunID string
	for round := 1; round <= 3; round++ {
		report, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), triager)
		if err != nil {
			t.Fatalf("round %d: EvaluateFPTriage: %v", round, err)
		}
		if err := report.Validate(); err != nil {
			t.Fatalf("round %d: report.Validate: %v", round, err)
		}
		m := report.Citations
		if m == nil {
			t.Fatalf("round %d: citation metrics missing", round)
		}
		got := [...]int{m.Cases, m.VerdictCases, m.Citations, m.Valid, m.Invalid, m.Duplicate, m.Relevant, m.Incidental, m.CompleteCases, m.StrictPasses, m.CasesWithNoise}
		want := [...]int{9, 8, 33, 33, 0, 0, 17, 16, 8, 0, 8}
		if got != want {
			t.Fatalf("round %d: counters = %v, want %v", round, got, want)
		}
		if m.Validity == nil || *m.Validity != 1 || m.Relevance == nil || *m.Relevance != 17.0/33.0 ||
			m.Completeness == nil || *m.Completeness != 8.0/9.0 || m.StrictPassRate == nil || *m.StrictPassRate != 0 {
			t.Fatalf("round %d: rates = %+v", round, m)
		}
		missing := report.Results[len(report.Results)-1]
		if missing.Covered || missing.Citation == nil || missing.Citation.Complete || missing.Citation.StrictPass || missing.Citation.Cited != 0 {
			t.Fatalf("round %d: the case without a verdict must stay in the denominator unscored: %+v", round, missing.Citation)
		}
		if firstRunID == "" {
			firstRunID = report.RunID
		} else if report.RunID != firstRunID {
			t.Fatalf("round %d: run id drifted on identical input", round)
		}
	}
}

func TestFPTriageScoreCitationStrictControls(t *testing.T) {
	rubric := AIEvaluationCitation{
		Required:         []string{citeCWE, citeLocation},
		RelevantOptional: []string{citeFrame},
		Supplied:         []string{citeCWE, citeFrame, citeIdentity, citeScope, citeLocation},
		CitationSource:   citationSourceCritique,
	}
	slices.Sort(rubric.Supplied)
	sound := ports.AICritique{Verdict: "sound", Driver: "attacker_controlled", Confidence: 90}
	tests := []struct {
		name         string
		covered      bool
		verdict      string
		cites        []string
		wantComplete bool
		wantStrict   bool
	}{
		{name: "clean case with every required fact", covered: true, cites: []string{citeCWE, citeLocation}, wantComplete: true, wantStrict: true},
		{name: "adding a relevant optional fact keeps the pass", covered: true, cites: []string{citeLocation, citeFrame, citeCWE}, wantComplete: true, wantStrict: true},
		{name: "missing a required fact", covered: true, cites: []string{citeCWE}},
		{name: "incidental reference", covered: true, cites: []string{citeCWE, citeLocation, citeScope}, wantComplete: true},
		{name: "duplicated identifier", covered: true, cites: []string{citeCWE, citeLocation, citeCWE}, wantComplete: true},
		{name: "unknown identifier", covered: true, cites: []string{citeCWE, citeLocation, "ev:invented"}, wantComplete: true},
		{name: "empty identifier", covered: true, cites: []string{citeCWE, citeLocation, ""}, wantComplete: true},
		{name: "padded identifier", covered: true, cites: []string{citeCWE, " " + citeLocation}},
		{name: "empty citation set", covered: true, cites: nil},
		{name: "missing verdict", covered: false, cites: nil},
		{name: "invalid verdict with perfect citations", covered: true, verdict: "maybe", cites: []string{citeCWE, citeLocation}, wantComplete: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			critique := sound
			if tt.verdict != "" {
				critique.Verdict = tt.verdict
			}
			critique.EvidenceTokens = tt.cites
			got := scoreCitation(rubric, tt.covered, critique)
			if got.Complete != tt.wantComplete || got.StrictPass != tt.wantStrict {
				t.Fatalf("complete=%v strict=%v, want complete=%v strict=%v (%+v)", got.Complete, got.StrictPass, tt.wantComplete, tt.wantStrict, got)
			}
			if got.Valid+got.Invalid+got.Duplicate != got.Cited || got.Relevant+got.Incidental != got.Valid {
				t.Fatalf("counters do not partition the citations: %+v", got)
			}
		})
	}
}

func TestEvaluateFPTriageCitationsIgnoreOrderAndDetectRubricChanges(t *testing.T) {
	dataset, triager := recordedRoundFixture()
	base, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), triager)
	if err != nil {
		t.Fatalf("EvaluateFPTriage: %v", err)
	}

	reordered := dataset
	reordered.Cases = slices.Clone(dataset.Cases)
	slices.Reverse(reordered.Cases)
	reversedCites := citationTriager{citations: map[string][]string{}}
	for id, cites := range triager.citations {
		c := slices.Clone(cites)
		slices.Reverse(c)
		reversedCites.citations[id] = c
	}
	shuffled, err := EvaluateFPTriage(context.Background(), reordered, citationRun(), reversedCites)
	if err != nil {
		t.Fatalf("EvaluateFPTriage reordered: %v", err)
	}
	if !jsonEqual(t, base.Citations, shuffled.Citations) {
		t.Fatalf("reordering cases or citations changed citation metrics:\n%+v\n%+v", base.Citations, shuffled.Citations)
	}

	relabelled := dataset
	relabelled.Cases = slices.Clone(dataset.Cases)
	relabelled.Cases[1].Label = AIEvaluationTruePositive
	changedLabel, err := EvaluateFPTriage(context.Background(), relabelled, citationRun(), triager)
	if err != nil {
		t.Fatalf("EvaluateFPTriage relabelled: %v", err)
	}
	rubricChanged := dataset
	rubricChanged.Cases = slices.Clone(dataset.Cases)
	rubricChanged.Cases[2].RelevantEvidence = []string{citeScope}
	changedRubric, err := EvaluateFPTriage(context.Background(), rubricChanged, citationRun(), triager)
	if err != nil {
		t.Fatalf("EvaluateFPTriage rubric changed: %v", err)
	}
	for name, other := range map[string]AIEvaluationReport{"label": changedLabel, "rubric": changedRubric} {
		if other.Citations.RubricSHA256 == base.Citations.RubricSHA256 || other.RunID == base.RunID {
			t.Fatalf("a changed %s must produce a distinct rubric digest and run id", name)
		}
	}
}

func TestEvaluateFPTriageWithoutRubricKeepsReportShape(t *testing.T) {
	dataset := loadGoldenEvaluationDataset(t)
	report, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), fixtureEvaluationTriager{})
	if err != nil {
		t.Fatalf("EvaluateFPTriage: %v", err)
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if report.Citations != nil || strings.Contains(string(b), `"citation`) {
		t.Fatalf("a dataset without a citation rubric must not grow citation fields")
	}
}

func TestAIEvaluationDatasetRejectsMalformedCitationRubric(t *testing.T) {
	tests := []struct {
		name     string
		required []string
		relevant []string
	}{
		{name: "relevant without required", relevant: []string{citeFrame}},
		{name: "empty identifier", required: []string{""}},
		{name: "padded identifier", required: []string{" " + citeCWE}},
		{name: "duplicate within required", required: []string{citeCWE, citeCWE}},
		{name: "duplicate across lists", required: []string{citeCWE}, relevant: []string{citeCWE}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := citationDataset(citationCase("bad", AIEvaluationTruePositive, tt.required, tt.relevant)).Validate(); err == nil {
				t.Fatal("malformed rubric was accepted")
			}
		})
	}
}

// countingTriager counts triage calls, so a test can prove a dataset error stops before any model call.
type countingTriager struct {
	citationTriager
	calls *int
}

func (t countingTriager) Triage(ctx context.Context, candidates []finding.Finding, model string) []ports.AICritique {
	*t.calls++
	return t.citationTriager.Triage(ctx, candidates, model)
}

func (t countingTriager) TriageWithEvidence(ctx context.Context, candidates []finding.Finding, model string, evidence map[string][]ports.AITriageEvidenceToken) []ports.AICritique {
	*t.calls++
	return t.citationTriager.TriageWithEvidence(ctx, candidates, model, evidence)
}

func TestEvaluateFPTriageRejectsRubricNamingUnsuppliedEvidence(t *testing.T) {
	// The bad rubric is on the second case, so a per-case check after triage would still call once.
	dataset := citationDataset(
		citationCase("supplied", AIEvaluationTruePositive, []string{citeCWE}, nil),
		citationCase("unsupplied", AIEvaluationTruePositive, []string{"ev:taint_path"}, nil),
	)
	calls := 0
	triager := countingTriager{citationTriager: citationTriager{citations: map[string][]string{"supplied": {citeCWE}, "unsupplied": {citeCWE}}}, calls: &calls}
	if _, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), triager); err == nil || !strings.Contains(err.Error(), "does not supply") {
		t.Fatalf("rubric naming unsupplied evidence: err = %v", err)
	}
	if calls != 0 {
		t.Fatalf("triager called %d times before the rubric was rejected, want 0", calls)
	}
}

func TestAIEvaluationReportRejectsTamperedCitationScores(t *testing.T) {
	dataset, triager := recordedRoundFixture()
	report, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), triager)
	if err != nil {
		t.Fatalf("EvaluateFPTriage: %v", err)
	}
	tests := []struct {
		name   string
		tamper func(*AIEvaluationReport)
	}{
		{name: "critique citations changed under a stored score", tamper: func(r *AIEvaluationReport) {
			r.Results[0].Critique.EvidenceTokens = []string{citeCWE}
		}},
		{name: "forged per-case strict pass", tamper: func(r *AIEvaluationReport) {
			r.Results[0].Citation.StrictPass = true
			r.Citations = evaluationCitationMetrics(r.Results)
		}},
		{name: "forged aggregate strict passes", tamper: func(r *AIEvaluationReport) {
			r.Citations.StrictPasses = 1
		}},
		{name: "rubric names unsupplied evidence", tamper: func(r *AIEvaluationReport) {
			rescoreWithRubric(r, 1, []string{citeCWE, "ev:taint_path"})
		}},
		{name: "unsorted rubric", tamper: func(r *AIEvaluationReport) {
			rescoreWithRubric(r, 1, []string{citeLocation, citeCWE})
		}},
		{name: "identifier both required and optional", tamper: func(r *AIEvaluationReport) {
			rubric := *r.Results[1].Citation
			rubric.RelevantOptional = []string{citeCWE}
			scored := scoreCitation(rubric, r.Results[1].Covered, r.Results[1].Critique)
			r.Results[1].Citation = &scored
			r.Citations = evaluationCitationMetrics(r.Results)
		}},
		{name: "rubric over the identifier limit", tamper: func(r *AIEvaluationReport) {
			required := make([]string, 0, maxAIEvaluationRubricIDs+1)
			for i := 0; i <= maxAIEvaluationRubricIDs; i++ {
				required = append(required, fmt.Sprintf("ev:id%03d", i))
			}
			rescoreWithRubric(r, 1, required)
		}},
		{name: "unknown citation source", tamper: func(r *AIEvaluationReport) {
			r.Results[1].Citation.CitationSource = "guess"
			scored := scoreCitation(*r.Results[1].Citation, r.Results[1].Covered, r.Results[1].Critique)
			r.Results[1].Citation = &scored
			r.Citations = evaluationCitationMetrics(r.Results)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tampered := cloneReport(t, report)
			tt.tamper(&tampered)
			// Re-sign the tampered content so only the citation checks can reject it.
			tampered.RunID = evaluationRunID(tampered)
			if err := tampered.Validate(); err == nil || !strings.Contains(err.Error(), "citation") {
				t.Fatalf("tampered report: err = %v, want a citation error", err)
			}
		})
	}
}

// rescoreWithRubric swaps a stored rubric and rewrites every derived score to match, so the record
// is internally consistent and only the rubric shape checks can reject it.
func rescoreWithRubric(r *AIEvaluationReport, i int, required []string) {
	rubric := *r.Results[i].Citation
	rubric.Required = required
	scored := scoreCitation(rubric, r.Results[i].Covered, r.Results[i].Critique)
	r.Results[i].Citation = &scored
	r.Citations = evaluationCitationMetrics(r.Results)
}

func cloneReport(t *testing.T, r AIEvaluationReport) AIEvaluationReport {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out AIEvaluationReport
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

func jsonEqual(t *testing.T, a, b any) bool {
	t.Helper()
	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(ja) == string(jb)
}
