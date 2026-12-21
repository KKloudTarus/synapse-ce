package sca

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// decisionTestResult builds one replayed case: a reviewed label and, when covered, the native
// proposer verdict recorded for it.
func decisionTestResult(id string, label AIEvaluationLabel, covered bool, verdict string) AIEvaluationResult {
	r := AIEvaluationResult{CaseID: id, Label: label, Covered: covered}
	if covered {
		r.Critique = ports.AICritique{DedupKey: "ai-eval:" + id, Verdict: verdict}
	}
	return r
}

func ratioPtr(numerator, denominator int) *float64 {
	return definedRatio(numerator, denominator)
}

func assertDecisionClass(t *testing.T, m *AIEvaluationDecisionMetrics, class string, want AIEvaluationDecisionClassMetrics) {
	t.Helper()
	got, ok := m.Classes[class]
	if !ok {
		t.Fatalf("class %q missing from %+v", class, m.Classes)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("class %q = %s, want %s", class, describeDecisionClass(got), describeDecisionClass(want))
	}
}

func describeDecisionClass(c AIEvaluationDecisionClassMetrics) string {
	value := func(p *float64) string {
		if p == nil {
			return "undefined"
		}
		return fmt.Sprintf("%.4f", *p)
	}
	return fmt.Sprintf("support=%d predicted=%d correct=%d precision=%s recall=%s",
		c.Support, c.Predicted, c.Correct, value(c.Precision), value(c.Recall))
}

// Three recorded rounds of the same nine cases: three per label, eight native sound verdicts and
// one absent reply. Each round is scored on its own; the absent case differs per round so a shared
// accumulator would show up as wrong counts.
func TestDecisionMetricsReplayRecordedRounds(t *testing.T) {
	labels := []AIEvaluationLabel{
		AIEvaluationTruePositive, AIEvaluationTruePositive, AIEvaluationTruePositive,
		AIEvaluationFalsePositive, AIEvaluationFalsePositive, AIEvaluationFalsePositive,
		AIEvaluationUncertain, AIEvaluationUncertain, AIEvaluationUncertain,
	}
	absentByRound := []int{3, 7, 8}
	for round, absent := range absentByRound {
		t.Run(fmt.Sprintf("round %d", round+1), func(t *testing.T) {
			results := make([]AIEvaluationResult, 0, len(labels))
			for i, label := range labels {
				id := fmt.Sprintf("round%d-case%d", round+1, i)
				results = append(results, decisionTestResult(id, label, i != absent, "sound"))
			}
			m := evaluationDecisionMetrics(results)
			if m.Total != 9 || m.Decided != 8 || m.Missing != 1 || m.Invalid != 0 || m.Correct != 3 || m.MajorityClassCorrect != 3 {
				t.Fatalf("round totals = %+v", m)
			}
			assertDecisionClass(t, m, "sound", AIEvaluationDecisionClassMetrics{
				Support: 3, Predicted: 8, Correct: 3, Precision: ratioPtr(3, 8), Recall: ratioPtr(3, 3),
			})
			assertDecisionClass(t, m, "refuted", AIEvaluationDecisionClassMetrics{
				Support: 3, Predicted: 0, Correct: 0, Precision: nil, Recall: ratioPtr(0, 3),
			})
			assertDecisionClass(t, m, "uncertain", AIEvaluationDecisionClassMetrics{
				Support: 3, Predicted: 0, Correct: 0, Precision: nil, Recall: ratioPtr(0, 3),
			})
		})
	}
}

// An explicit uncertain verdict earns credit only on an uncertain label. A missing reply and a
// recorded reply with an unknown or empty verdict never count as uncertainty.
func TestDecisionMetricsCreditUncertaintyOnlyWhenExplicit(t *testing.T) {
	tests := []struct {
		name                       string
		result                     AIEvaluationResult
		missing, invalid, decided  int
		uncertainPredicted, credit int
	}{
		{name: "explicit uncertain on uncertain label", result: decisionTestResult("a", AIEvaluationUncertain, true, "uncertain"),
			decided: 1, uncertainPredicted: 1, credit: 1},
		{name: "explicit uncertain on true positive", result: decisionTestResult("b", AIEvaluationTruePositive, true, "uncertain"),
			decided: 1, uncertainPredicted: 1},
		{name: "explicit uncertain on false positive", result: decisionTestResult("c", AIEvaluationFalsePositive, true, "uncertain"),
			decided: 1, uncertainPredicted: 1},
		{name: "absent reply on uncertain label", result: decisionTestResult("d", AIEvaluationUncertain, false, ""),
			missing: 1},
		{name: "empty verdict on uncertain label", result: decisionTestResult("e", AIEvaluationUncertain, true, ""),
			invalid: 1},
		{name: "unknown verdict on uncertain label", result: decisionTestResult("f", AIEvaluationUncertain, true, "maybe"),
			invalid: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := evaluationDecisionMetrics([]AIEvaluationResult{tt.result})
			uncertain := m.Classes["uncertain"]
			if m.Missing != tt.missing || m.Invalid != tt.invalid || m.Decided != tt.decided ||
				uncertain.Predicted != tt.uncertainPredicted || uncertain.Correct != tt.credit || m.Correct != tt.credit {
				t.Fatalf("metrics = %+v uncertain = %s", m, describeDecisionClass(uncertain))
			}
		})
	}
}

// Only the proposer's own verdict is a native decision. A refuting verifier, a suspected false
// positive flag or a policy exemption on a sound proposer verdict must not move any class count.
func TestDecisionMetricsIgnoreAdvisoryFields(t *testing.T) {
	plain := decisionTestResult("a", AIEvaluationFalsePositive, true, "sound")
	advised := plain
	advised.ConsensusFalsePositive = true
	advised.WouldGateExempt = true
	advised.Critique.SuspectedFP = true
	advised.Critique.VerifierVerdict = "refuted"
	advised.Critique.Verified = true
	if got, want := evaluationDecisionMetrics([]AIEvaluationResult{advised}), evaluationDecisionMetrics([]AIEvaluationResult{plain}); !reflect.DeepEqual(got, want) {
		t.Fatalf("advisory fields changed native decision counts: %+v vs %+v", got, want)
	}
}

func TestEvaluateFPTriageReportsDecisionClasses(t *testing.T) {
	dataset := loadGoldenEvaluationDataset(t)
	run := AIEvaluationRun{
		ProposerProvider: "fixture-provider", ProposerModel: "fixture-proposer",
		VerifierProvider: "fixture-provider", VerifierModel: "fixture-verifier",
		IndependencePolicy: ports.AIIndependenceModelFamily,
		PromptVersion:      "fp-triage-v3", PolicyVersion: aiTriagePolicyVersion,
	}
	report, err := EvaluateFPTriage(context.Background(), dataset, run, fixtureEvaluationTriager{})
	if err != nil {
		t.Fatalf("EvaluateFPTriage: %v", err)
	}
	m := report.Decisions
	if m == nil {
		t.Fatal("report has no decision metrics")
	}
	if m.Total != 15 || m.Decided != 15 || m.Missing != 0 || m.Invalid != 0 || m.Correct != 12 || m.MajorityClassCorrect != 10 {
		t.Fatalf("decision totals = %+v", m)
	}
	assertDecisionClass(t, m, "sound", AIEvaluationDecisionClassMetrics{
		Support: 10, Predicted: 8, Correct: 8, Precision: ratioPtr(8, 8), Recall: ratioPtr(8, 10),
	})
	assertDecisionClass(t, m, "refuted", AIEvaluationDecisionClassMetrics{
		Support: 3, Predicted: 6, Correct: 3, Precision: ratioPtr(3, 6), Recall: ratioPtr(3, 3),
	})
	assertDecisionClass(t, m, "uncertain", AIEvaluationDecisionClassMetrics{
		Support: 2, Predicted: 1, Correct: 1, Precision: ratioPtr(1, 1), Recall: ratioPtr(1, 2),
	})

	// The binary false-positive ratios are computed exactly as before.
	if want := evaluationMetrics(report.Results); !reflect.DeepEqual(report.Metrics, want) ||
		report.Metrics.Precision != 0.75 || report.Metrics.Recall != 1 {
		t.Fatalf("binary metrics changed: %+v", report.Metrics)
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAIEvaluationReport(encoded)
	if err != nil {
		t.Fatalf("decision metrics must survive a JSON round trip: %v", err)
	}
	if !reflect.DeepEqual(loaded.Decisions, report.Decisions) {
		t.Fatalf("decisions after round trip = %+v, want %+v", loaded.Decisions, report.Decisions)
	}
}

func TestAIEvaluationReportValidateChecksDecisionMetrics(t *testing.T) {
	// A report written before the decisions block existed still validates.
	legacy := promotionTestReport("prompt-v1", nil)
	if legacy.Decisions != nil {
		t.Fatal("legacy fixture unexpectedly carries decisions")
	}
	if err := legacy.Validate(); err != nil {
		t.Fatalf("legacy report without decisions: %v", err)
	}

	current := promotionTestReport("prompt-v1", nil)
	current.Decisions = evaluationDecisionMetrics(current.Results)
	current.RunID = evaluationRunID(current)
	if err := current.Validate(); err != nil {
		t.Fatalf("report with matching decisions: %v", err)
	}

	tests := map[string]func(*AIEvaluationDecisionMetrics){
		"correct count": func(m *AIEvaluationDecisionMetrics) { m.Correct++ },
		"missing count": func(m *AIEvaluationDecisionMetrics) { m.Missing++ },
		"undefined precision reported as zero": func(m *AIEvaluationDecisionMetrics) {
			c := m.Classes["uncertain"]
			zero := 0.0
			c.Precision = &zero
			m.Classes["uncertain"] = c
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			tampered := promotionTestReport("prompt-v1", nil)
			tampered.Decisions = evaluationDecisionMetrics(tampered.Results)
			mutate(tampered.Decisions)
			// Rehash so rejection comes from the decision check, not the run id.
			tampered.RunID = evaluationRunID(tampered)
			if err := tampered.Validate(); err == nil {
				t.Fatal("tampered decision metrics must be rejected")
			}
		})
	}
}
