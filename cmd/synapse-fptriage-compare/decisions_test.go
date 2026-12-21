package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// TestRunRefusesTamperedDecisionMetrics runs the comparison command on a candidate whose decisions
// block no longer matches its own results. The command must refuse the file before it compares or
// writes anything, the same way it refuses tampered binary metrics.
func TestRunRefusesTamperedDecisionMetrics(t *testing.T) {
	baseline := comparisonFixtureReport(t, "prompt-v1", false)
	candidate := comparisonFixtureReport(t, "prompt-v2", false)
	if candidate.Decisions == nil {
		t.Fatal("a new evaluation report must carry the decisions block")
	}
	tampered := *candidate.Decisions
	tampered.Correct++
	candidate.Decisions = &tampered

	baselinePath := writeFixtureReport(t, "baseline.json", baseline)
	candidatePath := writeFixtureReport(t, "candidate.json", candidate)
	outputPath := filepath.Join(t.TempDir(), "comparison.json")

	err := run(baselinePath, candidatePath, outputPath, sca.DefaultAIEvaluationPromotionPolicy(), true)
	if err == nil || !strings.Contains(err.Error(), "decision metrics do not match") {
		t.Fatalf("tampered decisions error = %v", err)
	}
	if _, statErr := os.Stat(outputPath); !os.IsNotExist(statErr) {
		t.Fatalf("a refused candidate must not produce comparison evidence: %v", statErr)
	}
}

// TestRunComparesABaselineWrittenBeforeTheDecisionsBlock keeps stored baselines usable: a report
// written before the decisions block existed has no such block and a run id over the older content,
// and the command must still accept it next to a candidate that carries the block.
func TestRunComparesABaselineWrittenBeforeTheDecisionsBlock(t *testing.T) {
	baseline := withoutDecisions(t, comparisonFixtureReport(t, "prompt-v1", false))
	candidate := comparisonFixtureReport(t, "prompt-v2", false)
	baselinePath := writeFixtureReport(t, "baseline.json", baseline)
	candidatePath := writeFixtureReport(t, "candidate.json", candidate)

	raw, err := os.ReadFile(baselinePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"decisions"`) {
		t.Fatal("the legacy baseline fixture still carries a decisions block")
	}

	outputPath := filepath.Join(t.TempDir(), "comparison.json")
	if err := run(baselinePath, candidatePath, outputPath, sca.DefaultAIEvaluationPromotionPolicy(), true); err != nil {
		t.Fatalf("run with a legacy baseline: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	var comparison sca.AIEvaluationComparison
	if err := json.Unmarshal(data, &comparison); err != nil {
		t.Fatal(err)
	}
	if comparison.Status != "review_required" || comparison.ComparisonID == "" {
		t.Fatalf("comparison = %+v", comparison)
	}
}

// withoutDecisions rebuilds a report as an older release wrote it: no decisions block, and the run id
// recomputed the way the report canonicalises it (results ordered by case id, run id blank).
func withoutDecisions(t *testing.T, report sca.AIEvaluationReport) sca.AIEvaluationReport {
	t.Helper()
	report.Decisions = nil
	report.RunID = ""
	canonical := report
	canonical.Results = append([]sca.AIEvaluationResult(nil), report.Results...)
	sort.SliceStable(canonical.Results, func(i, j int) bool { return canonical.Results[i].CaseID < canonical.Results[j].CaseID })
	b, err := json.Marshal(canonical)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	report.RunID = hex.EncodeToString(sum[:])
	if _, err := sca.LoadAIEvaluationReport(mustMarshal(t, report)); err != nil {
		t.Fatalf("legacy report fixture does not validate: %v", err)
	}
	return report
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
