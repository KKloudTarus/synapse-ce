package projectuc

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestImportAnalysisBoundsEngineOutcomes(t *testing.T) {
	valid := completedEngine("sast")
	many := make([]scanrun.EngineOutcome, 65)
	for i := range many {
		many[i] = completedEngine(fmt.Sprintf("engine_%d", i))
	}
	cases := []struct {
		name     string
		outcomes []scanrun.EngineOutcome
		invalid  bool
	}{
		{"legacy nil", nil, false},
		{"valid unique", []scanrun.EngineOutcome{valid, disabledEngine("secrets")}, false},
		{"duplicate", []scanrun.EngineOutcome{valid, valid}, false},
		{"maximum", many[:64], false},
		{"too many", many, true},
		{"invalid reason", []scanrun.EngineOutcome{{Engine: "sast", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageUnknown, Reason: "arbitrary"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _, _ := newImportService(t)
			result := &scauc.ScanResult{EngineOutcomes: tc.outcomes}
			_, err := svc.ImportAnalysis(context.Background(), "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: result})
			if tc.invalid && !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("got %v, want validation error", err)
			}
			if !tc.invalid && err != nil {
				t.Fatalf("valid import: %v", err)
			}
		})
	}
}
