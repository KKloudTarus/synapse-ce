package sca

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type warningEnricher []string

func (w warningEnricher) Enrich(context.Context, string, *sbom.SBOM) ports.SBOMEnrichment {
	return ports.SBOMEnrichment{Warnings: w}
}

func TestEnrichmentWarningMakesInventoryPartial(t *testing.T) {
	const warning = "Gemfile.lock: 2 dependencies are linked to one build"
	for _, tc := range []struct {
		name     string
		enricher warningEnricher
		coverage scanrun.CoverageStatus
	}{
		{"complete", nil, scanrun.CoverageComplete},
		{"left something out", warningEnricher{warning}, scanrun.CoveragePartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
			svc.SetSBOMEnricher(tc.enricher)
			result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
			if err != nil {
				t.Fatal(err)
			}
			outcome, _ := result.engineOutcome("inventory")
			if outcome.Coverage != tc.coverage {
				t.Errorf("inventory coverage = %q, want %q", outcome.Coverage, tc.coverage)
			}
			if got := slices.Contains(result.SourceWarnings, warning); got != (len(tc.enricher) > 0) {
				t.Errorf("warnings = %q", result.SourceWarnings)
			}
		})
	}
}
