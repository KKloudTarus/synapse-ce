package projectanalysis

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
)

// A missing duplication report and a report with no eligible code lines both persist as the zero report;
// the gate snapshot's duplication_density key is what separates them.
func TestOverallDuplication(t *testing.T) {
	root := func(available bool) measure.Snapshot {
		return measure.Snapshot{Nodes: []measure.Node{{Kind: measure.NodeProject, DuplicationAvailable: available}}}
	}
	tests := []struct {
		name         string
		report       measure.DuplicationReport
		measures     qualitygate.Snapshot
		snapshot     measure.Snapshot
		wantMeasured bool
		wantDensity  float64
	}{
		{name: "no report, no snapshot key", measures: qualitygate.Snapshot{qualitygate.MetricNewIssues: 0}},
		{name: "no report, nil snapshot"},
		{name: "report with no eligible lines", measures: qualitygate.Snapshot{qualitygate.MetricDuplicationPct: 0}, wantMeasured: true},
		{name: "measured density", report: measure.DuplicationReport{DuplicatedLines: 20, TotalLines: 100}, measures: qualitygate.Snapshot{qualitygate.MetricDuplicationPct: 20}, wantMeasured: true, wantDensity: 20},
		{name: "report lines without a snapshot key (older analysis)", report: measure.DuplicationReport{DuplicatedLines: 17, TotalLines: 400}, wantMeasured: true, wantDensity: 4.25},
		{name: "older analysis stored 0 without a report", measures: qualitygate.Snapshot{qualitygate.MetricDuplicationPct: 0}, snapshot: root(false)},
		{name: "older analysis with a report and no eligible lines", measures: qualitygate.Snapshot{qualitygate.MetricDuplicationPct: 0}, snapshot: root(true), wantMeasured: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			density, measured := Analysis{Duplication: tc.report, Measures: tc.measures, Snapshot: tc.snapshot}.OverallDuplication()
			if measured != tc.wantMeasured || density != tc.wantDensity {
				t.Fatalf("OverallDuplication() = (%v, %v), want (%v, %v)", density, measured, tc.wantDensity, tc.wantMeasured)
			}
		})
	}
}
