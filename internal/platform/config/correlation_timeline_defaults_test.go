package config

import "testing"

// A stock agent cites one telemetry reference per evidence event, at most detection.MaxEvidence (64)
// for one detection. The shipped correlation bounds take a page of 100 such detections in parts of at
// most 500 references without skipping any of their timelines.
func TestLoadCorrelationTimelineBoundsFitTheLargestStockDetection(t *testing.T) {
	for _, name := range []string{"SYNAPSE_FLEET_CORRELATION_PAGE_SIZE", "SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_DETECTION", "SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_PAGE"} {
		t.Setenv(name, "")
	}
	cfg := Load()
	if cfg.FleetCorrelationPageSize != 100 || cfg.FleetCorrelationMaxTimelineRefsPerDetection != 64 || cfg.FleetCorrelationMaxTimelineRefsPerPage != 500 {
		t.Fatalf("correlation defaults: page size %d, references per detection %d, per page %d; want 100, 64, 500",
			cfg.FleetCorrelationPageSize, cfg.FleetCorrelationMaxTimelineRefsPerDetection, cfg.FleetCorrelationMaxTimelineRefsPerPage)
	}
}
