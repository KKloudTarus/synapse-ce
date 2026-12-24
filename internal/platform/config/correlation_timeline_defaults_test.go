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

// A deployment that lowers only the limit per page started before the default per detection was 64.
func TestLoadCorrelationTimelineDefaultFollowsALowerPageLimit(t *testing.T) {
	for _, tc := range []struct {
		page, detection string
		want            int
		valid           bool
	}{
		{"40", "", 40, true},
		{"64", "", 64, true},
		{"1", "", 1, true},
		{"40", "20", 20, true},
		{"40", "41", 41, false},
		{"0", "", 64, false},
	} {
		t.Run("page "+tc.page+", detection "+tc.detection, func(t *testing.T) {
			t.Setenv("SYNAPSE_FLEET_CORRELATION_ENABLED", "true")
			t.Setenv("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_PAGE", tc.page)
			t.Setenv("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_DETECTION", tc.detection)
			cfg := Load()
			if !cfg.FleetCorrelationEnabled {
				t.Fatal("correlation is off, so its limits are not checked")
			}
			if cfg.FleetCorrelationMaxTimelineRefsPerDetection != tc.want {
				t.Errorf("references per detection = %d, want %d", cfg.FleetCorrelationMaxTimelineRefsPerDetection, tc.want)
			}
			if err := cfg.ValidateCorrelationPosture(); (err == nil) != tc.valid {
				t.Errorf("posture error = %v, want valid %t", err, tc.valid)
			}
		})
	}
}
