package config

import "testing"

func TestValidateWorkerDrain(t *testing.T) {
	for _, tt := range []struct {
		name, drain, cleanup string
		valid                bool
	}{
		{"defaults", "", "", true},
		{"largest sum below the shutdown deadline", "64s", "20s", true},
		{"sum equals the shutdown deadline", "65s", "20s", false},
		{"sum inside the exit margin", "69s", "20s", false},
		{"sum above the stop timeout", "80s", "20s", false},
		{"zero drain", "0s", "", false},
		{"negative drain", "-1s", "", false},
		{"zero cleanup", "", "0s", false},
		{"negative cleanup", "", "-1s", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.drain != "" {
				t.Setenv("SYNAPSE_WORKER_DRAIN_TIMEOUT", tt.drain)
			}
			if tt.cleanup != "" {
				t.Setenv("SYNAPSE_WORKER_CLEANUP_TIMEOUT", tt.cleanup)
			}
			err := Load().ValidateWorkerDrain()
			if (err == nil) != tt.valid {
				t.Fatalf("ValidateWorkerDrain() error = %v, valid=%v", err, tt.valid)
			}
		})
	}
}

func TestDefaultWorkerDrainFitsTheStopTimeout(t *testing.T) {
	cfg := Load()
	if cfg.WorkerDrainTimeout != DefaultWorkerDrainTimeout || cfg.WorkerCleanupTimeout != DefaultWorkerCleanupTimeout {
		t.Fatalf("defaults D=%s C=%s, want %s and %s", cfg.WorkerDrainTimeout, cfg.WorkerCleanupTimeout,
			DefaultWorkerDrainTimeout, DefaultWorkerCleanupTimeout)
	}
	if DefaultWorkerDrainTimeout+DefaultWorkerCleanupTimeout >= WorkerStopTimeout-WorkerStopMargin {
		t.Fatalf("default D+C=%s must be below T_stop=%s minus the %s margin", DefaultWorkerDrainTimeout+DefaultWorkerCleanupTimeout, WorkerStopTimeout, WorkerStopMargin)
	}
}
