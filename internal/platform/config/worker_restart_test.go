package config

import (
	"strings"
	"testing"
)

func TestValidateWorkerDBWait(t *testing.T) {
	for _, tt := range []struct {
		name, env, wait string
		wantErr         string
	}{
		{"default passes in production", "production", "", ""},
		{"production may wait longer", "production", "30m", ""},
		{"production refuses a wait below the floor", "production", "9m59s", "production floor"},
		{"production refuses zero", "production", "0s", "production floor"},
		{"development may try once", "development", "0s", ""},
		{"negative refused", "development", "-1s", "between 0"},
		{"above the cap refused", "development", "61m", "between 0"},
		{"the cap passes", "production", "1h", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_ENV", tt.env)
			if tt.wait != "" {
				t.Setenv("SYNAPSE_WORKER_DB_WAIT_TIMEOUT", tt.wait)
			}
			err := Load().ValidateWorkerDBWait()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateWorkerDBWait() = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ValidateWorkerDBWait() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestWorkerDBWaitDefault(t *testing.T) {
	if got := Load().WorkerDBWaitTimeout; got != DefaultWorkerDBWaitTimeout {
		t.Fatalf("default SYNAPSE_WORKER_DB_WAIT_TIMEOUT = %s, want %s", got, DefaultWorkerDBWaitTimeout)
	}
}

func TestValidateWorkerLaunchReadyFile(t *testing.T) {
	for _, tt := range []struct {
		path string
		ok   bool
	}{
		{"", true},
		{"/var/lib/synapse/launch-gate.ready", true},
		{"/run/synapse/launch-gate.ready", true},
		{"relative/launch-gate.ready", false},
		{"/var/lib/synapse/../launch-gate.ready", false},
		{"/var/lib/synapse/", false},
		{"/", false},
	} {
		t.Run(tt.path, func(t *testing.T) {
			t.Setenv("SYNAPSE_ENV", "development")
			t.Setenv("SYNAPSE_WORKER_LAUNCH_READY_FILE", tt.path)
			cfg := Load()
			if cfg.WorkerLaunchReadyFile != tt.path {
				t.Fatalf("WorkerLaunchReadyFile = %q", cfg.WorkerLaunchReadyFile)
			}
			if err := cfg.ValidateWorkerLaunchGate(); (err == nil) != tt.ok {
				t.Fatalf("ValidateWorkerLaunchGate() = %v, want ok=%t", err, tt.ok)
			}
		})
	}
}
