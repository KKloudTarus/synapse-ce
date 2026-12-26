package config

import (
	"strings"
	"testing"
	"time"
)

func TestResolveWorkerLaunchGate(t *testing.T) {
	for _, tt := range []struct {
		name, env, gate string
		want            string
		wantErr         string
	}{
		{"production defaults to enforce", "production", "", LaunchGateEnforce, ""},
		{"misspelled production fails closed to enforce", "prodution", "", LaunchGateEnforce, ""},
		{"production enforce", "production", "enforce", LaunchGateEnforce, ""},
		{"production refuses report", "production", "report", "", "refused in production"},
		{"staging refuses report", "staging", "REPORT", "", "refused in production"},
		{"production refuses off", "production", "off", "", "must be"},
		{"development defaults to report", "development", "", LaunchGateReport, ""},
		{"development may enforce", "development", "enforce", LaunchGateEnforce, ""},
		{"development may report", "development", "report", LaunchGateReport, ""},
		{"unknown value refused", "development", "disabled", "", "must be"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_ENV", tt.env)
			t.Setenv("SYNAPSE_WORKER_LAUNCH_GATE", tt.gate)
			cfg := Load()
			got, err := cfg.ResolveWorkerLaunchGate()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ResolveWorkerLaunchGate() = %q, %v; want error %q", got, err, tt.wantErr)
				}
				if verr := cfg.ValidateWorkerLaunchGate(); verr == nil {
					t.Fatal("ValidateWorkerLaunchGate() accepted a mode Resolve refused")
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("ResolveWorkerLaunchGate() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestValidateWorkerLaunchGateInputs(t *testing.T) {
	for _, tt := range []struct {
		name, units, tools string
		valid              bool
	}{
		{"empty", "", "", true},
		{"native units and tools", "synapse-egress-broker.service, synapse-worker-sandbox-check.service", "/opt/synapse/synapse-cspm,/opt/synapse/naabu", true},
		{"templated unit", "synapse-worker@1.service", "", true},
		{"option-looking unit", "--user", "", false},
		{"unit without a type", "synapse-egress-broker", "", false},
		{"unit with a space", "a b.service", "", false},
		{"unit with a slash", "../x.service", "", false},
		{"bare tool name", "", "naabu", true},
		{"relative tool path", "", "bin/naabu", false},
		{"sixteen units", strings.Repeat("u.service,", 15) + "u.service", "", true},
		{"seventeen units", strings.Repeat("u.service,", 16) + "u.service", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_ENV", "development")
			t.Setenv("SYNAPSE_WORKER_LAUNCH_UNITS", tt.units)
			t.Setenv("SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS", tt.tools)
			err := Load().ValidateWorkerLaunchGate()
			if (err == nil) != tt.valid {
				t.Fatalf("ValidateWorkerLaunchGate() = %v, valid=%t", err, tt.valid)
			}
		})
	}
}

func TestSandboxCheckBinDefault(t *testing.T) {
	if got := Load().SandboxCheckBin; got != DefaultSandboxCheckBin {
		t.Fatalf("SandboxCheckBin = %q, want %q", got, DefaultSandboxCheckBin)
	}
}

func TestSandboxLimitsWaitFollowsTheLaunchGate(t *testing.T) {
	for _, tt := range []struct {
		env, gate string
		want      time.Duration
	}{
		{"production", "", 60 * time.Second},
		{"development", "enforce", 60 * time.Second},
		{"development", "", 5 * time.Second},
		{"production", "report", 60 * time.Second},
	} {
		if got := (Config{Environment: tt.env, WorkerLaunchGate: tt.gate}).SandboxLimitsWait(); got != tt.want {
			t.Errorf("env=%s gate=%q: wait = %s, want %s", tt.env, tt.gate, got, tt.want)
		}
	}
}
