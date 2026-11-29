package config

import (
	"strings"
	"testing"
	"time"
)

// TestValidateSingletonOwner: the control owner refuses every legacy owner of the same singletons.
func TestValidateSingletonOwner(t *testing.T) {
	ready := func(c Config) Config {
		c.DBDSN, c.LeaderElectionEnabled, c.AgentApprovalTimeout = "postgres://x", true, 30*time.Minute
		c.LeaderTerm, c.LeaderRenew = 15*time.Second, 3*time.Second
		return c
	}
	// live is a control worker with live response execution and every dispatch setting, but no halt-writer
	// identity, which the worker does not need.
	live := func(edit func(*Config)) Config {
		c := ready(Config{SingletonOwner: SingletonOwnerControl, WorkerProfile: WorkerProfileControl, ResponseExecutionEnabled: true,
			FleetEnabled: true, FleetAssetsEnabled: true, FleetHostIngestEnabled: true, FleetTelemetryIngestEnabled: true, FleetKeyRegistrationEnabled: true,
			ResponseCommandSigningKeyFile: "/keys/response", ResponseCommandTTL: 2 * time.Minute, ResponseExecutionPollInterval: 100 * time.Millisecond, FleetSignerKey: "k"})
		edit(&c)
		return c
	}
	for _, tc := range []struct {
		name    string
		cfg     Config
		role    ProcessRole
		wantErr string
	}{
		{"legacy default", Config{SingletonOwner: SingletonOwnerLegacy, WorkerProfile: WorkerProfileAll}, ProcessRoleWorker, ""},
		{"unknown", Config{SingletonOwner: "api"}, ProcessRoleAPI, "must be"},
		{"control api", ready(Config{SingletonOwner: SingletonOwnerControl}), ProcessRoleAPI, ""},
		{"control without postgres", Config{SingletonOwner: SingletonOwnerControl, LeaderElectionEnabled: true, AgentApprovalTimeout: time.Minute}, ProcessRoleAPI, "PostgreSQL"},
		{"control without election", Config{SingletonOwner: SingletonOwnerControl, DBDSN: "postgres://x", AgentApprovalTimeout: time.Minute}, ProcessRoleAPI, "SYNAPSE_LEADER_ENABLED"},
		{"control without an approval window", Config{SingletonOwner: SingletonOwnerControl, DBDSN: "postgres://x", LeaderElectionEnabled: true, LeaderTerm: 15 * time.Second, LeaderRenew: 3 * time.Second}, ProcessRoleWorker, "APPROVAL_TIMEOUT"},
		{"control with a zero term", Config{SingletonOwner: SingletonOwnerControl, DBDSN: "postgres://x", LeaderElectionEnabled: true, AgentApprovalTimeout: time.Minute}, ProcessRoleAPI, "SYNAPSE_LEADER_RENEW"},
		{"control api with its scheduler", ready(Config{SingletonOwner: SingletonOwnerControl, VulnerabilitySchedulerEnabled: true}), ProcessRoleAPI, "vulnerability scheduler"},
		{"control worker", ready(Config{SingletonOwner: SingletonOwnerControl, WorkerProfile: WorkerProfileControl}), ProcessRoleWorker, ""},
		{"control execution", ready(Config{SingletonOwner: SingletonOwnerControl, WorkerProfile: WorkerProfileExecution}), ProcessRoleWorker, ""},
		{"control with notifications", ready(Config{SingletonOwner: SingletonOwnerControl, WorkerProfile: WorkerProfileNotifications}), ProcessRoleWorker, "legacy owner"},
		{"control with all", ready(Config{SingletonOwner: SingletonOwnerControl, WorkerProfile: WorkerProfileAll}), ProcessRoleWorker, "legacy owner"},
		{"control with integrations", ready(Config{SingletonOwner: SingletonOwnerControl, WorkerProfile: WorkerProfileIntegrations}), ProcessRoleWorker, "legacy owner"},
		{"control with lifecycle", ready(Config{SingletonOwner: SingletonOwnerControl, WorkerProfile: WorkerProfileLifecycle}), ProcessRoleWorker, "legacy owner"},
		{"control worker with live response", live(func(*Config) {}), ProcessRoleWorker, ""},
		{"control worker with live response and no command key", live(func(c *Config) { c.ResponseCommandSigningKeyFile = "" }), ProcessRoleWorker, "SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE"},
		{"control worker with live response and no work-order key", live(func(c *Config) { c.FleetSignerKey = "" }), ProcessRoleWorker, "SYNAPSE_FLEET_SIGNER_KEY"},
		{"control worker with live response and no fleet transport", live(func(c *Config) { c.FleetTelemetryIngestEnabled = false }), ProcessRoleWorker, "fleet transport"},
		{"control worker with live response and an unbounded command TTL", live(func(c *Config) { c.ResponseCommandTTL = time.Hour }), ProcessRoleWorker, "SYNAPSE_RESPONSE_COMMAND_TTL"},
		{"control worker with live response and a slow poll", live(func(c *Config) { c.ResponseExecutionPollInterval = 0 }), ProcessRoleWorker, "SYNAPSE_RESPONSE_EXECUTION_POLL_INTERVAL"},
		{"control execution worker with live response", ready(Config{SingletonOwner: SingletonOwnerControl, WorkerProfile: WorkerProfileExecution, ResponseExecutionEnabled: true}), ProcessRoleWorker, ""},
		{"control api with live response", ready(Config{SingletonOwner: SingletonOwnerControl, ResponseExecutionEnabled: true}), ProcessRoleAPI, ""},
		{"legacy control worker with live response", Config{SingletonOwner: SingletonOwnerLegacy, WorkerProfile: WorkerProfileControl, ResponseExecutionEnabled: true}, ProcessRoleWorker, ""},
	} {
		err := tc.cfg.ValidateSingletonOwner(tc.role)
		if (tc.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
			t.Fatalf("%s: err=%v, want %q", tc.name, err, tc.wantErr)
		}
	}
	if owner := Load().SingletonOwner; owner != SingletonOwnerLegacy {
		t.Fatalf("default owner = %q, want legacy", owner)
	}
}

// TestTheControlLeaseNamesItsOwner: a control worker under the legacy owner campaigns for a different
// lease than the one an API under the control owner watches, so it cannot pass for the new owner.
func TestTheControlLeaseNamesItsOwner(t *testing.T) {
	legacy := Config{LeaderResource: "scheduler", SingletonOwner: SingletonOwnerLegacy}.ControlMaintenanceResource()
	control := Config{LeaderResource: "scheduler", SingletonOwner: SingletonOwnerControl}.ControlMaintenanceResource()
	if legacy != "scheduler-worker-control-maintenance" || control == legacy {
		t.Fatalf("legacy=%q control=%q", legacy, control)
	}
}
