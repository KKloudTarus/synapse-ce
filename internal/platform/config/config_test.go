package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/oidc"
)

func TestLoadOwnershipIsExplicitOptIn(t *testing.T) {
	t.Setenv("SYNAPSE_OWNERSHIP_MODE", "")
	if got := Load().OwnershipMode; got != "off" {
		t.Fatalf("ownership default = %q", got)
	}
	for _, mode := range []string{"observe", "enforce"} {
		t.Setenv("SYNAPSE_OWNERSHIP_MODE", mode)
		if got := Load().OwnershipMode; got != mode {
			t.Fatalf("ownership mode = %q, want %q", got, mode)
		}
	}
}

// TestIsProductionFailsClosed pins the env-gate hardening: IsProduction normalizes
// (trim + lowercase) and treats anything that is NOT an explicitly recognized
// non-production environment as production, so a misconfigured/misspelled env lands in
// the strict security gates (vault key, signing, sandbox) instead of silently failing
// open to ephemeral-key dev behavior. No caller may compare cfg.Environment directly.
func TestIsProductionFailsClosed(t *testing.T) {
	production := []string{
		"production", "Production", "PRODUCTION", " production ", "production\n",
		"prod", "PROD", "staging", "preprod", "prdo", "typo-env", "",
	}
	for _, e := range production {
		if !(Config{Environment: e}).IsProduction() {
			t.Errorf("env %q must be treated as production (fail closed)", e)
		}
	}
	nonProduction := []string{"development", "DEVELOPMENT", " dev ", "dev", "local", "test", "ci"}
	for _, e := range nonProduction {
		if (Config{Environment: e}).IsProduction() {
			t.Errorf("env %q must be treated as non-production", e)
		}
	}
}

func TestValidateFleetTransportPosture(t *testing.T) {
	valid := Config{Environment: "production", FleetEnabled: true, FleetClientCertHeader: "X-Fleet-Cert", FleetClientCertHost: "fleet.example.test", FleetEnrollmentHost: "enrol.example.test"}
	if err := valid.ValidateFleetTransportPosture(); err != nil {
		t.Fatalf("valid production fleet posture: %v", err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.FleetClientCertHeader = "" },
		func(c *Config) { c.FleetClientCertHost = "" },
		func(c *Config) { c.FleetEnrollmentHost = "" },
		func(c *Config) { c.FleetEnrollmentHost = c.FleetClientCertHost },
	} {
		candidate := valid
		mutate(&candidate)
		if err := candidate.ValidateFleetTransportPosture(); err == nil {
			t.Fatal("invalid production fleet posture was accepted")
		}
	}
	if err := (Config{Environment: "development", FleetEnabled: true}).ValidateFleetTransportPosture(); err != nil {
		t.Fatalf("development fleet may use bearer-only transport: %v", err)
	}
}

func TestValidateCorrelationPosture(t *testing.T) {
	valid := Config{FleetCorrelationEnabled: true, FleetCorrelationWindow: time.Hour, FleetCorrelationMaxPerIncident: 1, FleetCorrelationPageSize: 100, FleetCorrelationMaxActiveSessions: 10, FleetCorrelationMaxTimelineRefsPerDetection: 1, FleetCorrelationMaxTimelineRefsPerPage: 1}
	if err := valid.ValidateCorrelationPosture(); err != nil {
		t.Fatalf("valid correlation posture: %v", err)
	}
	if err := (Config{}).ValidateCorrelationPosture(); err != nil {
		t.Fatalf("disabled correlation must ignore bounds: %v", err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.FleetCorrelationPageSize = 1001 },
		func(c *Config) { c.FleetCorrelationMaxActiveSessions = 10001 },
		func(c *Config) { c.FleetCorrelationMaxTimelineRefsPerDetection = 2 },
	} {
		candidate := valid
		mutate(&candidate)
		if err := candidate.ValidateCorrelationPosture(); err == nil {
			t.Fatal("invalid correlation posture was accepted")
		}
	}
}

func TestValidateSandboxPosture(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want bool
	}{
		{name: "production sandbox disabled", cfg: Config{Environment: "production"}, want: true},
		{name: "unknown environment sandbox disabled", cfg: Config{Environment: "typo-env"}, want: true},
		{name: "production sandbox enabled", cfg: Config{Environment: "production", SandboxEnabled: true}},
		{name: "development sandbox disabled", cfg: Config{Environment: "development"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Config(tt.cfg).ValidateSandboxPosture() != nil; got != tt.want {
				t.Fatalf("ValidateSandboxPosture() error = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestResolveToolExecution(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		role    ProcessRole
		want    ToolExecution
		wantErr bool
	}{
		{name: "production API defaults to dispatch", cfg: Config{Environment: "production", DBDSN: "postgres://runtime"}, role: ProcessRoleAPI, want: ToolExecutionDispatchOnly},
		{name: "production API requires database", cfg: Config{Environment: "production"}, role: ProcessRoleAPI, wantErr: true},
		{name: "production API refuses in process", cfg: Config{Environment: "production", ToolExecutionMode: "in-process"}, role: ProcessRoleAPI, wantErr: true},
		{name: "development API defaults in process", cfg: Config{Environment: "development"}, role: ProcessRoleAPI, want: ToolExecutionInProcess},
		{name: "explicit dispatch requires database", cfg: Config{Environment: "development", ToolExecutionMode: "dispatch-only"}, role: ProcessRoleAPI, wantErr: true},
		{name: "explicit dispatch with database", cfg: Config{Environment: "development", DBDSN: "postgres://runtime", ToolExecutionMode: " DISPATCH-ONLY "}, role: ProcessRoleAPI, want: ToolExecutionDispatchOnly},
		{name: "API refuses worker mode", cfg: Config{ToolExecutionMode: "worker"}, role: ProcessRoleAPI, wantErr: true},
		{name: "legacy recon flag maps API to dispatch", cfg: Config{Environment: "development", DBDSN: "postgres://runtime", ReconViaWorker: true}, role: ProcessRoleAPI, want: ToolExecutionDispatchOnly},
		{name: "legacy agent flag maps API to dispatch", cfg: Config{Environment: "development", DBDSN: "postgres://runtime", AgentViaWorker: true}, role: ProcessRoleAPI, want: ToolExecutionDispatchOnly},
		{name: "worker defaults to worker", cfg: Config{Environment: "development", DBDSN: "postgres://runtime"}, role: ProcessRoleWorker, want: ToolExecutionWorker},
		{name: "worker requires database", cfg: Config{Environment: "development"}, role: ProcessRoleWorker, wantErr: true},
		{name: "production worker requires sandbox", cfg: Config{Environment: "production", DBDSN: "postgres://runtime"}, role: ProcessRoleWorker, wantErr: true},
		{name: "production worker accepts sandbox", cfg: Config{Environment: "production", DBDSN: "postgres://runtime", SandboxEnabled: true}, role: ProcessRoleWorker, want: ToolExecutionWorker},
		{name: "production integration worker needs no tool sandbox", cfg: Config{Environment: "production", DBDSN: "postgres://runtime", WorkerProfile: WorkerProfileIntegrations}, role: ProcessRoleWorker, want: ToolExecutionWorker},
		{name: "production lifecycle worker needs no tool sandbox", cfg: Config{Environment: "production", DBDSN: "postgres://runtime", WorkerProfile: WorkerProfileLifecycle}, role: ProcessRoleWorker, want: ToolExecutionWorker},
		{name: "production notification worker needs no tool sandbox", cfg: Config{Environment: "production", DBDSN: "postgres://runtime", WorkerProfile: WorkerProfileNotifications, NotificationEnabled: true, VaultMasterKey: "configured"}, role: ProcessRoleWorker, want: ToolExecutionWorker},
		{name: "production control worker needs no tool sandbox", cfg: Config{Environment: "production", DBDSN: "postgres://runtime", WorkerProfile: WorkerProfileControl}, role: ProcessRoleWorker, want: ToolExecutionWorker},
		{name: "production execution worker requires sandbox", cfg: Config{Environment: "production", DBDSN: "postgres://runtime", WorkerProfile: WorkerProfileExecution}, role: ProcessRoleWorker, wantErr: true},
		{name: "worker refuses other mode", cfg: Config{Environment: "development", DBDSN: "postgres://runtime", ToolExecutionMode: "dispatch-only"}, role: ProcessRoleWorker, wantErr: true},
		{name: "CLI defaults in process", cfg: Config{}, role: ProcessRoleCLI, want: ToolExecutionInProcess},
		{name: "CLI refuses other mode", cfg: Config{ToolExecutionMode: "worker"}, role: ProcessRoleCLI, wantErr: true},
		{name: "unknown mode", cfg: Config{ToolExecutionMode: "surprise"}, role: ProcessRoleAPI, wantErr: true},
		{name: "unknown role", cfg: Config{}, role: ProcessRole("surprise"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.cfg.ResolveToolExecution(tt.role)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ResolveToolExecution() error = %v, wantErr %t", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("ResolveToolExecution() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWorkerProfileValidation(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "", valid: true},
		{value: "all", valid: true},
		{value: " INTEGRATIONS ", valid: true},
		{value: " LIFECYCLE ", valid: true},
		{value: " NOTIFICATIONS ", valid: false},
		{value: " CONTROL ", valid: true},
		{value: " EXECUTION ", valid: true},
		{value: "scanner", valid: false},
	} {
		t.Run(test.value, func(t *testing.T) {
			t.Setenv("SYNAPSE_WORKER_PROFILE", test.value)
			cfg := Load()
			if (cfg.ValidateWorkerProfile() == nil) != test.valid {
				t.Fatalf("ValidateWorkerProfile() valid = %t, want %t (profile %q)", cfg.ValidateWorkerProfile() == nil, test.valid, cfg.WorkerProfile)
			}
		})
	}
}

func TestNotificationWorkerProfileRequiresNotificationsAndSharedVault(t *testing.T) {
	base := Config{WorkerProfile: WorkerProfileNotifications}
	if err := base.ValidateWorkerProfile(); err == nil {
		t.Fatal("notification profile without notifications enabled must be refused")
	}
	base.NotificationEnabled = true
	if err := base.ValidateWorkerProfile(); err == nil {
		t.Fatal("notification profile without a shared vault key must be refused")
	}
	base.VaultMasterKey = "configured"
	if err := base.ValidateWorkerProfile(); err != nil {
		t.Fatalf("notification profile with notification delivery and vault key = %v", err)
	}
}

func TestLoadNotificationWorkerProfile(t *testing.T) {
	t.Setenv("SYNAPSE_WORKER_PROFILE", " notifications ")
	t.Setenv("SYNAPSE_NOTIFICATIONS_ENABLED", "true")
	t.Setenv("SYNAPSE_VAULT_MASTER_KEY", "configured")
	cfg := Load()
	if cfg.WorkerProfile != WorkerProfileNotifications {
		t.Fatalf("Load().WorkerProfile = %q, want %q", cfg.WorkerProfile, WorkerProfileNotifications)
	}
	if err := cfg.ValidateWorkerProfile(); err != nil {
		t.Fatalf("loaded notification profile validation = %v", err)
	}
}

func TestValidateWorkerSandboxPosture(t *testing.T) {
	if err := (Config{Environment: "production", WorkerProfile: WorkerProfileIntegrations}).ValidateWorkerSandboxPosture(); err != nil {
		t.Fatalf("integration-only worker must not require executable-tool sandbox: %v", err)
	}
	if err := (Config{Environment: "production", WorkerProfile: WorkerProfileLifecycle}).ValidateWorkerSandboxPosture(); err != nil {
		t.Fatalf("lifecycle-only worker must not require executable-tool sandbox: %v", err)
	}
	if err := (Config{Environment: "production", WorkerProfile: WorkerProfileNotifications, NotificationEnabled: true, VaultMasterKey: "configured"}).ValidateWorkerSandboxPosture(); err != nil {
		t.Fatalf("notification-only worker must not require executable-tool sandbox: %v", err)
	}
	if err := (Config{Environment: "production", WorkerProfile: WorkerProfileAll}).ValidateWorkerSandboxPosture(); err == nil {
		t.Fatal("full production worker must still require the sandbox")
	}
}

func TestLoadToolExecutionMode(t *testing.T) {
	t.Setenv("SYNAPSE_TOOL_EXECUTION_MODE", "dispatch-only")
	if got := Load().ToolExecutionMode; got != "dispatch-only" {
		t.Fatalf("Load().ToolExecutionMode = %q, want dispatch-only", got)
	}
}

func TestLoadFleetDetectionReconcileInterval(t *testing.T) {
	t.Setenv("SYNAPSE_FLEET_DETECTION_RECONCILE_INTERVAL", "")
	if got := Load().FleetDetectionReconcileInterval; got != time.Minute {
		t.Fatalf("default detection reconciliation interval = %s, want 1m", got)
	}
	t.Setenv("SYNAPSE_FLEET_DETECTION_RECONCILE_INTERVAL", "17s")
	if got := Load().FleetDetectionReconcileInterval; got != 17*time.Second {
		t.Fatalf("configured detection reconciliation interval = %s, want 17s", got)
	}
}

func TestLoadEgressBrokerSocket(t *testing.T) {
	const defaultPath = "/run/synapse-egress-broker/egress-broker.sock"
	if got := Load().EgressBrokerSocket; got != defaultPath {
		t.Fatalf("Load().EgressBrokerSocket = %q, want %q", got, defaultPath)
	}

	const configuredPath = "/run/test/synapse-egress.sock"
	t.Setenv("SYNAPSE_EGRESS_BROKER_SOCKET", configuredPath)
	if got := Load().EgressBrokerSocket; got != configuredPath {
		t.Fatalf("Load().EgressBrokerSocket = %q, want %q", got, configuredPath)
	}
}

func TestValidateMigrationPosture(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want bool
	}{
		{name: "production auto-migrate enabled", cfg: Config{Environment: "production", DBAutoMigrate: true}, want: true},
		{name: "unknown environment auto-migrate enabled", cfg: Config{Environment: "typo-env", DBAutoMigrate: true}, want: true},
		{name: "production auto-migrate disabled", cfg: Config{Environment: "production"}},
		{name: "development auto-migrate enabled", cfg: Config{Environment: "development", DBAutoMigrate: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.ValidateMigrationPosture() != nil; got != tt.want {
				t.Fatalf("ValidateMigrationPosture() error = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestMigrationDSN(t *testing.T) {
	cfg := Config{DBDSN: "runtime"}
	if got := cfg.MigrationDSN(); got != "runtime" {
		t.Fatalf("MigrationDSN() = %q, want runtime", got)
	}
	cfg.DBMigrationDSN = "owner"
	if got := cfg.MigrationDSN(); got != "owner" {
		t.Fatalf("MigrationDSN() = %q, want owner", got)
	}
}

func TestLoadDBAutoMigrate(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "default", want: true},
		{name: "enabled", value: "true", want: true},
		{name: "disabled", value: "false"},
		{name: "invalid uses default", value: "not-a-bool", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_DB_AUTO_MIGRATE", tt.value)
			if got := Load().DBAutoMigrate; got != tt.want {
				t.Fatalf("DBAutoMigrate = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestLoadNormalizesEnvironment confirms Load canonicalizes the env so logs + any reader
// see one form.
func TestLoadNormalizesEnvironment(t *testing.T) {
	t.Setenv("SYNAPSE_ENV", "  Production  ")
	if got := Load().Environment; got != "production" {
		t.Fatalf("Load must normalize SYNAPSE_ENV to %q, got %q", "production", got)
	}
}

// TestFindingMinSeverityDefaultsToInfo pins the default vuln severity floor at "info" so EVERY
// detected vulnerability is promoted to a finding (matching Grype/Trivy/OSV-Scanner). A higher
// default silently hides detected vulns and reads as "missing vulns"; prioritization is by risk
// priority (KEV→EPSS×CVSS), not by dropping findings. Do not raise this default.
func TestFindingMinSeverityDefaultsToInfo(t *testing.T) {
	t.Setenv("SYNAPSE_FINDING_MIN_SEVERITY", "")
	if got := Load().FindingMinSeverity; got != "info" {
		t.Fatalf("default FindingMinSeverity = %q, want \"info\" (promote all detected vulns)", got)
	}
	t.Setenv("SYNAPSE_FINDING_MIN_SEVERITY", "high")
	if got := Load().FindingMinSeverity; got != "high" {
		t.Fatalf("override = %q, want \"high\"", got)
	}
}

// TestLoadAttackPathBounds pins the bounded traversal defaults and environment overrides.
func TestLoadAttackPathBounds(t *testing.T) {
	for _, key := range []string{
		"SYNAPSE_ATTACKPATH_MAX_LEN",
		"SYNAPSE_ATTACKPATH_MAX_PATHS",
		"SYNAPSE_ATTACKPATH_WALLCLOCK",
	} {
		t.Setenv(key, "")
	}
	c := Load()
	if c.AttackPathMaxLen != 12 || c.AttackPathMaxPaths != 100 || c.AttackPathWallClock != 2*time.Second {
		t.Fatalf("attack-path defaults = (%d, %d, %s), want (12, 100, 2s)", c.AttackPathMaxLen, c.AttackPathMaxPaths, c.AttackPathWallClock)
	}

	t.Setenv("SYNAPSE_ATTACKPATH_MAX_LEN", "7")
	t.Setenv("SYNAPSE_ATTACKPATH_MAX_PATHS", "25")
	t.Setenv("SYNAPSE_ATTACKPATH_WALLCLOCK", "750ms")
	c = Load()
	if c.AttackPathMaxLen != 7 || c.AttackPathMaxPaths != 25 || c.AttackPathWallClock != 750*time.Millisecond {
		t.Fatalf("attack-path overrides = (%d, %d, %s), want (7, 25, 750ms)", c.AttackPathMaxLen, c.AttackPathMaxPaths, c.AttackPathWallClock)
	}
}

func TestValidateEgressGrantPosture(t *testing.T) {
	api := Config{
		Environment:              "production",
		APIToken:                 "human-token",
		EvidenceSigningSeed:      "evidence-seed",
		EgressGrantAuthorityAddr: "127.0.0.1:8082",
		EgressGrantIssuerToken:   "machine-token",
		EgressGrantSigningSeed:   "grant-seed",
	}
	worker := Config{
		Environment:               "production",
		APIToken:                  "human-token",
		EgressGrantAuthorityURL:   "https://issuer.internal/v1/egress-grants",
		EgressGrantAuthorityToken: "machine-token",
	}
	for _, tt := range []struct {
		name    string
		cfg     Config
		role    ProcessRole
		wantErr bool
	}{
		{name: "api valid", cfg: api, role: ProcessRoleAPI},
		{name: "api missing listener", cfg: func() Config { c := api; c.EgressGrantAuthorityAddr = ""; return c }(), role: ProcessRoleAPI, wantErr: true},
		{name: "api reuses human token", cfg: func() Config { c := api; c.EgressGrantIssuerToken = c.APIToken; return c }(), role: ProcessRoleAPI, wantErr: true},
		{name: "api reuses evidence seed", cfg: func() Config { c := api; c.EgressGrantSigningSeed = c.EvidenceSigningSeed; return c }(), role: ProcessRoleAPI, wantErr: true},
		{name: "worker valid", cfg: worker, role: ProcessRoleWorker},
		{name: "worker missing authority URL", cfg: func() Config { c := worker; c.EgressGrantAuthorityURL = ""; return c }(), role: ProcessRoleWorker, wantErr: true},
		{name: "worker reuses human token", cfg: func() Config { c := worker; c.EgressGrantAuthorityToken = c.APIToken; return c }(), role: ProcessRoleWorker, wantErr: true},
		{name: "control worker needs no authority", cfg: Config{Environment: "production", WorkerProfile: WorkerProfileControl}, role: ProcessRoleWorker},
		{name: "lifecycle worker needs no authority", cfg: Config{Environment: "production", WorkerProfile: WorkerProfileLifecycle}, role: ProcessRoleWorker},
		{name: "execution worker needs the authority", cfg: Config{Environment: "production", WorkerProfile: WorkerProfileExecution}, role: ProcessRoleWorker, wantErr: true},
		{name: "development does not require issuer", cfg: Config{Environment: "development"}, role: ProcessRoleAPI},
		{name: "unknown production role", cfg: api, role: ProcessRoleCLI, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.ValidateEgressGrantPosture(tt.role)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateEgressGrantPosture() error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}

func TestValidateNetworkExecutionPosture(t *testing.T) {
	api := Config{Environment: "production", CSPMEnabled: true, SandboxEnabled: true,
		APIToken: "api", EgressGrantAuthorityAddr: "127.0.0.1:9091",
		EgressGrantIssuerToken: "issuer", EgressGrantSigningSeed: "grant-seed",
		EvidenceSigningSeed: "evidence-seed"}
	worker := Config{Environment: "production", CSPMEnabled: true, SandboxEnabled: true,
		APIToken: "api", EgressGrantAuthorityURL: "http://127.0.0.1:9091",
		EgressGrantAuthorityToken: "issuer"}
	noSandbox := api
	noSandbox.SandboxEnabled = false
	reusedToken := worker
	reusedToken.EgressGrantAuthorityToken = reusedToken.APIToken
	for _, tt := range []struct {
		name    string
		cfg     Config
		role    ProcessRole
		wantErr bool
	}{
		{name: "production API offline", cfg: Config{Environment: "production"}, role: ProcessRoleAPI},
		{name: "production API rejects CSPM", cfg: Config{Environment: "production", CSPMEnabled: true}, role: ProcessRoleAPI, wantErr: true},
		{name: "production worker rejects CSPM", cfg: Config{Environment: "production", CSPMEnabled: true}, role: ProcessRoleWorker, wantErr: true},
		{name: "production control worker ignores CSPM", cfg: Config{Environment: "production", CSPMEnabled: true, WorkerProfile: WorkerProfileControl}, role: ProcessRoleWorker},
		{name: "production execution worker rejects CSPM without sandbox", cfg: Config{Environment: "production", CSPMEnabled: true, WorkerProfile: WorkerProfileExecution}, role: ProcessRoleWorker, wantErr: true},
		{name: "production API permits authoritative CSPM", cfg: api, role: ProcessRoleAPI},
		{name: "production worker permits authoritative CSPM", cfg: worker, role: ProcessRoleWorker},
		{name: "production CSPM requires sandbox", cfg: noSandbox, role: ProcessRoleAPI, wantErr: true},
		{name: "production CSPM rejects reused API token", cfg: reusedToken, role: ProcessRoleWorker, wantErr: true},
		{name: "development worker permits local CSPM", cfg: Config{Environment: "development", CSPMEnabled: true}, role: ProcessRoleWorker},
		{name: "unknown production role", cfg: Config{Environment: "production"}, role: ProcessRoleCLI, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.ValidateNetworkExecutionPosture(tt.role)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateNetworkExecutionPosture() error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}

func TestWorkerConcurrencyValidation(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value string
		valid bool
	}{
		{"default", "", true},
		{"minimum", "1", true},
		{"maximum", "64", true},
		{"zero", "0", false},
		{"negative", "-1", false},
		{"above maximum", "65", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_WORKER_CONCURRENCY", tt.value)
			err := Load().ValidateWorkerConcurrency()
			if (err == nil) != tt.valid {
				t.Fatalf("ValidateWorkerConcurrency() error = %v, valid=%v", err, tt.valid)
			}
		})
	}
}

func TestNotificationChannelPauseThresholdValidation(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value string
		want  int
		valid bool
	}{
		{"default", "", 5, true},
		{"disabled", "0", 0, true},
		{"maximum", "100", 100, true},
		{"negative", "-1", -1, false},
		{"above maximum", "101", 101, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_NOTIFICATION_CHANNEL_PAUSE_THRESHOLD", tt.value)
			cfg := Load()
			if cfg.NotificationChannelPauseThreshold != tt.want {
				t.Fatalf("threshold = %d, want %d", cfg.NotificationChannelPauseThreshold, tt.want)
			}
			if err := cfg.ValidateNotificationChannelHealth(); (err == nil) != tt.valid {
				t.Fatalf("ValidateNotificationChannelHealth() error = %v, valid=%v", err, tt.valid)
			}
		})
	}
}

func TestLoadVulnerabilitySchedulerDefaultsAndOverrides(t *testing.T) {
	keys := []string{
		"SYNAPSE_VULNERABILITY_SCHEDULER_ENABLED",
		"SYNAPSE_VULNERABILITY_SCHEDULER_POLL",
		"SYNAPSE_VULNERABILITY_SCHEDULER_STALE_AFTER",
		"SYNAPSE_VULNERABILITY_SCHEDULER_JITTER_PERCENT",
		"SYNAPSE_VULNERABILITY_SCHEDULER_DISPATCH_LIMIT",
		"SYNAPSE_VULNERABILITY_SCHEDULER_MAX_QUEUE_DEPTH",
		"SYNAPSE_VULNERABILITY_SCHEDULER_RECOVERY_LIMIT",
	}
	for _, key := range keys {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.VulnerabilitySchedulerEnabled ||
		cfg.VulnerabilitySchedulerPollInterval != time.Minute ||
		cfg.VulnerabilitySchedulerStaleAfter != 30*time.Minute ||
		cfg.VulnerabilitySchedulerJitter != 10 ||
		cfg.VulnerabilitySchedulerDispatch != 10 ||
		cfg.VulnerabilitySchedulerQueueDepth != 100 ||
		cfg.VulnerabilitySchedulerRecovery != 10 {
		t.Fatalf("vulnerability scheduler defaults = %+v", cfg)
	}

	t.Setenv("SYNAPSE_VULNERABILITY_SCHEDULER_ENABLED", "true")
	t.Setenv("SYNAPSE_VULNERABILITY_SCHEDULER_POLL", "15s")
	t.Setenv("SYNAPSE_VULNERABILITY_SCHEDULER_STALE_AFTER", "45m")
	t.Setenv("SYNAPSE_VULNERABILITY_SCHEDULER_JITTER_PERCENT", "20")
	t.Setenv("SYNAPSE_VULNERABILITY_SCHEDULER_DISPATCH_LIMIT", "25")
	t.Setenv("SYNAPSE_VULNERABILITY_SCHEDULER_MAX_QUEUE_DEPTH", "250")
	t.Setenv("SYNAPSE_VULNERABILITY_SCHEDULER_RECOVERY_LIMIT", "30")
	cfg = Load()
	if !cfg.VulnerabilitySchedulerEnabled ||
		cfg.VulnerabilitySchedulerPollInterval != 15*time.Second ||
		cfg.VulnerabilitySchedulerStaleAfter != 45*time.Minute ||
		cfg.VulnerabilitySchedulerJitter != 20 ||
		cfg.VulnerabilitySchedulerDispatch != 25 ||
		cfg.VulnerabilitySchedulerQueueDepth != 250 ||
		cfg.VulnerabilitySchedulerRecovery != 30 {
		t.Fatalf("vulnerability scheduler overrides = %+v", cfg)
	}
}

func TestVulnerabilitySchedulerOwnershipRejectsDualDispatch(t *testing.T) {
	cfg := Config{VulnerabilitySchedulerEnabled: true, VulnerabilitySyncSchedulerInterval: time.Minute}
	if err := cfg.ValidateVulnerabilitySchedulerOwnership(); err == nil {
		t.Fatal("dual vulnerability scheduler ownership was accepted")
	}
	if err := (Config{VulnerabilitySchedulerEnabled: true}).ValidateVulnerabilitySchedulerOwnership(); err != nil {
		t.Fatalf("single scheduler owner rejected: %v", err)
	}
}

func TestLoadIntegrationSchedulerDefaultsAndOverrides(t *testing.T) {
	keys := []string{
		"SYNAPSE_INTEGRATION_SCHEDULER_ENABLED",
		"SYNAPSE_INTEGRATION_SCHEDULER_POLL",
		"SYNAPSE_INTEGRATION_SCHEDULER_DISPATCH_LIMIT",
		"SYNAPSE_INTEGRATION_SCHEDULER_MAX_QUEUE_DEPTH",
		"SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK",
	}
	for _, key := range keys {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.IntegrationSchedulerEnabled ||
		cfg.IntegrationSchedulerInterval != time.Minute ||
		cfg.IntegrationSchedulerDispatch != 10 ||
		cfg.IntegrationSchedulerQueueDepth != 100 ||
		cfg.IntegrationAllowPrivateNetwork {
		t.Fatalf("integration scheduler defaults = %+v", cfg)
	}

	t.Setenv("SYNAPSE_INTEGRATION_SCHEDULER_ENABLED", "true")
	t.Setenv("SYNAPSE_INTEGRATION_SCHEDULER_POLL", "15s")
	t.Setenv("SYNAPSE_INTEGRATION_SCHEDULER_DISPATCH_LIMIT", "25")
	t.Setenv("SYNAPSE_INTEGRATION_SCHEDULER_MAX_QUEUE_DEPTH", "250")
	t.Setenv("SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK", "true")
	cfg = Load()
	if !cfg.IntegrationSchedulerEnabled ||
		cfg.IntegrationSchedulerInterval != 15*time.Second ||
		cfg.IntegrationSchedulerDispatch != 25 ||
		cfg.IntegrationSchedulerQueueDepth != 250 ||
		!cfg.IntegrationAllowPrivateNetwork {
		t.Fatalf("integration scheduler overrides = %+v", cfg)
	}
}

func TestLoadVulnerabilityRolloutDefaultsFailClosed(t *testing.T) {
	keys := []string{
		"SYNAPSE_VULNERABILITY_PROVIDER_SYNC_ENABLED", "SYNAPSE_VULNERABILITY_OCCURRENCE_WRITES_ENABLED",
		"SYNAPSE_VULNERABILITY_FINDING_PROJECTION_ENABLED", "SYNAPSE_VULNERABILITY_ACTIONS_ENABLED",
		"SYNAPSE_VULNERABILITY_NOTIFICATIONS_ENABLED", "SYNAPSE_VULNERABILITY_DRY_RUN_ENABLED",
		"SYNAPSE_VULNERABILITY_TENANT_ALLOWLIST", "SYNAPSE_VULNERABILITY_INLINE_WORKER_ENABLED",
	}
	for _, key := range keys {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.VulnerabilityProviderSyncEnabled || cfg.VulnerabilityInlineWorkerEnabled || cfg.VulnerabilityOccurrenceWritesEnabled || cfg.VulnerabilityFindingProjectionEnabled || cfg.VulnerabilityActionsEnabled || cfg.VulnerabilityNotificationsEnabled || !cfg.VulnerabilityDryRunEnabled || len(cfg.VulnerabilityTenantAllowlist) != 0 {
		t.Fatalf("unsafe vulnerability rollout defaults: %+v", cfg)
	}

	t.Setenv("SYNAPSE_VULNERABILITY_PROVIDER_SYNC_ENABLED", "true")
	t.Setenv("SYNAPSE_VULNERABILITY_INLINE_WORKER_ENABLED", "true")
	t.Setenv("SYNAPSE_VULNERABILITY_OCCURRENCE_WRITES_ENABLED", "true")
	t.Setenv("SYNAPSE_VULNERABILITY_FINDING_PROJECTION_ENABLED", "true")
	t.Setenv("SYNAPSE_VULNERABILITY_ACTIONS_ENABLED", "true")
	t.Setenv("SYNAPSE_VULNERABILITY_NOTIFICATIONS_ENABLED", "true")
	t.Setenv("SYNAPSE_VULNERABILITY_DRY_RUN_ENABLED", "false")
	t.Setenv("SYNAPSE_VULNERABILITY_TENANT_ALLOWLIST", "tenant-a, tenant-b")
	cfg = Load()
	if !cfg.VulnerabilityProviderSyncEnabled || !cfg.VulnerabilityInlineWorkerEnabled || !cfg.VulnerabilityOccurrenceWritesEnabled || !cfg.VulnerabilityFindingProjectionEnabled || !cfg.VulnerabilityActionsEnabled || !cfg.VulnerabilityNotificationsEnabled || cfg.VulnerabilityDryRunEnabled || len(cfg.VulnerabilityTenantAllowlist) != 2 {
		t.Fatalf("vulnerability rollout overrides: %+v", cfg)
	}
}

func TestLoadSLAGovernanceIsExplicitOptIn(t *testing.T) {
	t.Setenv("SYNAPSE_SLA_ENABLED", "")
	if Load().SLAEnabled {
		t.Fatal("SLA governance must remain disabled by default")
	}
	t.Setenv("SYNAPSE_SLA_ENABLED", "true")
	if !Load().SLAEnabled {
		t.Fatal("SYNAPSE_SLA_ENABLED=true did not enable SLA governance")
	}
	t.Setenv("SYNAPSE_SLA_ENABLED", "invalid")
	if Load().SLAEnabled {
		t.Fatal("invalid SLA feature flag must fail closed")
	}
}

func TestLoadCSPMDefaultsAndBounds(t *testing.T) {
	for _, key := range []string{"SYNAPSE_CSPM_ENABLED", "SYNAPSE_CSPM_PROVIDERS", "SYNAPSE_CSPM_RATE"} {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.CSPMEnabled || len(cfg.CSPMProviders) != 0 || cfg.CSPMRate != 0 {
		t.Fatalf("CSPM defaults = (%v,%v,%d)", cfg.CSPMEnabled, cfg.CSPMProviders, cfg.CSPMRate)
	}
	t.Setenv("SYNAPSE_CSPM_ENABLED", "true")
	t.Setenv("SYNAPSE_CSPM_PROVIDERS", "aws,azure,gcp")
	t.Setenv("SYNAPSE_CSPM_RATE", "25")
	cfg = Load()
	if !cfg.CSPMEnabled || len(cfg.CSPMProviders) != 3 || cfg.CSPMRate != 25 {
		t.Fatalf("CSPM override = (%v,%v,%d)", cfg.CSPMEnabled, cfg.CSPMProviders, cfg.CSPMRate)
	}
	t.Setenv("SYNAPSE_CSPM_RATE", "101")
	if got := Load().CSPMRate; got != 0 {
		t.Fatalf("invalid CSPM rate = %d, want provider default", got)
	}
}

// TestLoadReachability confirms the Tier-2 reachability proof is ON by default (effective-by-default
// policy), that it can be opted out, and the govulncheck binary defaults sensibly.
func TestLoadReachability(t *testing.T) {
	t.Setenv("SYNAPSE_REACHABILITY_ENABLED", "")
	t.Setenv("SYNAPSE_GOVULNCHECK_BIN", "") // hermetic: ignore any binary override in the runner env
	if c := Load(); !c.ReachabilityEnabled {
		t.Error("reachability must be ON by default (effective-by-default)")
	}
	if got := Load().GovulncheckBin; got != "govulncheck" {
		t.Errorf("GovulncheckBin default = %q, want govulncheck", got)
	}
	if got := Load().ReachabilityBuilder; got != "owned" {
		t.Errorf("ReachabilityBuilder default = %q, want owned (owned engine, no third-party govulncheck)", got)
	}
	t.Setenv("SYNAPSE_REACHABILITY_BUILDER", "GOVULNCHECK")
	if got := Load().ReachabilityBuilder; got != "govulncheck" {
		t.Errorf("SYNAPSE_REACHABILITY_BUILDER must normalize + override, got %q", got)
	}
	t.Setenv("SYNAPSE_REACHABILITY_BUILDER", "owned")
	t.Setenv("SYNAPSE_REACHABILITY_ENABLED", "false")
	if Load().ReachabilityEnabled {
		t.Error("SYNAPSE_REACHABILITY_ENABLED=false must disable it")
	}
}

// analysisDefaultOnEnv is the set of deterministic, best-effort capability flags that default ON so
// the tool is fully effective out of the box (the UI and a bare scan get the full feature set).
var analysisDefaultOnEnv = []string{
	"SYNAPSE_JUDGMENTS_ENABLED", "SYNAPSE_SAST_ENABLED", "SYNAPSE_SECRET_SCAN_ENABLED",
	"SYNAPSE_MISCONFIG_ENABLED", "SYNAPSE_SUPPRESSION_ENABLED", "SYNAPSE_VEX_ENABLED",
	"SYNAPSE_COMPLIANCE_ENABLED", "SYNAPSE_SCAN_CACHE_ENABLED", "SYNAPSE_IMAGE_ROOTFS_ENABLED",
	"SYNAPSE_OWNED_ADVISORY", "SYNAPSE_REACHABILITY_ENABLED", "SYNAPSE_CROSSCHECK_ENABLED",
	"SYNAPSE_SBOM_CROSSCHECK_ENABLED", "SYNAPSE_GOMODGRAPH_ENABLED",
	"SYNAPSE_PYREACH_ENABLED", "SYNAPSE_JSREACH_ENABLED", "SYNAPSE_REACH_RUST",
	"SYNAPSE_REACH_PHP", "SYNAPSE_REACH_RUBY",
}

// TestAnalysisDefaultsOn pins the effective-by-default policy: every deterministic, best-effort
// analysis capability is ON unless the operator opts out. A regression that silently flips one back
// to opt-in would make the UI quietly stop running that scanner.
func TestAnalysisDefaultsOn(t *testing.T) {
	for _, k := range analysisDefaultOnEnv {
		t.Setenv(k, "") // hermetic: no override from the runner env
	}
	c := Load()
	on := map[string]bool{
		"Judgments": c.JudgmentsEnabled, "SAST": c.SASTEnabled, "SecretScan": c.SecretScanEnabled,
		"Misconfig": c.MisconfigEnabled, "Suppression": c.SuppressionEnabled, "VEX": c.VEXEnabled,
		"Compliance": c.ComplianceEnabled, "ScanCache": c.ScanCacheEnabled, "ImageRootFS": c.ImageRootFSEnabled,
		"OwnedAdvisory": c.OwnedAdvisoryEnabled, "Reachability": c.ReachabilityEnabled,
		// SBOMCrossCheck is deliberately absent: its second producer is Syft, so it is opt-in rather
		// than effective-by-default (see TestExternalSetupDefaultsOff). CrossCheck stays on because it
		// diffs detection sources, which are advisory data and need no third-party binary.
		"CrossCheck": c.CrossCheckEnabled,
		"GoModGraph": c.GoModGraphEnabled,
		// Source-only Tier-1 import reachability (D4.2): default ON. Each fails to "unknown" on any coverage
		// gap and only ever produces a bounded, independently-confirmed priority de-escalation, never a
		// suppression, so default-on cannot hide a real vulnerability.
		"PyReach": c.PyReachabilityEnabled, "JSReach": c.JSReachabilityEnabled,
		"RustReach": c.RustReachabilityEnabled, "PHPReach": c.PHPReachabilityEnabled,
		"RubyReach": c.RubyReachabilityEnabled,
	}
	for name, v := range on {
		if !v {
			t.Errorf("%s must default ON (effective-by-default policy)", name)
		}
	}
	// And it stays opt-out-able.
	t.Setenv("SYNAPSE_SAST_ENABLED", "false")
	if Load().SASTEnabled {
		t.Error("SYNAPSE_SAST_ENABLED=false must disable it")
	}
	t.Setenv("SYNAPSE_PYREACH_ENABLED", "false")
	if Load().PyReachabilityEnabled {
		t.Error("SYNAPSE_PYREACH_ENABLED=false must disable Tier-1 python reachability")
	}
}

// TestExternalSetupDefaultsOff pins that capabilities needing external setup, or unsafe when
// unsandboxed, stay OFF by default: a fresh server starts cleanly and never runs untrusted build
// logic or contacts an LLM without an explicit opt-in.
func TestExternalSetupDefaultsOff(t *testing.T) {
	for _, k := range []string{
		"SYNAPSE_SANDBOX_ENABLED", "SYNAPSE_AGENT_ENABLED", "SYNAPSE_TAINT_ENABLED",
		"SYNAPSE_PYREACH_TIER2_ENABLED", "SYNAPSE_SECRET_HISTORY_ENABLED", "SYNAPSE_JVM_REACHABILITY_ENABLED",
		"SYNAPSE_MAVEN_RESOLVE_ENABLED", "SYNAPSE_GRADLE_RESOLVE_ENABLED", "SYNAPSE_JARHASH_ONLINE_ENABLED",
		"SYNAPSE_WRITEUP_DRAFTS_ENABLED", "SYNAPSE_OFFLINE", "SYNAPSE_IGNORE_UNFIXED",
		"SYNAPSE_SBOM_CROSSCHECK_ENABLED",
	} {
		t.Setenv(k, "")
	}
	c := Load()
	// Python semantic taint is deliberately NOT in this off-by-default set: it is source-only (synapse-ast
	// parses target code with tree-sitter, never compiling or executing it) and degrades to a clean no-op
	// when the sidecar is absent, so it is safe to run in the default scan (see TestPythonTaintDefaultsOn).
	off := map[string]bool{
		"Sandbox": c.SandboxEnabled, "Agent": c.AgentEnabled, "Taint": c.TaintEnabled,
		"PythonTier2": c.PySemanticReachabilityEnabled, "SecretHistory": c.SecretHistoryEnabled,
		"MavenResolve": c.MavenResolveEnabled, "GradleResolve": c.GradleResolveEnabled,
		"JarHashOnline": c.JarHashOnlineEnabled, "WriteupDrafts": c.WriteupDraftsEnabled,
		"Offline": c.Offline, "IgnoreUnfixed": c.IgnoreUnfixed, "JVMReachability": c.JVMReachabilityEnabled,
		// The owned parsers are the primary SBOM producer, so the only second producer is Syft. On by
		// default this made a stock deployment depend on a third-party binary to scan normally.
		"SBOMCrossCheck": c.SBOMCrossCheckEnabled,
	}
	for name, v := range off {
		if v {
			t.Errorf("%s must default OFF (needs external setup / opt-in)", name)
		}
	}
}

func TestLoadPythonSemanticReachability(t *testing.T) {
	t.Setenv("SYNAPSE_PYREACH_TIER2_ENABLED", "true")
	t.Setenv("SYNAPSE_PYTAINT_ENABLED", "true")
	t.Setenv("SYNAPSE_AST_BIN", "custom-synapse-ast")
	config := Load()
	if !config.PySemanticReachabilityEnabled || !config.PythonTaintEnabled || config.ASTBin != "custom-synapse-ast" {
		t.Fatalf("python semantic config = reach:%v taint:%v bin:%q", config.PySemanticReachabilityEnabled, config.PythonTaintEnabled, config.ASTBin)
	}
}

func TestFPTriageModeDefaultsToShadow(t *testing.T) {
	t.Setenv("SYNAPSE_FP_TRIAGE_MODE", "")
	if got := Load().FPTriageMode; got != "shadow" {
		t.Fatalf("default FP triage mode = %q, want shadow", got)
	}
	t.Setenv("SYNAPSE_FP_TRIAGE_MODE", "  ENFORCE ")
	if got := Load().FPTriageMode; got != "enforce" {
		t.Fatalf("normalized FP triage mode = %q, want enforce", got)
	}
	t.Setenv("SYNAPSE_FP_TRIAGE_MODE", "automatic")
	if got := Load().FPTriageMode; got != "shadow" {
		t.Fatalf("unknown FP triage mode = %q, want fail-closed shadow", got)
	}
}

func TestFPTriageBudgetDefaultsAndBounds(t *testing.T) {
	t.Setenv("SYNAPSE_FP_TRIAGE_MAX_FINDINGS", "")
	t.Setenv("SYNAPSE_FP_TRIAGE_CONCURRENCY", "")
	cfg := Load()
	if cfg.FPTriageMaxFindings != defaultFPTriageMaxFindings || cfg.FPTriageConcurrency != defaultFPTriageConcurrency {
		t.Fatalf("default FP triage budget = (%d,%d), want (%d,%d)", cfg.FPTriageMaxFindings, cfg.FPTriageConcurrency, defaultFPTriageMaxFindings, defaultFPTriageConcurrency)
	}

	t.Setenv("SYNAPSE_FP_TRIAGE_MAX_FINDINGS", "25")
	t.Setenv("SYNAPSE_FP_TRIAGE_CONCURRENCY", "3")
	cfg = Load()
	if cfg.FPTriageMaxFindings != 25 || cfg.FPTriageConcurrency != 3 {
		t.Fatalf("configured FP triage budget = (%d,%d), want (25,3)", cfg.FPTriageMaxFindings, cfg.FPTriageConcurrency)
	}

	for _, tc := range []struct {
		maxFindings string
		concurrency string
	}{
		{"0", "0"},
		{"-1", "-1"},
		{"1001", "33"},
		{"not-a-number", "not-a-number"},
	} {
		t.Setenv("SYNAPSE_FP_TRIAGE_MAX_FINDINGS", tc.maxFindings)
		t.Setenv("SYNAPSE_FP_TRIAGE_CONCURRENCY", tc.concurrency)
		cfg = Load()
		if cfg.FPTriageMaxFindings != defaultFPTriageMaxFindings || cfg.FPTriageConcurrency != defaultFPTriageConcurrency {
			t.Errorf("invalid FP triage budget (%q,%q) = (%d,%d), want safe defaults", tc.maxFindings, tc.concurrency, cfg.FPTriageMaxFindings, cfg.FPTriageConcurrency)
		}
	}
}

func TestFPTriageOperationalBudgetAndCircuitConfig(t *testing.T) {
	for _, key := range []string{"SYNAPSE_FP_TRIAGE_MAX_TOKENS", "SYNAPSE_FP_TRIAGE_MAX_COST_MICRO_USD", "SYNAPSE_FP_TRIAGE_CIRCUIT_FAILURES", "SYNAPSE_FP_TRIAGE_CIRCUIT_COOLDOWN"} {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.FPTriageMaxTokens != defaultFPTriageMaxTokens || cfg.FPTriageMaxCostMicroUSD != 0 || cfg.FPTriageCircuitFailures != defaultFPTriageCircuitFailures || cfg.FPTriageCircuitCooldown != time.Minute {
		t.Fatalf("operational defaults = tokens:%d cost:%d failures:%d cooldown:%s", cfg.FPTriageMaxTokens, cfg.FPTriageMaxCostMicroUSD, cfg.FPTriageCircuitFailures, cfg.FPTriageCircuitCooldown)
	}
	t.Setenv("SYNAPSE_FP_TRIAGE_MAX_TOKENS", "25000")
	t.Setenv("SYNAPSE_FP_TRIAGE_MAX_COST_MICRO_USD", "4000")
	t.Setenv("SYNAPSE_FP_TRIAGE_CIRCUIT_FAILURES", "3")
	t.Setenv("SYNAPSE_FP_TRIAGE_CIRCUIT_COOLDOWN", "30s")
	cfg = Load()
	if cfg.FPTriageMaxTokens != 25000 || cfg.FPTriageMaxCostMicroUSD != 4000 || cfg.FPTriageCircuitFailures != 3 || cfg.FPTriageCircuitCooldown != 30*time.Second {
		t.Fatalf("operational config = tokens:%d cost:%d failures:%d cooldown:%s", cfg.FPTriageMaxTokens, cfg.FPTriageMaxCostMicroUSD, cfg.FPTriageCircuitFailures, cfg.FPTriageCircuitCooldown)
	}
}

func TestFPTriageVerifierIdentityConfig(t *testing.T) {
	for _, key := range []string{
		"SYNAPSE_LLM_BASE_URL", "SYNAPSE_LLM_API_KEY", "SYNAPSE_LLM_PROVIDER", "SYNAPSE_FP_TRIAGE_PROVIDER",
		"SYNAPSE_VERIFIER_BASE_URL", "SYNAPSE_VERIFIER_API_KEY", "SYNAPSE_VERIFIER_PROVIDER",
		"SYNAPSE_FP_TRIAGE_INDEPENDENCE",
	} {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.VerifierBaseURL != cfg.LLMBaseURL || cfg.VerifierAPIKey != cfg.LLMAPIKey ||
		cfg.VerifierProvider != cfg.LLMProvider || cfg.FPTriageProvider != cfg.LLMProvider || cfg.LLMProvider != "openai-compatible" {
		t.Fatal("verifier transport defaults must follow proposer without losing provider metadata")
	}
	if cfg.FPTriageIndependence != "model_family" {
		t.Fatalf("default independence = %q, want model_family", cfg.FPTriageIndependence)
	}

	t.Setenv("SYNAPSE_LLM_BASE_URL", "https://proposer.example/v1")
	t.Setenv("SYNAPSE_LLM_API_KEY", "proposer-secret")
	t.Setenv("SYNAPSE_LLM_PROVIDER", " OpenAI ")
	t.Setenv("SYNAPSE_FP_TRIAGE_PROVIDER", " Azure-OpenAI ")
	t.Setenv("SYNAPSE_VERIFIER_PROVIDER", "")
	if got := Load().VerifierProvider; got != "azure-openai" {
		t.Fatalf("implicit verifier provider = %q, want fail-closed proposer provider", got)
	}
	t.Setenv("SYNAPSE_VERIFIER_BASE_URL", "https://verifier.example/v1")
	t.Setenv("SYNAPSE_VERIFIER_API_KEY", "verifier-secret")
	t.Setenv("SYNAPSE_VERIFIER_PROVIDER", " Anthropic ")
	t.Setenv("SYNAPSE_FP_TRIAGE_INDEPENDENCE", " PROVIDER ")
	cfg = Load()
	if cfg.VerifierBaseURL != "https://verifier.example/v1" || cfg.VerifierAPIKey != "verifier-secret" ||
		cfg.LLMProvider != "openai" || cfg.FPTriageProvider != "azure-openai" || cfg.VerifierProvider != "anthropic" || cfg.FPTriageIndependence != "provider" {
		t.Fatal("independent verifier configuration was not preserved")
	}

	t.Setenv("SYNAPSE_FP_TRIAGE_INDEPENDENCE", "different-ish")
	if got := Load().FPTriageIndependence; got != "disabled" {
		t.Fatalf("unknown independence policy = %q, want fail-closed disabled", got)
	}
}

// TestLoadSBOMProducer confirms the SBOM producer defaults to the owned engine (EPIC #1034, #1037) and
// honors the env override back to syft (the documented rollback).
func TestLoadSBOMProducer(t *testing.T) {
	t.Setenv("SYNAPSE_SBOM_PRODUCER", "")
	if got := Load().SBOMProducer; got != "ownsbom" {
		t.Errorf("SBOMProducer default = %q, want ownsbom (owned engine is the shipped default)", got)
	}
	// Rollback: SYNAPSE_SBOM_PRODUCER=syft restores the pinned Syft binary.
	t.Setenv("SYNAPSE_SBOM_PRODUCER", "syft")
	if got := Load().SBOMProducer; got != "syft" {
		t.Errorf("SBOMProducer from env = %q, want syft (rollback)", got)
	}
}

// TestLoadMaxWorkspaceBytes confirms the acquire workspace cap defaults to 2 GiB and honors a
// byte override (including values beyond int32) via SYNAPSE_MAX_WORKSPACE_BYTES.
func TestProjectSourceCaptureDefaults(t *testing.T) {
	for _, key := range []string{
		"SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR", "SYNAPSE_PROJECT_SOURCE_RETENTION",
		"SYNAPSE_PROJECT_SOURCE_MAX_FILE_BYTES", "SYNAPSE_PROJECT_SOURCE_MAX_FILES", "SYNAPSE_PROJECT_SOURCE_MAX_BYTES",
	} {
		t.Setenv(key, "")
	}
	cfg := Load()
	if !filepath.IsAbs(cfg.ProjectSourceArtifactDir) || cfg.ProjectSourceRetention != 90*24*time.Hour || cfg.ProjectSourceMaxFileBytes != 2<<20 || cfg.ProjectSourceMaxFiles != 10_000 || cfg.ProjectSourceMaxBytes != 500<<20 {
		t.Fatalf("source capture defaults = %+v", cfg)
	}
}

func TestEngagementSourceArchiveRootIsPersistentAndExplicit(t *testing.T) {
	t.Setenv("SYNAPSE_ENGAGEMENT_SOURCE_DIR", "")
	root := Load().EngagementSourceDir
	if !filepath.IsAbs(root) || !strings.HasSuffix(root, filepath.Join("synapse", "engagement-sources")) {
		t.Fatalf("uploaded archive root must be persistent absolute application data: %q", root)
	}
	t.Setenv("SYNAPSE_ENGAGEMENT_SOURCE_DIR", "/operator/source-archives")
	if got := Load().EngagementSourceDir; got != "/operator/source-archives" {
		t.Fatalf("explicit archive root ignored: %q", got)
	}
	t.Setenv("SYNAPSE_ENGAGEMENT_SOURCE_DIR", "relative/source-archives")
	if got := Load().EngagementSourceDir; got != "relative/source-archives" {
		t.Fatal("unsafe relative configuration must be rejected by the adapter, not silently rebased")
	}
}

func TestProjectAnalysisCompletionTimeout(t *testing.T) {
	t.Setenv("SYNAPSE_SCAN_TIMEOUT", "2m")
	t.Setenv("SYNAPSE_PROJECT_ANALYSIS_COMPLETION_TIMEOUT", "")
	if got := Load().ProjectAnalysisCompletionTimeout; got != 2*time.Minute {
		t.Fatalf("default completion timeout=%s, want 2m", got)
	}
	t.Setenv("SYNAPSE_PROJECT_ANALYSIS_COMPLETION_TIMEOUT", "45s")
	if got := Load().ProjectAnalysisCompletionTimeout; got != 45*time.Second {
		t.Fatalf("override completion timeout=%s, want 45s", got)
	}
	t.Setenv("SYNAPSE_SCAN_TIMEOUT", "0s")
	t.Setenv("SYNAPSE_PROJECT_ANALYSIS_COMPLETION_TIMEOUT", "0s")
	if got := Load().ProjectAnalysisCompletionTimeout; got != time.Minute {
		t.Fatalf("disabled timeout fallback=%s, want 1m", got)
	}
}

func TestLoadMaxWorkspaceBytes(t *testing.T) {
	t.Setenv("SYNAPSE_MAX_WORKSPACE_BYTES", "")
	if got := Load().MaxWorkspaceBytes; got != 2<<30 {
		t.Errorf("MaxWorkspaceBytes default = %d, want %d", got, int64(2<<30))
	}
	t.Setenv("SYNAPSE_MAX_WORKSPACE_BYTES", "8589934592") // 8 GiB, exceeds int32
	if got := Load().MaxWorkspaceBytes; got != 8589934592 {
		t.Errorf("MaxWorkspaceBytes from env = %d, want 8589934592", got)
	}
}

func TestLoadDASTCeilingsFailClosed(t *testing.T) {
	t.Setenv("SYNAPSE_DAST_MAX_REAUTH", "3")
	t.Setenv("SYNAPSE_DAST_RATE_PER_SEC", "6")
	t.Setenv("SYNAPSE_DAST_CONCURRENCY", "5")
	t.Setenv("SYNAPSE_DAST_MAX_DEPTH", "9")
	t.Setenv("SYNAPSE_DAST_MAX_PAGES", "2001")
	t.Setenv("SYNAPSE_DAST_MAX_REQUESTS", "20001")
	t.Setenv("SYNAPSE_DAST_MAX_WALL_CLOCK", "31m")
	config := Load()
	if config.DASTMaxReauth != 2 || config.DASTRatePerSec != 5 || config.DASTConcurrency != 4 || config.DASTMaxDepth != 8 || config.DASTMaxPages != 2000 || config.DASTMaxRequests != 20000 || config.DASTMaxWallClock != 30*time.Minute {
		t.Fatalf("DAST ceilings did not fail closed: %+v", config)
	}
}

func TestLoadDatabaseMigrationDSN(t *testing.T) {
	t.Setenv("SYNAPSE_DB_DSN", "postgres://app@example/app")
	t.Setenv("SYNAPSE_DB_MIGRATION_DSN", "postgres://owner@example/app")
	t.Setenv("SYNAPSE_DB_HALT_WRITER_DSN", "postgres://halt@example/app")
	cfg := Load()
	if got := cfg.DBMigrationDSN; got != "postgres://owner@example/app" {
		t.Fatalf("migration DSN = %q", got)
	}
	if got := cfg.DBHaltWriterDSN; got != "postgres://halt@example/app" {
		t.Fatalf("halt writer DSN = %q", got)
	}
}

func TestValidateResponseExecutionPostureRequiresSeparatedHaltWriter(t *testing.T) {
	cfg := Config{
		ResponseExecutionEnabled: true, FleetEnabled: true, FleetAssetsEnabled: true,
		FleetHostIngestEnabled: true, FleetTelemetryIngestEnabled: true, FleetKeyRegistrationEnabled: true,
		ResponseCommandSigningKeyFile: "key.json", ResponseCommandTTL: time.Minute, ResponseExecutionPollInterval: time.Millisecond,
		DBDSN: "postgres://runtime@db.example/synapse", DBMigrationDSN: "postgres://owner@db.example/synapse",
	}
	if err := cfg.ValidateResponseExecutionPosture(); err == nil {
		t.Fatal("response execution without SYNAPSE_DB_HALT_WRITER_DSN must fail")
	}
	cfg.DBHaltWriterDSN = "postgres://halt@db.example/synapse"
	if err := cfg.ValidateResponseExecutionPosture(); err != nil {
		t.Fatalf("separate response database identities rejected: %v", err)
	}
	cfg.DBHaltWriterDSN = cfg.DBDSN
	if err := cfg.ValidateResponseExecutionPosture(); err == nil {
		t.Fatal("runtime and halt-writer database users must be distinct")
	}
}

// TestValidateResponseExecutionPostureWithoutMigrationDSN covers the production API, which the chart no
// longer gives the DDL credential (#1559 section 6). The runtime DSN must not stand in for the missing
// owner DSN, or the check compares the runtime role with itself and refuses every install.
func TestValidateResponseExecutionPostureWithoutMigrationDSN(t *testing.T) {
	base := Config{
		ResponseExecutionEnabled: true, FleetEnabled: true, FleetAssetsEnabled: true,
		FleetHostIngestEnabled: true, FleetTelemetryIngestEnabled: true, FleetKeyRegistrationEnabled: true,
		ResponseCommandSigningKeyFile: "key.json", ResponseCommandTTL: time.Minute, ResponseExecutionPollInterval: time.Millisecond,
		DBDSN: "postgres://runtime@db.example/synapse",
	}
	for _, tc := range []struct {
		name, migration, halt string
		wantErr               bool
	}{
		{name: "distinct runtime and halt writer", halt: "postgres://halt@db.example/synapse"},
		{name: "keyword form halt writer", halt: "host=db.example user=halt dbname=synapse"},
		{name: "halt writer reuses the runtime user", halt: "postgres://runtime@db.example/other", wantErr: true},
		{name: "halt writer without a user", halt: "postgres://db.example/synapse", wantErr: true},
		{name: "blank migration DSN is treated as absent", migration: "  ", halt: "postgres://halt@db.example/synapse"},
		{name: "owner DSN present still checks all three", migration: "postgres://runtime@db.example/synapse", halt: "postgres://halt@db.example/synapse", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.DBMigrationDSN = tc.migration
			cfg.DBHaltWriterDSN = tc.halt
			err := cfg.ValidateResponseExecutionPosture()
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateResponseExecutionPosture() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// TestLoadObservabilityDefaults pins the opt-in-metrics / on-by-default-access-log
// posture: metrics stay off and loopback-bound until explicitly enabled, while
// access logging is on by default so a fresh deployment gets request correlation
// without operator action.
func TestLoadObservabilityDefaults(t *testing.T) {
	config := Load()
	if config.MetricsEnabled {
		t.Error("SYNAPSE_METRICS_ENABLED must default to false (opt-in)")
	}
	if config.MetricsAddr != "127.0.0.1:9090" {
		t.Errorf("MetricsAddr default = %q, want 127.0.0.1:9090 (loopback-only)", config.MetricsAddr)
	}
	if !config.AccessLogEnabled {
		t.Error("SYNAPSE_ACCESS_LOG_ENABLED must default to true")
	}
}

func TestLoadObservabilityFromEnv(t *testing.T) {
	t.Setenv("SYNAPSE_METRICS_ENABLED", "true")
	t.Setenv("SYNAPSE_METRICS_ADDR", "0.0.0.0:9999")
	t.Setenv("SYNAPSE_ACCESS_LOG_ENABLED", "false")
	config := Load()
	if !config.MetricsEnabled {
		t.Error("SYNAPSE_METRICS_ENABLED=true must enable metrics")
	}
	if config.MetricsAddr != "0.0.0.0:9999" {
		t.Errorf("MetricsAddr = %q, want 0.0.0.0:9999", config.MetricsAddr)
	}
	if config.AccessLogEnabled {
		t.Error("SYNAPSE_ACCESS_LOG_ENABLED=false must disable access logging")
	}
}

func TestValidateOIDCPosture(t *testing.T) {
	valid := Config{OIDCEnabled: true, OIDCIssuer: "https://issuer.example", OIDCClientID: "client", OIDCClientSecret: "secret", OIDCRedirectURL: "https://synapse.example/api/auth/oidc/callback", OIDCFrontendURL: "https://synapse.example/", OIDCTenantID: "tenant", OIDCGroupRoleMapping: []string{"admins=admin"}, OIDCTransactionTTL: time.Minute, OIDCSessionTTL: time.Hour}
	if err := valid.ValidateOIDCPosture(); err != nil {
		t.Fatalf("valid OIDC posture: %v", err)
	}
	valid.OIDCClientSecret = ""
	if err := valid.ValidateOIDCPosture(); err == nil {
		t.Fatal("missing OIDC client secret must fail")
	}
	valid.OIDCClientSecret = "secret"
	for _, issuer := range []string{"http://issuer.example", "https://issuer.example/?tenant=a", "https://issuer.example/#x", "issuer.example", "https://"} {
		valid.OIDCIssuer = issuer
		err := valid.ValidateOIDCPosture()
		if err == nil || !strings.Contains(err.Error(), "SYNAPSE_OIDC_ISSUER") {
			t.Fatalf("issuer %q must fail OIDC posture naming SYNAPSE_OIDC_ISSUER, got %v", issuer, err)
		}
	}
	valid.OIDCIssuer = "https://issuer.example/realms/synapse/"
	if err := valid.ValidateOIDCPosture(); err != nil {
		t.Fatalf("an issuer with a path and trailing slash is valid: %v", err)
	}
	valid.OIDCFrontendURL = "https://synapse.example/?next=https://attacker.example"
	if err := valid.ValidateOIDCPosture(); err == nil {
		t.Fatal("request-like OIDC frontend URL must fail")
	}
}

// The group-role mapping is no longer required and is only parsed for compatibility: a
// deployment that still sets it starts, with a deprecation warning.
func TestOIDCGroupRoleMappingIsOptionalAndDeprecated(t *testing.T) {
	cfg := Config{OIDCEnabled: true, OIDCIssuer: "https://issuer.example", OIDCClientID: "client", OIDCClientSecret: "secret", OIDCRedirectURL: "https://synapse.example/api/auth/oidc/callback", OIDCFrontendURL: "https://synapse.example/", OIDCTenantID: "tenant", OIDCTransactionTTL: time.Minute, OIDCSessionTTL: time.Hour}
	if err := cfg.ValidateOIDCPosture(); err != nil {
		t.Fatalf("OIDC without a group mapping must be valid: %v", err)
	}
	if warnings := cfg.OIDCDeprecationWarnings(); len(warnings) != 0 {
		t.Fatalf("no mapping must produce no warning: %v", warnings)
	}
	t.Setenv("SYNAPSE_OIDC_GROUP_ROLE_MAPPING", "admins=admin,readers=readonly")
	loaded := Load()
	if len(loaded.OIDCGroupRoleMapping) != 2 {
		t.Fatalf("legacy mapping must stay parse-compatible: %v", loaded.OIDCGroupRoleMapping)
	}
	if warnings := loaded.OIDCDeprecationWarnings(); len(warnings) != 1 || !strings.Contains(warnings[0], "SYNAPSE_OIDC_GROUP_ROLE_MAPPING") {
		t.Fatalf("legacy mapping must warn: %v", warnings)
	}
}

func TestPublicBaseURLLoadAndValidation(t *testing.T) {
	t.Setenv("SYNAPSE_OIDC_FRONTEND_URL", "https://console.example/app/")
	t.Setenv("SYNAPSE_PUBLIC_BASE_URL", "")
	cfg := Load()
	if cfg.PublicBaseURL != "https://console.example/app/" || cfg.EffectivePublicBaseURL() != cfg.OIDCFrontendURL {
		t.Fatalf("public base did not default to OIDC frontend: %q", cfg.PublicBaseURL)
	}
	if err := cfg.ValidatePublicBaseURL(); err != nil {
		t.Fatalf("valid fallback rejected: %v", err)
	}
	t.Setenv("SYNAPSE_PUBLIC_BASE_URL", "https://public.example/console")
	cfg = Load()
	if cfg.PublicBaseURL != "https://public.example/console" || cfg.EffectivePublicBaseURL() != cfg.PublicBaseURL {
		t.Fatalf("explicit base did not override the frontend: %q", cfg.PublicBaseURL)
	}
	if err := cfg.ValidatePublicBaseURL(); err != nil {
		t.Fatalf("valid override rejected: %v", err)
	}
}

func TestValidatePublicBaseURLRejectsUnsafeOrigins(t *testing.T) {
	for _, input := range []string{
		"http://console.example", "/engagements/eng-1", "//console.example",
		"https://user:password@console.example", "https://console.example/?return=attacker",
		"https://console.example/#fragment", "https://console.example/?",
		"https://console.example/%0a", "https://console.example/../admin", "https://console.example/%252e%252e/admin",
		"https://console.example:65536/path", "https://console.example:0/path",
		"https://exa\u202emple.com", "https://ex\u200bample.com",
		"https://exa%E2%80%AEple.com", "https://exa%C2%A0ple.com",
		" https://console.example", "https://console.example\\evil",
	} {
		t.Run(input, func(t *testing.T) {
			err := (Config{PublicBaseURL: input}).ValidatePublicBaseURL()
			if err == nil {
				t.Fatal("unsafe console base accepted")
			}
			if strings.Contains(err.Error(), "password") {
				t.Fatal("validation leaked credentials")
			}
		})
	}
	if err := (Config{}).ValidatePublicBaseURL(); err != nil {
		t.Fatalf("unset optional base rejected: %v", err)
	}
	if err := (Config{OIDCFrontendURL: "http://insecure.example"}).ValidatePublicBaseURL(); err == nil {
		t.Fatal("unsafe fallback accepted")
	}
}

func TestNotificationUnsubscribeURLLoadAndValidation(t *testing.T) {
	t.Setenv("SYNAPSE_NOTIFICATION_UNSUBSCRIBE_URL", "https://mail.example/unsubscribe?list=security")
	if cfg := Load(); cfg.NotificationUnsubscribeURL != "https://mail.example/unsubscribe?list=security" || cfg.ValidateNotificationUnsubscribeURL() != nil {
		t.Fatalf("valid unsubscribe URL rejected: %+v", cfg)
	}
	for _, input := range []string{
		"http://mail.example/unsubscribe", "/unsubscribe", "https://user:password@mail.example/unsubscribe",
		"https://mail.example/unsubscribe\r\nBcc: attacker@example.com", " https://mail.example/unsubscribe",
		"https://mail.example/unsubscribe path", "https://mail.example/<unsubscribe>",
	} {
		t.Run(input, func(t *testing.T) {
			err := (Config{NotificationUnsubscribeURL: input}).ValidateNotificationUnsubscribeURL()
			if err == nil {
				t.Fatal("unsafe unsubscribe URL accepted")
			}
			if strings.Contains(err.Error(), "password") {
				t.Fatal("validation leaked credentials")
			}
		})
	}
	if err := (Config{}).ValidateNotificationUnsubscribeURL(); err != nil {
		t.Fatalf("unset unsubscribe URL rejected: %v", err)
	}
}

func TestProductionOIDCRequiresPostgres(t *testing.T) {
	cfg := Config{Environment: "production", OIDCEnabled: true, DBAutoMigrate: false}
	if err := cfg.ValidateMigrationPosture(); err == nil {
		t.Fatal("production OIDC without database must fail")
	}
	cfg.DBDSN = "postgres://synapse"
	if err := cfg.ValidateMigrationPosture(); err != nil {
		t.Fatalf("production OIDC with database: %v", err)
	}
}

// TestPythonTaintDefaultsOn pins that source-only Python value-flow taint runs in the default scan (D5.1):
// it is safe by default because synapse-ast only parses the target (never builds/executes it) and degrades
// to a clean no-op when the sidecar is absent. An explicit false still disables it.
func TestPythonTaintDefaultsOn(t *testing.T) {
	t.Setenv("SYNAPSE_PYTAINT_ENABLED", "")
	if !Load().PythonTaintEnabled {
		t.Error("Python semantic taint must be ON by default (source-only, sidecar-gated)")
	}
	t.Setenv("SYNAPSE_PYTAINT_ENABLED", "false")
	if Load().PythonTaintEnabled {
		t.Error("SYNAPSE_PYTAINT_ENABLED=false must disable Python taint")
	}
}

func TestLoadAssessmentLifecycleDefaultsFailClosed(t *testing.T) {
	for _, key := range []string{
		"SYNAPSE_ASSESSMENT_CYCLE_API_ENABLED",
		"SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_ENABLED",
		"SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_TENANTS",
		"SYNAPSE_ASSESSMENT_SNAPSHOT_ENABLED",
		"SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_ENABLED",
		"SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_TENANTS",
		"SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_ENABLED",
		"SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_TENANTS",
		"SYNAPSE_ASSESSMENT_LIFECYCLE_READ_ENABLED",
		"SYNAPSE_ASSESSMENT_LIFECYCLE_READ_TENANTS",
		"SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_ENABLED",
		"SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_TENANTS",
		"SYNAPSE_ASSESSMENT_CLOSURE_REPORT_ENABLED",
		"SYNAPSE_ASSESSMENT_MIGRATION_BATCH_SIZE",
		"SYNAPSE_ASSESSMENT_PROCESS_TENANT_JOBS",
		"SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_WARNING",
		"SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_HARD_LIMIT",
	} {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.AssessmentCycleAPIEnabled || cfg.AssessmentCycleDualWriteEnabled || cfg.AssessmentSnapshotEnabled || cfg.AssessmentSnapshotCompletionEnabled || cfg.AssessmentShadowEnabled || cfg.AssessmentLifecycleReadEnabled || cfg.AssessmentLifecycleUIDefault || cfg.AssessmentClosureEnabled {
		t.Fatal("assessment lifecycle flags must remain disabled by default")
	}
	if cfg.AssessmentBatchSize != 500 || cfg.AssessmentTenantJobs != 4 || cfg.AssessmentBacklogWarning != 500 || cfg.AssessmentBacklogHardLimit != 1000 {
		t.Fatalf("assessment lifecycle limits = (%d,%d,%d,%d)", cfg.AssessmentBatchSize, cfg.AssessmentTenantJobs, cfg.AssessmentBacklogWarning, cfg.AssessmentBacklogHardLimit)
	}
}

func TestValidateAssessmentLifecycleRollout(t *testing.T) {
	valid := Config{
		AssessmentCycleDualWriteEnabled:     true,
		AssessmentCycleDualWriteTenants:     []string{"tenant-a"},
		AssessmentSnapshotEnabled:           true,
		AssessmentShadowEnabled:             true,
		AssessmentShadowTenants:             []string{"tenant-a", "tenant-b"},
		AssessmentLifecycleReadEnabled:      true,
		AssessmentLifecycleReadTenants:      []string{"tenant-a", "tenant-b"},
		AssessmentLifecycleUIDefault:        true,
		AssessmentLifecycleUITenants:        []string{"tenant-a"},
		AssessmentSnapshotCompletionEnabled: true,
		AssessmentSnapshotCompletionTenants: []string{"tenant-a"},
		AssessmentBatchSize:                 500,
		AssessmentTenantJobs:                4,
		AssessmentBacklogWarning:            500,
		AssessmentBacklogHardLimit:          1000,
		AssessmentClosureEnabled:            true,
	}
	if err := valid.ValidateAssessmentLifecycleRollout(); err != nil {
		t.Fatalf("valid assessment lifecycle rollout: %v", err)
	}

	invalid := valid
	invalid.AssessmentCycleDualWriteTenants = nil
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("dual-write without a tenant allowlist must fail")
	}
	invalid = valid
	invalid.AssessmentShadowTenants = nil
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("shadow generation without a tenant allowlist must fail")
	}
	invalid = valid
	invalid.AssessmentSnapshotEnabled = false
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("shadow generation without snapshots must fail")
	}
	invalid = valid
	invalid.AssessmentLifecycleUITenants = []string{"tenant-c"}
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("UI tenant outside read allowlist must fail")
	}
	invalid = valid
	invalid.AssessmentSnapshotCompletionTenants = []string{"tenant-c"}
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("Snapshot completion tenant outside read allowlist must fail")
	}

	invalid = valid
	invalid.AssessmentLifecycleReadTenants = []string{"tenant-c"}
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("read tenant outside shadow allowlist must fail")
	}
	invalid = valid
	invalid.AssessmentBatchSize = 2001
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("unbounded assessment batch size must fail")
	}
	invalid = valid
	invalid.AssessmentTenantJobs = 5
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("unbounded assessment tenant concurrency must fail")
	}
	invalid = valid
	invalid.AssessmentBacklogHardLimit = 499
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("hard backlog limit below warning threshold must fail")
	}
	invalid = valid
	invalid.AssessmentSnapshotEnabled = false
	if err := invalid.ValidateAssessmentLifecycleRollout(); err == nil {
		t.Fatal("closure without snapshots must fail")
	}
}

func TestAssessmentLifecycleTenantGates(t *testing.T) {
	cfg := Config{
		AssessmentCycleDualWriteEnabled:     true,
		AssessmentCycleDualWriteTenants:     []string{"tenant-a"},
		AssessmentShadowEnabled:             true,
		AssessmentShadowTenants:             []string{"tenant-a"},
		AssessmentLifecycleReadEnabled:      true,
		AssessmentLifecycleReadTenants:      []string{"*"},
		AssessmentSnapshotCompletionEnabled: true,
		AssessmentSnapshotCompletionTenants: []string{"tenant-a"},
	}
	if !cfg.AssessmentCycleDualWriteForTenant("tenant-a") || cfg.AssessmentCycleDualWriteForTenant("tenant-b") {
		t.Fatal("tenant-scoped cycle dual-write allowlist mismatch")
	}
	if !cfg.AssessmentShadowForTenant("tenant-a") || cfg.AssessmentShadowForTenant("tenant-b") {
		t.Fatal("tenant-scoped identity shadow allowlist mismatch")
	}
	if !cfg.AssessmentLifecycleReadForTenant("tenant-b") || cfg.AssessmentLifecycleUIForTenant("tenant-b") {
		t.Fatal("read wildcard or fail-closed UI gate mismatch")
	}
	if !cfg.AssessmentSnapshotCompletionForTenant("tenant-a") || cfg.AssessmentSnapshotCompletionForTenant("tenant-b") {
		t.Fatal("Snapshot completion tenant gate mismatch")
	}
}

// TestJavaTaintDefaultsOff pins that Java value-flow taint is OFF by default (opt-in while catalog breadth
// grows) and that the env flag turns it on.
func TestJavaTaintDefaultsOff(t *testing.T) {
	t.Setenv("SYNAPSE_JAVATAINT_ENABLED", "")
	if Load().JavaTaintEnabled {
		t.Error("Java taint must be OFF by default")
	}
	t.Setenv("SYNAPSE_JAVATAINT_ENABLED", "true")
	if !Load().JavaTaintEnabled {
		t.Error("SYNAPSE_JAVATAINT_ENABLED=true must enable Java taint")
	}
}

func TestVulnerabilityMaintenanceDefaultsDryRunAndBounded(t *testing.T) {
	for _, key := range []string{"SYNAPSE_VULNERABILITY_MAINTENANCE_INTERVAL", "SYNAPSE_VULNERABILITY_MAINTENANCE_DELETE_ENABLED", "SYNAPSE_VULNERABILITY_MAINTENANCE_BATCH_SIZE"} {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.VulnerabilityMaintenanceInterval != 0 || cfg.VulnerabilityMaintenanceDeleteEnabled || cfg.VulnerabilityMaintenanceBatchSize != 1000 {
		t.Fatalf("unsafe vulnerability maintenance defaults: interval=%s delete=%v batch=%d", cfg.VulnerabilityMaintenanceInterval, cfg.VulnerabilityMaintenanceDeleteEnabled, cfg.VulnerabilityMaintenanceBatchSize)
	}
	if err := cfg.ValidateVulnerabilityMaintenance(); err != nil {
		t.Fatalf("default maintenance configuration: %v", err)
	}
	cfg.VulnerabilityMaintenanceDeleteEnabled = true
	if err := cfg.ValidateVulnerabilityMaintenance(); err == nil {
		t.Fatal("deletion without a maintenance interval must fail")
	}
	cfg.VulnerabilityMaintenanceInterval = time.Hour
	if err := cfg.ValidateVulnerabilityMaintenance(); err == nil {
		t.Fatal("scheduled maintenance without leader election must fail")
	}
	cfg.LeaderElectionEnabled = true
	cfg.VulnerabilityMaintenanceBatchSize = 1001
	if err := cfg.ValidateVulnerabilityMaintenance(); err == nil {
		t.Fatal("unbounded maintenance batch must fail")
	}
}

// The configuration preflight must accept exactly the issuers the OIDC provider accepts, so a
// value that passes validation never fails late in startup and a value the provider would take
// is never refused.
func TestOIDCIssuerPreflightAgreesWithTheProvider(t *testing.T) {
	for _, issuer := range []string{
		"https://issuer.example",
		"https://issuer.example/",
		"  https://issuer.example/realms/synapse  ",
		"https://issuer.example:8443/tenant/v2.0",
		"https://user@issuer.example",
		"https://issuer.example/?",
		"http://issuer.example",
		"HTTPS://issuer.example",
		"https://issuer.example?x=1",
		"https://issuer.example/#frag",
		"https://",
		"https:///path",
		"issuer.example",
		"",
		"://bad",
		"https://iss\x00uer.example",
		"https://[::1",
	} {
		_, providerErr := oidc.NormalizeIssuer(issuer)
		if got, want := validOIDCIssuer(issuer), providerErr == nil; got != want {
			t.Errorf("issuer %q: config preflight accepts=%v, provider accepts=%v", issuer, got, want)
		}
	}
}

// TestControlWorkerProfileNeedsSharedVaultForNotifications (#1559): the control role delivers
// notifications when they are on, so it needs the vault key the API seals channel secrets with.
func TestControlWorkerProfileNeedsSharedVaultForNotifications(t *testing.T) {
	control := Config{WorkerProfile: WorkerProfileControl}
	if err := control.ValidateWorkerProfile(); err != nil {
		t.Fatalf("control without notifications: %v", err)
	}
	control.NotificationEnabled = true
	if err := control.ValidateWorkerProfile(); err == nil {
		t.Fatal("control with notifications and no shared vault key must be refused")
	}
	control.VaultMasterKey = "configured"
	if err := control.ValidateWorkerProfile(); err != nil {
		t.Fatalf("control with notifications and a vault key: %v", err)
	}
}

func TestTelemetryBatchRetentionDefaultAndBounds(t *testing.T) {
	t.Setenv("SYNAPSE_TELEMETRY_BATCH_RETENTION", "")
	cfg := Load()
	if cfg.TelemetryBatchRetention != 30*24*time.Hour {
		t.Fatalf("default telemetry batch retention = %s, want 720h", cfg.TelemetryBatchRetention)
	}
	for _, tc := range []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"0", 0, true},
		{"24h", 24 * time.Hour, true},
		{"2160h", 90 * 24 * time.Hour, true},
		{"23h59m", 23*time.Hour + 59*time.Minute, false},
		{"1m", time.Minute, false},
		{"-1h", -time.Hour, false},
	} {
		t.Setenv("SYNAPSE_TELEMETRY_BATCH_RETENTION", tc.value)
		cfg := Load()
		if cfg.TelemetryBatchRetention != tc.want {
			t.Fatalf("%s parsed as %s", tc.value, cfg.TelemetryBatchRetention)
		}
		if err := cfg.ValidateTelemetryBatchRetention(); tc.ok != (err == nil) {
			t.Fatalf("%s: err = %v, want ok=%t", tc.value, err, tc.ok)
		}
	}
}

// telemetryRetentionStartupErr runs the two checks synapse-worker's startup applies to
// SYNAPSE_TELEMETRY_BATCH_RETENTION, in the worker's order: the shared syntax check first, then the
// retention-specific zero and minimum bounds.
func telemetryRetentionStartupErr(cfg Config) error {
	if err := cfg.ValidateSettingSyntax(); err != nil {
		return err
	}
	return cfg.ValidateTelemetryBatchRetention()
}

// TestTelemetryBatchRetentionStartupValidation covers the startup inputs. Unset, empty and blank values
// take the 30-day default. Surrounding whitespace is trimmed like every typed setting. Explicit zero turns
// retention off. A value that is not a Go duration is refused as a malformed setting instead of silently
// falling back to the default, and a short one is refused by the retention bound. No error echoes the value.
func TestTelemetryBatchRetentionStartupValidation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		value     string
		unset     bool
		want      time.Duration
		ok        bool
		malformed bool
	}{
		{name: "unset", unset: true, want: DefaultTelemetryBatchRetention, ok: true},
		{name: "empty", value: "", want: DefaultTelemetryBatchRetention, ok: true},
		{name: "blank", value: "   ", want: DefaultTelemetryBatchRetention, ok: true},
		{name: "tab and newline", value: "\t\n", want: DefaultTelemetryBatchRetention, ok: true},
		{name: "explicit zero", value: "0", want: 0, ok: true},
		{name: "valid duration", value: "8760h", want: 365 * 24 * time.Hour, ok: true},
		{name: "padded duration", value: " 8760h ", want: 365 * 24 * time.Hour, ok: true},
		{name: "padded zero", value: "\t0\n", want: 0, ok: true},
		{name: "padded short duration", value: " 1h ", want: time.Hour, ok: false},
		{name: "day unit", value: "365d", want: DefaultTelemetryBatchRetention, ok: false, malformed: true},
		{name: "padded day unit", value: " 365d ", want: DefaultTelemetryBatchRetention, ok: false, malformed: true},
		{name: "year unit", value: "1y", want: DefaultTelemetryBatchRetention, ok: false, malformed: true},
		{name: "not a number", value: "forever-secret", want: DefaultTelemetryBatchRetention, ok: false, malformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_TELEMETRY_BATCH_RETENTION", tc.value)
			if tc.unset {
				if err := os.Unsetenv("SYNAPSE_TELEMETRY_BATCH_RETENTION"); err != nil {
					t.Fatal(err)
				}
			}
			cfg := Load()
			if cfg.TelemetryBatchRetention != tc.want {
				t.Fatalf("retention = %s, want %s", cfg.TelemetryBatchRetention, tc.want)
			}
			err := telemetryRetentionStartupErr(cfg)
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%t", err, tc.ok)
			}
			if got := errors.Is(err, ErrMalformedSetting); got != tc.malformed {
				t.Fatalf("malformed-setting error = %t (%v), want %t", got, err, tc.malformed)
			}
			if err != nil && !strings.Contains(err.Error(), "SYNAPSE_TELEMETRY_BATCH_RETENTION") {
				t.Fatalf("error %q does not name the setting", err)
			}
			if trimmed := strings.TrimSpace(tc.value); err != nil && trimmed != "" && strings.Contains(err.Error(), trimmed) {
				t.Fatalf("error %q repeats the configured value", err)
			}
		})
	}
}

func TestTimelineReferenceDefaultsMatchTheCorrelator(t *testing.T) {
	t.Setenv("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_DETECTION", "")
	t.Setenv("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_PAGE", "")
	want := correlation.Config{}.Normalize()
	got := Load()
	if got.FleetCorrelationMaxTimelineRefsPerDetection != want.MaxTimelineRefsPerDetection || got.FleetCorrelationMaxTimelineRefsPerPage != want.MaxTimelineRefsPerPage || got.FleetCorrelationPageSize != want.PageSize {
		t.Fatalf("limits = %d/%d page %d, want %d/%d page %d", got.FleetCorrelationMaxTimelineRefsPerDetection, got.FleetCorrelationMaxTimelineRefsPerPage, got.FleetCorrelationPageSize, want.MaxTimelineRefsPerDetection, want.MaxTimelineRefsPerPage, want.PageSize)
	}
	// An installation that only lowered the page limit still starts.
	t.Setenv("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_PAGE", "40")
	if got := Load().FleetCorrelationMaxTimelineRefsPerDetection; got != 40 {
		t.Fatalf("per-detection default = %d, want the page limit 40", got)
	}
}
