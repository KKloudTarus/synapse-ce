// Package capabilities answers one product question: which optional subsystems are switched on in
// this deployment, and which SYNAPSE_* variable switches each one.
//
// Without it the dashboard cannot tell "this subsystem is off" from "this subsystem is broken":
// every optional route is registered conditionally in the composition root, so a disabled subsystem
// and a crashed one both answer 404. The catalog is static product knowledge, so it lives in the use
// case layer; the composition root only hands it the resolved flag values.
package capabilities

import (
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Flags carries the resolved values that gate optional subsystems. Most fields mirror a
// SYNAPSE_* switch; composition-root wiring conditions are recorded explicitly when no operator
// switch exists. A subsystem whose enablement depends on more than one switch is derived here,
// once.
type Flags struct {
	Fleet                bool // SYNAPSE_FLEET_ENABLED
	FleetAssets          bool // SYNAPSE_FLEET_ASSETS_ENABLED
	FleetHostIngest      bool // SYNAPSE_FLEET_HOST_INGEST_ENABLED
	FleetClusterIngest   bool // SYNAPSE_FLEET_CLUSTER_INGEST_ENABLED
	FleetTelemetryIngest bool // SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED
	FleetDetectionIngest bool // SYNAPSE_FLEET_DETECTION_INGEST_ENABLED
	CSPM                 bool // SYNAPSE_CSPM_ENABLED
	Agent                bool // SYNAPSE_AGENT_ENABLED
	FPTriage             bool // SYNAPSE_FP_TRIAGE_ENABLED
	SLA                  bool // SYNAPSE_SLA_ENABLED
	Judgments            bool // SYNAPSE_JUDGMENTS_ENABLED
	Sandbox              bool // SYNAPSE_SANDBOX_ENABLED
	WriteupDrafts        bool // SYNAPSE_WRITEUP_DRAFTS_ENABLED
	Taint                bool // SYNAPSE_TAINT_ENABLED
	JSReachability       bool // SYNAPSE_JSREACH_ENABLED
	SingleTenant         bool // SYNAPSE_SINGLE_TENANT
	OIDC                 bool // SYNAPSE_OIDC_ENABLED
	Ownership            bool // effective SYNAPSE_OWNERSHIP_MODE != off with PostgreSQL
	InboundWebhooks      bool // SYNAPSE_INBOUND_WEBHOOKS_ENABLED
	Notifications        bool // SYNAPSE_NOTIFICATIONS_ENABLED
	Ticketing            bool // SYNAPSE_TICKETING_ENABLED
	Misconfig            bool // SYNAPSE_MISCONFIG_ENABLED
	// ASTHelper reports that an engine in this deployment runs synapse-ast. No single switch controls it.
	ASTHelper bool
	// DocumentPublishing reports that durable PostgreSQL-backed document routes are wired.
	// There is no independent environment switch: a running API has these routes only when its
	// composition root created a database pool and successfully constructed the document service.
	DocumentPublishing bool
	// NotificationChannelTypes is every channel type the notification driver registry holds, in
	// registry order. The composition root reads it from the registry, so a new driver is
	// advertised without editing this package.
	NotificationChannelTypes []string
	// NotificationProvidersDisabled is SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED: types the operator
	// switched off. They are left out of notifications.channel_types.
	NotificationProvidersDisabled []string
	// DAST carries the conditions the composition root uses to register DAST routes. nil means
	// they were not reported, and every DAST operation is advertised as unknown.
	DAST *DASTWiring
	// Observations records what the composition root saw while wiring a subsystem whose readiness
	// does not follow from its switch, keyed by capability key. A subsystem with no observation
	// gets its catalog default: wired in this process, or unknown when it depends on a worker, a
	// helper or a model provider this server does not observe.
	Observations map[string]Observation
	// Clock dates readiness. Nil uses the system clock. The catalog reads it once at construction
	// (the startup observation time) and again on every List (the observation age).
	Clock ports.Clock
}

// Capability describes one optional subsystem to a client. Key is stable API: a dashboard keys its
// navigation off it. Switch names the SYNAPSE_* variable an operator sets to change Enabled, so the
// product can say "Fleet is off because SYNAPSE_FLEET_ENABLED is false" instead of showing a dead
// link. Requires lists the keys of other capabilities this one needs, so a client can explain an
// enabled switch that still yields a disabled subsystem. Values lists the options an enabled
// capability offers, such as the channel types the notification sender supports. Planned marks a
// subsystem this build does not ship yet: it is always disabled and names no switch, so a client
// never tells an operator to set a variable that does nothing. Derived marks a capability whose
// availability comes from composition-root wiring rather than an operator-controlled switch.
// Operations, when present, splits the subsystem into history, verification and execution, each
// with its own availability, so a configured subsystem never implies that every action is served.
// Readiness is the separate, observed answer to "can it do work now": a switched-on capability is
// not confirmed ready unless this server observed it.
type Capability struct {
	Key        string
	Name       string
	Enabled    bool
	Switch     string
	Requires   []string
	Values     []string
	Planned    bool
	Derived    bool
	Readiness  Readiness
	Operations []Operation
}

// Service serves the immutable capability catalog resolved at startup.
type Service struct {
	catalog      []Capability
	observations map[string]Observation
	startedAt    time.Time
	clock        ports.Clock
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// NewService resolves the catalog from the deployment's flags. It rejects a catalog with a
// duplicate or incomplete entry, so a future edit cannot ship an ambiguous key or a capability that
// names no switch unless it is planned or derives from composition-root wiring.
func NewService(flags Flags) (*Service, error) {
	catalog := build(flags)
	if err := validate(catalog); err != nil {
		return nil, err
	}
	if err := validateObservations(catalog, flags.Observations); err != nil {
		return nil, err
	}
	clock := flags.Clock
	if clock == nil {
		clock = systemClock{}
	}
	observations := make(map[string]Observation, len(flags.Observations))
	for key, observation := range flags.Observations {
		observations[key] = observation
	}
	return &Service{catalog: catalog, observations: observations, startedAt: clock.Now(), clock: clock}, nil
}

// validate rejects a catalog with a blank field, a duplicate key, or a dependency on a capability
// that does not exist. A planned capability must be disabled and name no switch; a capability
// without a switch must explicitly declare that it derives from composition-root wiring. It runs
// at startup so a bad edit fails the process, never a request.
func validate(catalog []Capability) error {
	seen := make(map[string]bool, len(catalog))
	for _, capability := range catalog {
		if capability.Key == "" || capability.Name == "" {
			return fmt.Errorf("%w: capability %q is missing a key or name", shared.ErrValidation, capability.Key)
		}
		if capability.Planned && (capability.Enabled || capability.Switch != "") {
			return fmt.Errorf("%w: planned capability %q must be disabled and name no switch", shared.ErrValidation, capability.Key)
		}
		if !capability.Planned && !capability.Derived && capability.Switch == "" {
			return fmt.Errorf("%w: capability %q is missing a switch", shared.ErrValidation, capability.Key)
		}
		if capability.Derived && (capability.Planned || capability.Switch != "") {
			return fmt.Errorf("%w: derived capability %q must not be planned or name a switch", shared.ErrValidation, capability.Key)
		}
		if seen[capability.Key] {
			return fmt.Errorf("%w: duplicate capability key %q", shared.ErrValidation, capability.Key)
		}
		if err := validateOperations(capability.Key, capability.Operations); err != nil {
			return err
		}
		seen[capability.Key] = true
	}
	for _, capability := range catalog {
		for _, required := range capability.Requires {
			if !seen[required] {
				return fmt.Errorf("%w: capability %q requires unknown capability %q", shared.ErrValidation, capability.Key, required)
			}
		}
	}
	return nil
}

// List returns the catalog in a stable order, with each capability's readiness projected at the
// current time. The slice is copied so a caller cannot mutate the startup-resolved answer. It reads
// no I/O, so it takes no context.
func (s *Service) List() []Capability {
	now := s.clock.Now()
	out := make([]Capability, len(s.catalog))
	copy(out, s.catalog)
	for i := range out {
		out[i].Requires = cloneStrings(out[i].Requires)
		out[i].Values = cloneStrings(out[i].Values)
		if len(out[i].Operations) > 0 {
			out[i].Operations = append([]Operation(nil), out[i].Operations...)
		}
		var observation *Observation
		if o, ok := s.observations[out[i].Key]; ok {
			observation = &o
		}
		out[i].Readiness = project(out[i], readinessClassFor(out[i].Key), observation, s.startedAt, now)
	}
	return out
}

// readinessClassFor is the default readiness of an enabled capability the composition root did not
// observe. Work that runs on synapse-worker, through a sandboxed helper, or against a model provider
// is unknown, because this server records nothing about those. Everything else is served by routes
// this process wired after its constructors succeeded, so the running process is the evidence.
func readinessClassFor(key string) readinessClass {
	switch key {
	case "cspm", "sandbox", "dast", "notifications", "ticketing", "docpublish", "synapse_ast", "helm", "kustomize":
		return runsOnWorker
	case "agent", "ai_triage":
		return callsModel
	case "taint":
		return callsHelper
	}
	return wiredInProcess
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// notificationChannelTypes is the channel types a tenant may use: the driver registry's types
// (#1351) minus those the operator switched off (#1362), in registry order. When every type is
// switched off the list is empty and `values` is omitted on the wire; a client reads an enabled
// notifications.channel_types without values as "no type may be created".
func notificationChannelTypes(f Flags) []string {
	disabled := make(map[string]bool, len(f.NotificationProvidersDisabled))
	for _, name := range f.NotificationProvidersDisabled {
		disabled[name] = true
	}
	out := make([]string, 0, len(f.NotificationChannelTypes))
	for _, channelType := range f.NotificationChannelTypes {
		if !disabled[channelType] {
			out = append(out, channelType)
		}
	}
	return out
}

// build resolves each subsystem's effective enablement. A subsystem is enabled only when its own
// switch is on AND every subsystem it depends on is enabled, which is exactly the condition the
// composition root uses when it decides to register the routes.
func build(f Flags) []Capability {
	return []Capability{
		{Key: "fleet", Name: "Agent fleet transport", Enabled: f.Fleet, Switch: "SYNAPSE_FLEET_ENABLED"},
		{Key: "fleet_assets", Name: "Fleet asset model", Enabled: f.FleetAssets, Switch: "SYNAPSE_FLEET_ASSETS_ENABLED"},
		{
			Key: "fleet_host_ingest", Name: "Fleet host inventory ingest",
			Enabled: f.FleetHostIngest && f.Fleet && f.FleetAssets,
			Switch:  "SYNAPSE_FLEET_HOST_INGEST_ENABLED", Requires: []string{"fleet", "fleet_assets"},
		},
		{
			Key: "fleet_cluster_ingest", Name: "Fleet cluster inventory ingest",
			Enabled: f.FleetClusterIngest && f.Fleet && f.FleetAssets,
			Switch:  "SYNAPSE_FLEET_CLUSTER_INGEST_ENABLED", Requires: []string{"fleet", "fleet_assets"},
		},
		{
			Key: "fleet_telemetry_ingest", Name: "Fleet telemetry ingest",
			Enabled: f.FleetTelemetryIngest && f.Fleet,
			Switch:  "SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED", Requires: []string{"fleet"},
		},
		{
			Key: "fleet_detection_ingest", Name: "Fleet detection ingest",
			Enabled: f.FleetDetectionIngest && f.Fleet,
			Switch:  "SYNAPSE_FLEET_DETECTION_INGEST_ENABLED", Requires: []string{"fleet"},
		},
		{
			Key: "cspm", Name: "Cloud security posture management",
			Enabled: f.CSPM && f.FleetAssets, Switch: "SYNAPSE_CSPM_ENABLED", Requires: []string{"fleet_assets"},
		},
		{Key: "agent", Name: "AI agent orchestration", Enabled: f.Agent, Switch: "SYNAPSE_AGENT_ENABLED"},
		{Key: "ai_triage", Name: "AI false-positive triage", Enabled: f.FPTriage, Switch: "SYNAPSE_FP_TRIAGE_ENABLED"},
		{Key: "sla", Name: "SLA governance", Enabled: f.SLA, Switch: "SYNAPSE_SLA_ENABLED"},
		{Key: "judgments", Name: "Judgment lifecycle", Enabled: f.Judgments, Switch: "SYNAPSE_JUDGMENTS_ENABLED"},
		{Key: "sandbox", Name: "Sandboxed tool execution", Enabled: f.Sandbox, Switch: "SYNAPSE_SANDBOX_ENABLED"},
		{
			// DAST actively probes a target, so its workflow routes are served only when the sandbox
			// can kernel-enforce egress confinement and the judgment lifecycle can seal the verdict.
			Key: "dast", Name: "Governed DAST", Enabled: f.Sandbox && f.Judgments,
			Switch: "SYNAPSE_SANDBOX_ENABLED", Requires: []string{"sandbox", "judgments"},
			// Recorded DAST outcomes stay readable when new work is unavailable, so history,
			// verification and execution are reported separately from the switch above.
			Operations: dastOperations(f.DAST),
		},
		{Key: "writeup_drafts", Name: "AI write-up drafts", Enabled: f.WriteupDrafts, Switch: "SYNAPSE_WRITEUP_DRAFTS_ENABLED"},
		{Key: "taint", Name: "Taint analysis", Enabled: f.Taint, Switch: "SYNAPSE_TAINT_ENABLED"},
		{Key: "js_reachability", Name: "JavaScript reachability", Enabled: f.JSReachability, Switch: "SYNAPSE_JSREACH_ENABLED"},
		{Key: "single_tenant", Name: "Single-tenant mode", Enabled: f.SingleTenant, Switch: "SYNAPSE_SINGLE_TENANT"},
		{Key: "oidc", Name: "OIDC browser login", Enabled: f.OIDC, Switch: "SYNAPSE_OIDC_ENABLED"},
		{Key: "ownership", Name: "Finding ownership", Enabled: f.Ownership, Switch: "SYNAPSE_OWNERSHIP_MODE"},
		{Key: "inbound_webhooks", Name: "Inbound webhook plane", Enabled: f.InboundWebhooks, Switch: "SYNAPSE_INBOUND_WEBHOOKS_ENABLED"},
		{Key: "notifications", Name: "Tenant notifications", Enabled: f.Notifications, Switch: "SYNAPSE_NOTIFICATIONS_ENABLED"},
		{
			Key: "notifications.channel_types", Name: "Notification channel types",
			Enabled: f.Notifications, Switch: "SYNAPSE_NOTIFICATIONS_ENABLED",
			Requires: []string{"notifications"}, Values: notificationChannelTypes(f),
		},
		// Ticketing has a switch. Durable route wiring enables document publishing.
		{Key: "ticketing", Name: "Ticketing", Enabled: f.Ticketing, Switch: "SYNAPSE_TICKETING_ENABLED"},
		{Key: "docpublish", Name: "Documentation publishing", Enabled: f.DocumentPublishing, Derived: true},
		// The analysis helpers. Helm and Kustomize execute untrusted templates, so scans run them only in a sandbox.
		{Key: "synapse_ast", Name: "Source parsing (synapse-ast)", Enabled: f.ASTHelper, Derived: true},
		{
			Key: "helm", Name: "Helm chart rendering", Enabled: f.Misconfig && f.Sandbox,
			Switch: "SYNAPSE_MISCONFIG_ENABLED", Requires: []string{"sandbox"},
		},
		{
			Key: "kustomize", Name: "Kustomize overlay rendering", Enabled: f.Misconfig && f.Sandbox,
			Switch: "SYNAPSE_MISCONFIG_ENABLED", Requires: []string{"sandbox"},
		},
	}
}
