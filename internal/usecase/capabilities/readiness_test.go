package capabilities

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type stepClock struct{ now time.Time }

func (c *stepClock) Now() time.Time { return c.now }

var startup = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

// TestReadinessNeverConfirmsWhatWasNotObserved pins the readiness contract: a switched-on capability is
// available only when this server observed it able to work. Configuration alone, a worker
// dependency, an unavailable observation, and a stale observation never read as available.
func TestReadinessNeverConfirmsWhatWasNotObserved(t *testing.T) {
	for _, tc := range []struct {
		name       string
		flags      Flags
		elapsed    time.Duration
		key        string
		wantState  ReadinessState
		wantSource ReadinessSource
		wantAge    time.Duration
		wantTime   bool
	}{
		{name: "switch off is unavailable", flags: Flags{}, key: "sla",
			wantState: ReadinessUnavailable, wantSource: SourceConfiguration},
		{name: "channel types without the framework are unavailable", flags: Flags{}, key: "notifications.channel_types",
			wantState: ReadinessUnavailable, wantSource: SourceConfiguration},
		{name: "derived without wiring is unavailable", flags: Flags{}, key: "docpublish",
			wantState: ReadinessUnavailable, wantSource: SourceConfiguration},
		{name: "missing requirement is unavailable even when observed available",
			flags: Flags{Sandbox: true, Observations: map[string]Observation{
				"dast": {State: ReadinessAvailable, Reason: "wired", ObservedAt: startup},
			}}, key: "dast", wantState: ReadinessUnavailable, wantSource: SourceConfiguration},
		{name: "in-process subsystem is available from this process", flags: Flags{SLA: true}, elapsed: 90 * time.Second, key: "sla",
			wantState: ReadinessAvailable, wantSource: SourceThisProcess, wantAge: 90 * time.Second, wantTime: true},
		{name: "worker-dependent sandbox without a record is unknown", flags: Flags{Sandbox: true}, key: "sandbox",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "configured-only dast is unknown", flags: Flags{Sandbox: true, Judgments: true}, key: "dast",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "cspm without a worker record is unknown", flags: Flags{CSPM: true, FleetAssets: true}, key: "cspm",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "document routes do not confirm the publication worker", flags: Flags{DocumentPublishing: true}, key: "docpublish",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "a helper on a worker host is unknown", flags: Flags{ASTHelper: true}, key: "synapse_ast",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "a renderer on a worker host is unknown", flags: Flags{Misconfig: true, Sandbox: true}, key: "helm",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "a helper that failed its check is unavailable", flags: Flags{ASTHelper: true, Observations: map[string]Observation{
			"synapse_ast": {State: ReadinessUnavailable, Reason: "The helper failed.", ObservedAt: startup},
		}}, key: "synapse_ast", wantState: ReadinessUnavailable, wantSource: SourceThisProcess, wantTime: true},
		{name: "ticketing without a runner observation is unknown", flags: Flags{Ticketing: true}, key: "ticketing",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "ticketing with a local runner is available", flags: Flags{Ticketing: true, Observations: map[string]Observation{
			"ticketing": {State: ReadinessAvailable, Reason: "Ticket runner started.", ObservedAt: startup},
		}}, elapsed: time.Minute, key: "ticketing",
			wantState: ReadinessAvailable, wantSource: SourceThisProcess, wantAge: time.Minute, wantTime: true},
		{name: "notification delivery without a worker record is unknown",
			flags: Flags{Notifications: true, NotificationChannelTypes: []string{"webhook"}}, key: "notifications",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "observed unavailable delivery stays unavailable", flags: Flags{Notifications: true, Observations: map[string]Observation{
			"notifications": {State: ReadinessUnavailable, Reason: "Delivery is unavailable.", ObservedAt: startup},
		}}, key: "notifications", wantState: ReadinessUnavailable, wantSource: SourceThisProcess, wantTime: true},
		{name: "current delivery observation is available", flags: Flags{Notifications: true, Observations: map[string]Observation{
			"notifications": {State: ReadinessAvailable, Reason: "Delivery is ready.", ObservedAt: startup, ValidFor: time.Minute},
		}}, elapsed: time.Second, key: "notifications",
			wantState: ReadinessAvailable, wantSource: SourceThisProcess, wantAge: time.Second, wantTime: true},
		{name: "expired delivery observation is unknown", flags: Flags{Notifications: true, Observations: map[string]Observation{
			"notifications": {State: ReadinessAvailable, Reason: "Delivery is ready.", ObservedAt: startup, ValidFor: time.Minute},
		}}, elapsed: 2 * time.Minute, key: "notifications",
			wantState: ReadinessUnknown, wantSource: SourceThisProcess, wantAge: 2 * time.Minute, wantTime: true},
		{name: "model-backed triage is unknown", flags: Flags{FPTriage: true}, key: "ai_triage",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "agent is unknown", flags: Flags{Agent: true}, key: "agent",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "helper-backed taint is unknown", flags: Flags{Taint: true}, key: "taint",
			wantState: ReadinessUnknown, wantSource: SourceNone},
		{name: "observed unavailable dast stays unavailable", flags: Flags{Sandbox: true, Judgments: true, Observations: map[string]Observation{
			"dast": {State: ReadinessUnavailable, Reason: "not wired", ObservedAt: startup},
		}}, key: "dast", wantState: ReadinessUnavailable, wantSource: SourceThisProcess, wantTime: true},
		{name: "current ready observation is preserved", flags: Flags{Sandbox: true, Observations: map[string]Observation{
			"sandbox": {State: ReadinessAvailable, Reason: "self-check passed", ObservedAt: startup, ValidFor: time.Hour},
		}}, elapsed: 59 * time.Minute, key: "sandbox",
			wantState: ReadinessAvailable, wantSource: SourceThisProcess, wantAge: 59 * time.Minute, wantTime: true},
		{name: "stale ready observation is unknown", flags: Flags{Sandbox: true, Observations: map[string]Observation{
			"sandbox": {State: ReadinessAvailable, Reason: "self-check passed", ObservedAt: startup, ValidFor: time.Hour},
		}}, elapsed: time.Hour + time.Second, key: "sandbox",
			wantState: ReadinessUnknown, wantSource: SourceThisProcess, wantAge: time.Hour + time.Second, wantTime: true},
		{name: "observation half a second past its validity is unknown", flags: Flags{Sandbox: true, Observations: map[string]Observation{
			"sandbox": {State: ReadinessAvailable, Reason: "self-check passed", ObservedAt: startup, ValidFor: time.Minute},
		}}, elapsed: time.Minute + 500*time.Millisecond, key: "sandbox",
			wantState: ReadinessUnknown, wantSource: SourceThisProcess, wantAge: time.Minute, wantTime: true},
		{name: "observation exactly at its validity is still current", flags: Flags{Sandbox: true, Observations: map[string]Observation{
			"sandbox": {State: ReadinessAvailable, Reason: "self-check passed", ObservedAt: startup, ValidFor: time.Minute},
		}}, elapsed: time.Minute, key: "sandbox",
			wantState: ReadinessAvailable, wantSource: SourceThisProcess, wantAge: time.Minute, wantTime: true},
		{name: "stale unavailable observation is unknown", flags: Flags{Sandbox: true, Observations: map[string]Observation{
			"sandbox": {State: ReadinessUnavailable, Reason: "down", ObservedAt: startup, ValidFor: time.Minute},
		}}, elapsed: 2 * time.Minute, key: "sandbox",
			wantState: ReadinessUnknown, wantSource: SourceThisProcess, wantAge: 2 * time.Minute, wantTime: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &stepClock{now: startup}
			tc.flags.Clock = clock
			svc, err := NewService(tc.flags)
			if err != nil {
				t.Fatalf("new service: %v", err)
			}
			clock.now = startup.Add(tc.elapsed)
			got := find(t, svc.List(), tc.key).Readiness
			if got.State != tc.wantState || got.Source != tc.wantSource {
				t.Fatalf("readiness = %+v, want state %q source %q", got, tc.wantState, tc.wantSource)
			}
			if got.Age != tc.wantAge || got.ObservedAt.IsZero() == tc.wantTime {
				t.Fatalf("readiness = %+v, want age %s and observation time %v", got, tc.wantAge, tc.wantTime)
			}
			if !validReason(got.Reason) {
				t.Fatalf("reason %q is not a bounded one-line explanation", got.Reason)
			}
		})
	}
}

// TestEveryCapabilityHasABoundedReadiness checks the whole catalog in both extreme configurations:
// every entry has a supported state, a source, and a bounded reason with no path separators.
func TestEveryCapabilityHasABoundedReadiness(t *testing.T) {
	all := Flags{Fleet: true, FleetAssets: true, FleetHostIngest: true, FleetClusterIngest: true, FleetTelemetryIngest: true,
		FleetDetectionIngest: true, CSPM: true, Agent: true, FPTriage: true, SLA: true, Judgments: true, Sandbox: true,
		WriteupDrafts: true, Taint: true, JSReachability: true, SingleTenant: true, OIDC: true, Ownership: true,
		InboundWebhooks: true, Notifications: true, Ticketing: true, DocumentPublishing: true, Misconfig: true, ASTHelper: true,
		NotificationChannelTypes: []string{"webhook"}}
	for _, flags := range []Flags{{}, all} {
		svc, err := NewService(flags)
		if err != nil {
			t.Fatal(err)
		}
		for _, capability := range svc.List() {
			r := capability.Readiness
			if !validReadinessState(r.State) || r.Source == "" || !validReason(r.Reason) || strings.Contains(r.Reason, "/") {
				t.Fatalf("%s readiness = %+v", capability.Key, r)
			}
			if r.State == ReadinessAvailable && !capability.Enabled {
				t.Fatalf("%s is available while disabled", capability.Key)
			}
		}
	}
}

func TestReadinessReasonMustBeOneLine(t *testing.T) {
	for _, separator := range "\t\n\v\f\r\u0085\u2028\u2029" {
		if validReason("line" + string(separator) + "break") {
			t.Errorf("accepted %U in a readiness reason", separator)
		}
	}
}

func TestNewServiceRejectsUnsupportedObservations(t *testing.T) {
	long := strings.Repeat("x", maxReasonLength+1)
	for _, tc := range []struct {
		name        string
		observation map[string]Observation
	}{
		{"unknown key", map[string]Observation{"nope": {State: ReadinessAvailable, Reason: "r", ObservedAt: startup}}},
		{"unsupported state", map[string]Observation{"sandbox": {State: "ready", Reason: "r", ObservedAt: startup}}},
		{"empty state", map[string]Observation{"sandbox": {Reason: "r", ObservedAt: startup}}},
		{"missing time", map[string]Observation{"sandbox": {State: ReadinessAvailable, Reason: "r"}}},
		{"negative validity", map[string]Observation{"sandbox": {State: ReadinessAvailable, Reason: "r", ObservedAt: startup, ValidFor: -time.Second}}},
		{"blank reason", map[string]Observation{"sandbox": {State: ReadinessAvailable, Reason: " ", ObservedAt: startup}}},
		{"unbounded reason", map[string]Observation{"sandbox": {State: ReadinessAvailable, Reason: long, ObservedAt: startup}}},
		{"multi-line reason", map[string]Observation{"sandbox": {State: ReadinessAvailable, Reason: "a\nb", ObservedAt: startup}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewService(Flags{Sandbox: true, Observations: tc.observation})
			if !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("err = %v, want a validation error", err)
			}
		})
	}
}

// TestObservationsAreCopied keeps the startup answer immutable: a caller that edits its map after
// construction cannot turn an unknown capability into an available one.
func TestObservationsAreCopied(t *testing.T) {
	observations := map[string]Observation{}
	svc, err := NewService(Flags{Sandbox: true, Observations: observations})
	if err != nil {
		t.Fatal(err)
	}
	observations["sandbox"] = Observation{State: ReadinessAvailable, Reason: "late", ObservedAt: startup}
	if got := find(t, svc.List(), "sandbox").Readiness.State; got != ReadinessUnknown {
		t.Fatalf("sandbox readiness = %q after mutating the caller's map, want unknown", got)
	}
}

// TestUnavailableReasonNamesTheCause keeps the explanation specific: an operator reading
// "unavailable" learns whether to flip a switch, enable a dependency, or wait for a shipped build.
func TestUnavailableReasonNamesTheCause(t *testing.T) {
	svc, err := NewService(Flags{Sandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	list := svc.List()
	for key, want := range map[string]string{
		"sla":        reasonSwitchOff,
		"dast":       reasonRequires,
		"docpublish": reasonDerived,
	} {
		if got := find(t, list, key).Readiness.Reason; got != want {
			t.Errorf("%s reason = %q, want %q", key, got, want)
		}
	}
}

// TestPlannedCapabilityIsNeverReady covers the planned branch directly: no shipped entry is planned
// today, and an observation or a wired-in-process default must not make a future one ready.
func TestPlannedCapabilityIsNeverReady(t *testing.T) {
	planned := Capability{Key: "future", Name: "Future", Planned: true}
	observed := &Observation{State: ReadinessAvailable, Reason: "wired", ObservedAt: startup}
	for _, observation := range []*Observation{nil, observed} {
		got := project(planned, wiredInProcess, observation, startup, startup)
		if got.State != ReadinessUnavailable || got.Reason != reasonPlanned || !got.ObservedAt.IsZero() {
			t.Fatalf("planned readiness = %+v", got)
		}
	}
}
