package capabilities

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// ReadinessState says whether a capability can do work right now, as far as this server knows.
// It is separate from Enabled: Enabled is configuration, readiness is what was observed.
type ReadinessState string

const (
	// ReadinessAvailable means this server observed the subsystem wired and current.
	ReadinessAvailable ReadinessState = "available"
	// ReadinessUnavailable means the subsystem is switched off, not shipped, or was observed
	// not to be wired.
	ReadinessUnavailable ReadinessState = "unavailable"
	// ReadinessUnknown means the subsystem is switched on but its readiness depends on something
	// this server does not observe (a worker, a helper, a model provider), or the last
	// observation is no longer current. It never means "ready".
	ReadinessUnknown ReadinessState = "unknown"
)

// ReadinessSource says what a readiness state rests on.
type ReadinessSource string

const (
	// SourceConfiguration: the state follows from switches and build contents alone.
	SourceConfiguration ReadinessSource = "configuration"
	// SourceThisProcess: this API process observed the subsystem while it wired its routes.
	SourceThisProcess ReadinessSource = "this_process"
	// SourceNone: nothing this server records says whether the subsystem can do work.
	SourceNone ReadinessSource = "none"
)

// maxReasonLength bounds every readiness reason. Reasons are fixed product text, never host paths,
// worker identities or error strings, and the bound keeps a future edit from leaking either.
const maxReasonLength = 200

// Readiness is the projected readiness of one capability at the moment the catalog was read.
// ObservedAt is zero when no observation exists; Age is then zero too.
type Readiness struct {
	State      ReadinessState
	Source     ReadinessSource
	Reason     string
	ObservedAt time.Time
	Age        time.Duration
}

// Observation is what the composition root saw when it wired a subsystem. ValidFor bounds how long
// the observation stays current; zero means it holds for the life of this process (routes wired at
// startup stay wired until the process exits).
type Observation struct {
	State      ReadinessState
	Reason     string
	ObservedAt time.Time
	ValidFor   time.Duration
}

// readinessClass is the catalog's default for an enabled capability with no observation.
type readinessClass struct {
	// external is true when the work happens outside this API process's own wiring.
	external bool
	// reason explains an external dependency; it is used only when external is true.
	reason string
}

var (
	wiredInProcess = readinessClass{}
	runsOnWorker   = readinessClass{external: true, reason: "Work runs on synapse-worker; this server records no worker readiness."}
	callsModel     = readinessClass{external: true, reason: "Calls the configured model provider; this server records no provider readiness."}
	callsHelper    = readinessClass{external: true, reason: "Runs a sandboxed helper during scans; this server records no helper readiness."}
)

const (
	reasonWired     = "Wired in this API process at startup."
	reasonPlanned   = "Not shipped in this build."
	reasonSwitchOff = "Switched off by configuration."
	reasonRequires  = "Switched off, or a capability it requires is off."
	reasonDerived   = "This deployment lacks the wiring it needs."
	reasonStale     = "The last readiness observation is no longer current."
)

func validReadinessState(state ReadinessState) bool {
	switch state {
	case ReadinessAvailable, ReadinessUnavailable, ReadinessUnknown:
		return true
	}
	return false
}

func validReason(reason string) bool {
	if strings.TrimSpace(reason) == "" || utf8.RuneCountInString(reason) > maxReasonLength {
		return false
	}
	return !strings.ContainsAny(reason, "\t\n\v\f\r\u0085\u2028\u2029")
}

// validateObservations rejects an observation for an unknown key, with an unsupported state, a
// missing time, or an unbounded reason. It runs at startup, so a bad edit fails the process.
func validateObservations(catalog []Capability, observations map[string]Observation) error {
	keys := make(map[string]bool, len(catalog))
	for _, capability := range catalog {
		keys[capability.Key] = true
	}
	for key, observation := range observations {
		if !keys[key] {
			return fmt.Errorf("%w: readiness observation for unknown capability %q", shared.ErrValidation, key)
		}
		if !validReadinessState(observation.State) {
			return fmt.Errorf("%w: readiness observation for %q has unsupported state %q", shared.ErrValidation, key, observation.State)
		}
		if observation.ObservedAt.IsZero() || observation.ValidFor < 0 {
			return fmt.Errorf("%w: readiness observation for %q needs a time and a non-negative validity", shared.ErrValidation, key)
		}
		if !validReason(observation.Reason) {
			return fmt.Errorf("%w: readiness observation for %q needs a one-line reason of at most %d characters", shared.ErrValidation, key, maxReasonLength)
		}
	}
	return nil
}

// project resolves one capability's readiness at now. Configuration wins: a capability that is
// off, planned or missing a requirement is unavailable whatever was observed. An enabled capability
// is available only on a current observation that says so, or when this process wired it.
func project(capability Capability, class readinessClass, observation *Observation, startedAt, now time.Time) Readiness {
	if capability.Planned {
		return Readiness{State: ReadinessUnavailable, Source: SourceConfiguration, Reason: reasonPlanned}
	}
	if !capability.Enabled {
		reason := reasonSwitchOff
		switch {
		case capability.Derived:
			reason = reasonDerived
		case len(capability.Requires) > 0:
			reason = reasonRequires
		}
		return Readiness{State: ReadinessUnavailable, Source: SourceConfiguration, Reason: reason}
	}
	if observation != nil {
		out := Readiness{State: observation.State, Source: SourceThisProcess, Reason: observation.Reason, ObservedAt: observation.ObservedAt, Age: age(observation.ObservedAt, now)}
		// Expiry compares the elapsed time at full precision. Only the displayed age is rounded down
		// to whole seconds, so 60.5s after a 60s observation is already stale.
		if observation.ValidFor > 0 && now.Sub(observation.ObservedAt) > observation.ValidFor {
			out.State, out.Reason = ReadinessUnknown, reasonStale
		}
		return out
	}
	if class.external {
		return Readiness{State: ReadinessUnknown, Source: SourceNone, Reason: class.reason}
	}
	return Readiness{State: ReadinessAvailable, Source: SourceThisProcess, Reason: reasonWired, ObservedAt: startedAt, Age: age(startedAt, now)}
}

func age(observedAt, now time.Time) time.Duration {
	if d := now.Sub(observedAt); d > 0 {
		return d.Truncate(time.Second)
	}
	return 0
}
