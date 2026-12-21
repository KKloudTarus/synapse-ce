package httpapi

import (
	"net/http"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/capabilities"
)

// capabilityCatalog is the narrow read slice of the capabilities use case: the optional subsystems
// this deployment resolved at startup. *capabilities.Service satisfies it.
type capabilityCatalog interface {
	List() []capabilities.Capability
}

// SetCapabilities wires the deployment capability catalog. nil means the route is not registered.
func (rt *Router) SetCapabilities(c capabilityCatalog) { rt.capabilities = c }

// capabilityView is the serialized shape of one optional subsystem. It carries configuration
// booleans and the name of the environment variable that controls them, never a value: a switch
// NAME is not a secret, and no secret-bearing setting appears in the catalog.
type capabilityView struct {
	Key       string        `json:"key"`
	Name      string        `json:"name"`
	Enabled   bool          `json:"enabled"`
	Switch    string        `json:"switch"`
	Requires  []string      `json:"requires,omitempty"`
	Values    []string      `json:"values,omitempty"`
	Planned   bool          `json:"planned,omitempty"`
	Readiness readinessView `json:"readiness"`
	// Operations splits the subsystem into history, verification and execution availability.
	// It describes what this process registered; it never grants a permission.
	Operations []operationView `json:"operations,omitempty"`
}

// operationView is one operation behind a capability. Reason is a closed-set code, never free text.
type operationView struct {
	Key    string `json:"key"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// readinessView separates "switched on" from "observed able to work". It carries a fixed, bounded
// reason and an observation time, never a host path, worker identity or error text.
type readinessView struct {
	State      string `json:"state"`
	Source     string `json:"source"`
	Reason     string `json:"reason"`
	ObservedAt string `json:"observed_at,omitempty"`
	// AgeSeconds is present exactly when ObservedAt is, so 0 means "observed this second".
	AgeSeconds *int64 `json:"observed_age_seconds,omitempty"`
}

func newReadinessView(r capabilities.Readiness) readinessView {
	view := readinessView{State: string(r.State), Source: string(r.Source), Reason: r.Reason}
	if !r.ObservedAt.IsZero() {
		view.ObservedAt = r.ObservedAt.UTC().Format(time.RFC3339)
		seconds := int64(r.Age / time.Second)
		view.AgeSeconds = &seconds
	}
	return view
}

type capabilitiesResponse struct {
	Capabilities []capabilityView `json:"capabilities"`
}

// listCapabilities reports which optional subsystems are on, so a client can render a disabled
// subsystem as disabled (and name the switch that turns it on) instead of showing a link that
// answers 404. Each entry also carries its readiness, so "switched on" is never read as "ready".
// Gated at the view floor: it exposes configuration booleans and fixed readiness text only.
func (rt *Router) listCapabilities(w http.ResponseWriter, _ *http.Request) {
	list := rt.capabilities.List()
	out := make([]capabilityView, 0, len(list))
	for _, capability := range list {
		out = append(out, capabilityView{
			Key:        capability.Key,
			Name:       capability.Name,
			Enabled:    capability.Enabled,
			Switch:     capability.Switch,
			Requires:   capability.Requires,
			Values:     capability.Values,
			Planned:    capability.Planned,
			Readiness:  newReadinessView(capability.Readiness),
			Operations: operationViews(capability.Operations),
		})
	}
	writeJSON(w, http.StatusOK, capabilitiesResponse{Capabilities: out})
}

func operationViews(ops []capabilities.Operation) []operationView {
	if len(ops) == 0 {
		return nil
	}
	out := make([]operationView, 0, len(ops))
	for _, op := range ops {
		out = append(out, operationView{Key: string(op.Key), State: string(op.State), Reason: op.Reason})
	}
	return out
}
