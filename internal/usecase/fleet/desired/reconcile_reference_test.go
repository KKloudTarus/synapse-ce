package fleetdesired

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetcoverage"
	desireddom "github.com/KKloudTarus/synapse-ce/internal/domain/fleetdesired"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// This file keeps the reconciliation as it stood before the allocation work, unchanged except for
// renamed identifiers. reconcile_equivalence_test.go compares every result and error against it.

type refObservedAgent struct {
	agent  *fleetagent.Agent
	health fleetcoverage.AgentHealth
	caps   map[string]struct{}
}

type refBindingEvaluation struct {
	binding  CurrentBinding
	observed refObservedAgent
	hasAgent bool
	covered  bool
	reason   desireddom.GapReason
	detail   string
	rank     int
}

func (s *Service) referenceReconcile(ctx context.Context, tenantID shared.ID, gapsOnly bool) ([]ReconciliationRow, error) {
	if tenantID.IsZero() {
		return nil, fmt.Errorf("%w: desired-state reconciliation needs a tenant", shared.ErrValidation)
	}
	states, err := s.store.List(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list desired states: %w", err)
	}
	if len(states) == 0 {
		return []ReconciliationRow{}, nil
	}

	ordered := append([]*desireddom.State(nil), states...)
	desiredIDs := make(map[shared.ID]struct{}, len(ordered))
	rowCount := 0
	for i, desired := range ordered {
		if desired == nil {
			return nil, fmt.Errorf("%w: desired-state snapshot contains nil row at index %d", shared.ErrValidation, i)
		}
		if err := desired.Validate(); err != nil {
			return nil, fmt.Errorf("invalid desired-state snapshot for asset %s: %w", desired.AssetID, err)
		}
		if desired.TenantID != tenantID {
			return nil, fmt.Errorf("%w: desired-state snapshot for asset %s belongs to tenant %s, want %s",
				shared.ErrValidation, desired.AssetID, desired.TenantID, tenantID)
		}
		if _, duplicate := desiredIDs[desired.AssetID]; duplicate {
			return nil, fmt.Errorf("%w: duplicate desired-state row for asset %s", shared.ErrValidation, desired.AssetID)
		}
		desiredIDs[desired.AssetID] = struct{}{}
		rowCount += len(desired.Capabilities)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].AssetID < ordered[j].AssetID })

	bindings, err := s.bindings.ListCurrentBindings(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list current agent bindings: %w", err)
	}
	bindingsByAsset := make(map[shared.ID][]CurrentBinding, min(len(bindings), len(ordered)))
	assetByAgent := make(map[shared.ID]shared.ID, len(bindings))
	for i, binding := range bindings {
		if binding.TenantID.IsZero() || binding.AssetID.IsZero() || binding.AgentID.IsZero() {
			return nil, fmt.Errorf("%w: binding snapshot contains empty identity at index %d", shared.ErrValidation, i)
		}
		if binding.TenantID != tenantID {
			return nil, fmt.Errorf("%w: binding %s/%s belongs to tenant %s, want %s",
				shared.ErrValidation, binding.AssetID, binding.AgentID, binding.TenantID, tenantID)
		}
		if other, duplicate := assetByAgent[binding.AgentID]; duplicate {
			if other == binding.AssetID {
				return nil, fmt.Errorf("%w: duplicate current binding for agent %s and asset %s",
					shared.ErrValidation, binding.AgentID, binding.AssetID)
			}
			return nil, fmt.Errorf("%w: current agent %s is bound to both assets %s and %s",
				shared.ErrValidation, binding.AgentID, other, binding.AssetID)
		}
		assetByAgent[binding.AgentID] = binding.AssetID
		if _, wanted := desiredIDs[binding.AssetID]; wanted {
			bindingsByAsset[binding.AssetID] = append(bindingsByAsset[binding.AssetID], binding)
		}
	}
	for assetID := range bindingsByAsset {
		if len(bindingsByAsset[assetID]) > 1 {
			sort.Slice(bindingsByAsset[assetID], func(i, j int) bool {
				return bindingsByAsset[assetID][i].AgentID < bindingsByAsset[assetID][j].AgentID
			})
		}
	}

	wantedByAgent := make(map[shared.ID]map[string]struct{}, len(bindings))
	for _, desired := range ordered {
		wanted := make(map[string]struct{}, len(desired.Capabilities))
		for _, capability := range desired.Capabilities {
			wanted[capability] = struct{}{}
		}
		for _, binding := range bindingsByAsset[desired.AssetID] {
			wantedByAgent[binding.AgentID] = wanted
		}
	}

	byID := make(map[shared.ID]refObservedAgent, len(wantedByAgent))
	if len(wantedByAgent) > 0 {
		agents, err := s.agents.ListAgents(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("list fleet agents: %w", err)
		}
		now := s.clock.Now().UTC()
		seenAgents := make(map[shared.ID]struct{}, len(agents))
		for i, agent := range agents {
			if agent == nil {
				return nil, fmt.Errorf("%w: observed-agent snapshot contains nil row at index %d", shared.ErrValidation, i)
			}
			if agent.ID.IsZero() {
				return nil, fmt.Errorf("%w: observed-agent snapshot contains an empty agent id at index %d", shared.ErrValidation, i)
			}
			if agent.TenantID != tenantID {
				return nil, fmt.Errorf("%w: observed agent %s belongs to tenant %s, want %s",
					shared.ErrValidation, agent.ID, agent.TenantID, tenantID)
			}
			if !agent.State.Valid() {
				return nil, fmt.Errorf("%w: observed agent %s has invalid lifecycle state %q",
					shared.ErrValidation, agent.ID, agent.State)
			}
			if _, duplicate := seenAgents[agent.ID]; duplicate {
				return nil, fmt.Errorf("%w: duplicate observed-agent row for agent %s", shared.ErrValidation, agent.ID)
			}
			seenAgents[agent.ID] = struct{}{}
			wanted, relevant := wantedByAgent[agent.ID]
			if !relevant {
				continue
			}
			caps := make(map[string]struct{}, len(wanted))
			for _, raw := range agent.Capabilities {
				capability := strings.TrimSpace(raw)
				if _, keep := wanted[capability]; keep {
					caps[capability] = struct{}{}
				}
			}
			byID[agent.ID] = refObservedAgent{
				agent:  agent,
				health: fleetcoverage.AgentStateFrom(agent.LastSeenAt, now, s.staleAfter, agent.Revoked(), agent.Decommissioned()),
				caps:   caps,
			}
		}
	}

	outCap := rowCount
	if gapsOnly {
		outCap = 0
	}
	rows := make([]ReconciliationRow, 0, outCap)
	for _, desired := range ordered {
		assetBindings := bindingsByAsset[desired.AssetID]
		for _, capability := range desired.Capabilities {
			row := ReconciliationRow{
				AssetID: desired.AssetID.String(), PolicyID: desired.PolicyID.String(), PolicyVersion: desired.Version,
				Capability: capability,
			}
			if len(assetBindings) == 0 {
				row.GapReason = desireddom.GapAgentMissing
				row.Detail = "no current agent is bound to this desired asset"
				rows = append(rows, row)
				continue
			}
			evaluation, err := refSelectBindingForCapability(assetBindings, byID, capability)
			if err != nil {
				return nil, err
			}
			row.AgentID = evaluation.binding.AgentID.String()
			row.Covered = evaluation.covered
			row.GapReason = evaluation.reason
			row.Detail = evaluation.detail
			if evaluation.hasAgent {
				row.LastSeen = evaluation.observed.agent.LastSeenAt
				row.Health = evaluation.observed.health
			}
			if gapsOnly && row.Covered {
				continue
			}
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// refSelectBindingForCapability implements presence semantics for one desired asset capability. Any
// healthy bound agent advertising the capability satisfies it. If none does, the deterministic
// representative is the most informative available state: healthy-but-missing capability, stale,
// missing registry row, revoked, then decommissioned; AgentID order breaks ties. Required replica/node
// cardinality is a separate topology policy and is deliberately not invented by this foundation.
func refSelectBindingForCapability(bindings []CurrentBinding, byID map[shared.ID]refObservedAgent, capability string) (refBindingEvaluation, error) {
	var best refBindingEvaluation
	for _, binding := range bindings {
		obs, exists := byID[binding.AgentID]
		if !exists {
			candidate := refBindingEvaluation{
				binding: binding, reason: desireddom.GapAgentMissing, rank: 3,
				detail: "a current binding names an agent with no observed registry row",
			}
			if best.rank == 0 || candidate.rank < best.rank {
				best = candidate
			}
			continue
		}

		candidate := refBindingEvaluation{binding: binding, observed: obs, hasAgent: true}
		switch obs.health {
		case fleetcoverage.AgentHealthy:
			if _, advertised := obs.caps[capability]; advertised {
				candidate.covered = true
				return candidate, nil
			}
			candidate.reason = desireddom.GapCapabilityMissing
			candidate.detail = "no healthy bound agent advertises the desired capability"
			candidate.rank = 1
		case fleetcoverage.AgentStale:
			candidate.reason = desireddom.GapAgentStale
			candidate.detail = "no healthy bound agent provides this capability; the selected bound agent heartbeat is stale"
			candidate.rank = 2
		case fleetcoverage.AgentRevoked:
			candidate.reason = desireddom.GapAgentRevoked
			candidate.detail = "no healthy bound agent provides this capability; the selected bound agent was revoked"
			candidate.rank = 4
		case fleetcoverage.AgentDecommissioned:
			candidate.reason = desireddom.GapAgentDecommissioned
			candidate.detail = "no healthy bound agent provides this capability; the selected bound agent was decommissioned"
			candidate.rank = 5
		default:
			return refBindingEvaluation{}, fmt.Errorf("%w: derived invalid agent health %q for agent %s",
				shared.ErrValidation, obs.health, binding.AgentID)
		}
		if best.rank == 0 || candidate.rank < best.rank {
			best = candidate
		}
	}
	if best.rank == 0 {
		return refBindingEvaluation{}, fmt.Errorf("%w: desired asset binding set is unexpectedly empty", shared.ErrValidation)
	}
	return best, nil
}
