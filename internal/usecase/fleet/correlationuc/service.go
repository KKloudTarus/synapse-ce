// Package correlationuc orchestrates durable, two-phase event-time correlation.
package correlationuc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/incident"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// timelineEventWait is how long a detection waits for a cited timeline event that is not stored, counted
// from its receipt. A detection is recorded only once the telemetry it cites is stored, and the request that
// stored the telemetry then adds the timeline events, so a missing event is normally moments away. A minute
// is twice the 30-second timeout of an agent request. An event missing for longer was not added when its
// telemetry was stored, and nothing adds it later: a batch sent again can count as a duplicate. The snapshot
// policy digest leaves the wait out, so a snapshot an earlier release began goes on.
const timelineEventWait = time.Minute

type IncidentRecorder interface {
	RecordCorrelation(context.Context, []incident.IncidentEvent) ([]incident.Incident, []incident.Incident, error)
}
type RiskReassessor interface {
	Reassess(context.Context, string, shared.ID) (incident.Incident, error)
}
type Result struct {
	Created        []incident.Incident
	Updated        []incident.Incident
	Reassessed     int
	ReassessFailed int
	Evicted        int
	Phase          correlation.Phase
	HasMore        bool
}

type Service struct {
	source       ports.CorrelationDetectionSource
	provenance   ports.CorrelationProvenanceSource
	timeline     ports.EndpointTimelineStore
	state        ports.CorrelationStateStore
	lateProbe    ports.CorrelationLateProbe
	incidents    IncidentRecorder
	reassessor   RiskReassessor
	transactions ports.TenantTransactionRunner
	cfg          correlation.Config
	audit        ports.AuditLogger
	log          *slog.Logger
	now          func() time.Time
}

func (s *Service) SetTransactionRunner(t ports.TenantTransactionRunner) { s.transactions = t }

// SetLogger sets where a detection staged without its causal timeline is reported.
func (s *Service) SetLogger(log *slog.Logger) {
	if log != nil {
		s.log = log
	}
}
func NewService(source ports.CorrelationDetectionSource, provenance ports.CorrelationProvenanceSource, timeline ports.EndpointTimelineStore, state ports.CorrelationStateStore, probe ports.CorrelationLateProbe, incidents IncidentRecorder, reassessor RiskReassessor, cfg correlation.Config, audit ports.AuditLogger, now func() time.Time) (*Service, error) {
	if source == nil || provenance == nil || timeline == nil || state == nil || probe == nil || incidents == nil || audit == nil || now == nil {
		return nil, fmt.Errorf("%w: correlation dependencies are required", shared.ErrValidation)
	}
	cfg = cfg.Normalize()
	if cfg.Window <= 0 || cfg.MaxPerIncident <= 0 || cfg.AllowedLateness < 0 || cfg.PageSize <= 0 || cfg.MaxActiveSessions <= 0 || cfg.MaxTimelineRefsPerDetection <= 0 || cfg.MaxTimelineRefsPerPage <= 0 {
		return nil, fmt.Errorf("%w: invalid incremental correlation configuration", shared.ErrValidation)
	}
	if cfg.MaxTimelineRefsPerDetection > cfg.MaxTimelineRefsPerPage || cfg.PageSize > 1000 || cfg.MaxActiveSessions > 10000 || cfg.MaxTimelineRefsPerDetection > 1000 || cfg.MaxTimelineRefsPerPage > 10000 {
		return nil, fmt.Errorf("%w: correlation bounds exceed maximum", shared.ErrValidation)
	}
	return &Service{source: source, provenance: provenance, timeline: timeline, state: state, lateProbe: probe, incidents: incidents, reassessor: reassessor, cfg: cfg, audit: audit, log: slog.Default(), now: now}, nil
}

// CorrelateEngagement performs exactly one bounded step. Source pages are only materialized;
// incident output is exclusively produced by the globally event-time ordered consume phase.
func (s *Service) CorrelateEngagement(ctx context.Context, actor string, engagementID shared.ID) (Result, error) {
	if actor == "" || engagementID.IsZero() {
		return Result{}, fmt.Errorf("%w: correlation requires actor and engagement", shared.ErrValidation)
	}
	var result Result
	var conflict error
	for attempt := 0; attempt < 3; attempt++ {
		state, err := s.state.LoadCorrelationState(ctx, engagementID, nil, s.cfg.MaxActiveSessions)
		if err != nil {
			return Result{}, fmt.Errorf("load correlation state: %w", err)
		}
		if state.Checkpoint.Phase != "" && !s.continuesPolicy(state.Checkpoint.PolicyDigest) {
			return Result{}, fmt.Errorf("%w: correlation policy changed during snapshot", shared.ErrConflict)
		}
		switch state.Checkpoint.Phase {
		case "":
			upper, found, err := s.source.CorrelationHighWater(ctx, engagementID, state.Checkpoint.Completed, s.now().UTC())
			if err != nil {
				return Result{}, fmt.Errorf("read correlation high-water: %w", err)
			}
			if !found {
				// A detection stored after the last snapshot read past it is read by a snapshot up to that position.
				late, err := s.storedLate(ctx, engagementID, state.Checkpoint.Completed)
				if err != nil {
					return Result{}, err
				}
				if !late {
					return result, s.auditStep(ctx, actor, engagementID, stepCounts{})
				}
				upper = state.Checkpoint.Completed
			}
			unaudited, err := s.commitStep(ctx, actor, engagementID, func(stepCtx context.Context) (stepCounts, error) {
				if _, err := s.state.BeginCorrelationSnapshot(stepCtx, engagementID, state.Checkpoint.Revision, upper, s.now().UTC(), policyDigest(s.cfg)); err != nil {
					return stepCounts{}, fmt.Errorf("begin correlation snapshot: %w", err)
				}
				return stepCounts{}, nil
			})
			if errors.Is(err, shared.ErrConflict) {
				conflict = err
				continue
			}
			if err != nil {
				return Result{}, err
			}
			return Result{Phase: correlation.PhaseSource, HasMore: true}, unaudited
		case correlation.PhaseSource:
			result, err = s.materialize(ctx, actor, engagementID, state)
		case correlation.PhaseConsume:
			result, err = s.consume(ctx, actor, engagementID, state)
		default:
			err = fmt.Errorf("%w: invalid correlation phase", shared.ErrValidation)
		}
		if errors.Is(err, shared.ErrConflict) {
			conflict = err
			continue
		}
		if err != nil {
			return Result{}, err
		}
		return result, nil
	}
	return Result{}, fmt.Errorf("correlation did not commit after retries: %w", conflict)
}

// Backlog lists the ctx tenant's engagements with correlation work that no run is advancing. It is empty
// when the state store does not outlive the process.
func (s *Service) Backlog(ctx context.Context) ([]shared.ID, error) {
	lister, ok := s.state.(ports.CorrelationBacklogLister)
	if !ok {
		return nil, nil
	}
	return lister.ListCorrelationBacklog(ctx)
}

// storedLate reports whether a retained detection at or before position has no assignment.
func (s *Service) storedLate(ctx context.Context, engagementID shared.ID, position correlation.SourcePosition) (bool, error) {
	if position.RecordedAt.IsZero() {
		return false, nil // no snapshot completed, so none read past a detection
	}
	found, err := s.lateProbe.HasLateCorrelationDetection(ctx, engagementID, position, s.now().UTC())
	if err != nil {
		return false, fmt.Errorf("read correlation lookback: %w", err)
	}
	return found, nil
}

func (s *Service) materialize(ctx context.Context, actor string, engagementID shared.ID, state correlation.State) (Result, error) {
	cp := state.Checkpoint
	records, more, err := s.source.ListCorrelationSourcePage(ctx, engagementID, cp.SourceCursor, cp.Snapshot, cp.RetentionAsOf, s.cfg.PageSize)
	if err != nil {
		return Result{}, fmt.Errorf("read correlation source page: %w", err)
	}
	if err := validateSourcePage(records, engagementID, cp.SourceCursor, cp.Snapshot, s.cfg.PageSize); err != nil {
		return Result{}, err
	}
	part, err := s.sourceSignals(ctx, engagementID, cp.RetentionAsOf, records)
	if err != nil {
		return Result{}, err
	}
	if part.records < len(records) {
		// The rest of the page would fetch more causal references than one step may; the next step stages it.
		records, more = records[:part.records], true
	}
	next := cp
	next.Revision++
	if len(records) > 0 {
		last := records[len(records)-1]
		next.SourceCursor = correlation.SourcePosition{RecordedAt: last.RecordedAt.UTC(), ID: last.ID}
	}
	if !more {
		next.Phase = correlation.PhaseConsume
		next.StagedCursor = correlation.SignalPosition{}
	}
	unaudited, err := s.commitStep(ctx, actor, engagementID, func(stepCtx context.Context) (stepCounts, error) {
		if err := s.state.StageCorrelationSignals(stepCtx, engagementID, cp.Revision, next, part.signals); err != nil {
			return stepCounts{}, fmt.Errorf("stage correlation source page: %w", err)
		}
		return stepCounts{timelineSkipped: len(part.skipped)}, nil
	})
	if err != nil {
		return Result{}, err
	}
	for _, skip := range part.skipped {
		attrs := []any{"engagement", engagementID, "detection", fmt.Sprintf("%.128s", skip.detection), "reason", string(skip.reason), "references", skip.references}
		if skip.reason == skipOverLimit {
			attrs = append(attrs, "limit", s.cfg.MaxTimelineRefsPerDetection)
		}
		s.log.WarnContext(ctx, "correlation staged a detection without its causal timeline", attrs...)
	}
	return Result{Phase: next.Phase, HasMore: next.Phase != ""}, unaudited
}

func validateSourcePage(records []detection.Record, engagementID shared.ID, after, through correlation.SourcePosition, limit int) error {
	if len(records) > limit {
		return fmt.Errorf("%w: correlation source page exceeds limit", shared.ErrConflict)
	}
	previous := after
	for _, record := range records {
		position := correlation.SourcePosition{RecordedAt: record.RecordedAt.UTC(), ID: record.ID}
		if (record.EngagementID != "" && record.EngagementID != engagementID) || position.RecordedAt.IsZero() || position.ID.IsZero() || !sourcePositionAfter(position, previous) || sourcePositionAfter(position, through) {
			return fmt.Errorf("%w: invalid correlation source page order", shared.ErrConflict)
		}
		previous = position
	}
	return nil
}
func sourcePositionAfter(left, right correlation.SourcePosition) bool {
	return left.RecordedAt.After(right.RecordedAt) || (left.RecordedAt.Equal(right.RecordedAt) && left.ID > right.ID)
}

// sourcePart is the part of a source page that one step stages.
type sourcePart struct {
	signals []correlation.Signal
	records int               // leading records of the page it covers
	skipped []skippedTimeline // detections staged without their causal timeline
}

// skippedTimeline is a detection staged without its causal timeline.
type skippedTimeline struct {
	detection  shared.ID
	reason     skipReason
	references int
}

// skipReason says why a detection is staged without its causal timeline. Empty means that it is not.
type skipReason string

const (
	skipOverLimit     skipReason = "over_limit"    // cites more than MaxTimelineRefsPerDetection events
	skipMissing       skipReason = "missing_event" // an event is still not stored after timelineEventWait
	skipContradictory skipReason = "contradictory" // cites one event twice, or an event of another agent or asset
)

// sourceSignals stages the longest leading part of a page whose causal references fit
// MaxTimelineRefsPerPage, and at least its first record, so a page over that limit is staged over
// several steps. A detection whose timeline cannot be used is staged without it, so it does not hold back
// the detections after it. While a cited event may still arrive, the page is refused and a later step reads
// it again.
//
// Every snapshot reads the engagement from its first detection, so a page also holds detections that an
// earlier snapshot correlated, with or without their timeline. That outcome is final and their timeline is
// not read again: an event stored since then would mostly be behind the watermark, where each one opens an
// incident of its own, and the same skip would be reported by every snapshot.
func (s *Service) sourceSignals(ctx context.Context, engagementID shared.ID, snapshotAt time.Time, records []detection.Record) (sourcePart, error) {
	ids := make([]shared.ID, len(records))
	for i, r := range records {
		ids[i] = r.ID
	}
	state, err := s.state.LoadCorrelationState(ctx, engagementID, ids, s.cfg.MaxActiveSessions)
	if err != nil {
		return sourcePart{}, fmt.Errorf("load correlated detections: %w", err)
	}
	ids = ids[:0]
	byID := make(map[shared.ID]detection.Record, len(records))
	for _, r := range records {
		if _, correlated := state.KnownSignalIDs[r.ID]; !correlated {
			ids = append(ids, r.ID)
			byID[r.ID] = r
		}
	}
	transitions, err := s.provenance.LoadReceivedTransitions(ctx, engagementID, ids)
	if err != nil {
		return sourcePart{}, fmt.Errorf("load received detection provenance: %w", err)
	}
	received := make(map[shared.ID][]detectionprovenance.Transition, len(transitions))
	for _, transition := range transitions {
		record, ok := byID[transition.DetectionID]
		if !ok {
			return sourcePart{}, fmt.Errorf("%w: received provenance outside source page", shared.ErrConflict)
		}
		received[record.ID] = append(received[record.ID], transition)
	}
	var part sourcePart
	var timeline []correlation.Signal
	fetched := 0
	for _, record := range records {
		references := 0
		for _, transition := range received[record.ID] {
			references += len(transition.TelemetryRefs)
		}
		overOwnLimit := references > s.cfg.MaxTimelineRefsPerDetection
		if !overOwnLimit && part.records > 0 && fetched+references > s.cfg.MaxTimelineRefsPerPage {
			break
		}
		part.records++
		if overOwnLimit {
			part.skipped = append(part.skipped, skippedTimeline{detection: record.ID, reason: skipOverLimit, references: references})
			continue
		}
		fetched += references
		for _, transition := range received[record.ID] {
			signals, skip, err := s.timelineSignals(ctx, record, transition, snapshotAt)
			if err != nil {
				return sourcePart{}, err
			}
			if skip != "" {
				part.skipped = append(part.skipped, skippedTimeline{detection: record.ID, reason: skip, references: references})
			}
			timeline = append(timeline, signals...)
		}
	}
	part.signals = append(signalsFromDetections(records[:part.records]), timeline...)
	return part, nil
}

// timelineSignals fetches the causal endpoint timeline one Received transition cites and checks it
// against the detection's provenance. The timeline is used whole or not at all: a skip reason comes without
// signals. It is a conflict while a missing event may still arrive. A failed read, or an answer the store
// was not asked for, is an error and never a skip.
func (s *Service) timelineSignals(ctx context.Context, record detection.Record, transition detectionprovenance.Transition, snapshotAt time.Time) ([]correlation.Signal, skipReason, error) {
	// Two agents can use one detection id in an engagement; the other agent's references are not this detection's.
	if transition.AssetID != record.AssetID || transition.AgentID != record.AgentID {
		return nil, skipContradictory, nil
	}
	refs := telemetryIDs(transition)
	wanted := make(map[shared.ID]struct{}, len(refs))
	for _, id := range refs {
		wanted[id] = struct{}{}
	}
	if len(wanted) != len(refs) {
		return nil, skipContradictory, nil
	}
	entries, err := s.timeline.LoadTimelineEntries(ctx, record.AssetID, refs)
	if err != nil {
		return nil, "", fmt.Errorf("load causal endpoint timeline: %w", err)
	}
	seen := make(map[shared.ID]struct{}, len(entries))
	signals := make([]correlation.Signal, 0, len(entries))
	contradictory := false
	for _, entry := range entries {
		if _, ok := wanted[entry.EventID]; !ok {
			return nil, "", fmt.Errorf("%w: endpoint timeline returned an event that was not requested", shared.ErrConflict)
		}
		if _, duplicate := seen[entry.EventID]; duplicate {
			return nil, "", fmt.Errorf("%w: duplicate causal endpoint timeline event", shared.ErrConflict)
		}
		seen[entry.EventID] = struct{}{}
		if entry.TenantID != transition.TenantID || entry.AssetID != record.AssetID || entry.SourceAgentID != transition.AgentID {
			contradictory = true
			continue
		}
		ref := incident.TimelineRef{EventID: entry.EventID, OccurredAt: entry.OccurredAt, Kind: string(entry.Kind), Summary: entry.Summary}
		signals = append(signals, correlation.Signal{ID: timelineSignalID(transition.DetectionID, entry.EventID), AssetID: entry.AssetID, EntityID: record.Detection.HostID, OccurredAt: entry.OccurredAt, Title: entry.Summary, Timeline: &ref})
	}
	if contradictory { // stored timeline events never change, so waiting for a missing one would not help
		return nil, skipContradictory, nil
	}
	if len(seen) != len(wanted) {
		if until := timelineWaitEnd(record, snapshotAt); s.now().Before(until) {
			return nil, "", fmt.Errorf("%w: missing causal endpoint timeline event: detection %.128s cites %d, %d are stored; waiting until %s", shared.ErrConflict, record.ID, len(wanted), len(seen), until.UTC().Format(time.RFC3339))
		}
		return nil, skipMissing, nil
	}
	return signals, "", nil
}

// timelineWaitEnd is when a detection stops waiting for a missing timeline event. It depends only on stored
// times, so restarts and other processes do not extend it, and each detection has its own end, so further
// detections do not either. A receipt time ahead of the snapshot, from an API process whose clock is fast,
// counts from the start of the snapshot. One snapshot therefore waits at most timelineEventWait in total.
func timelineWaitEnd(record detection.Record, snapshotAt time.Time) time.Time {
	from := record.RecordedAt
	if snapshotAt.Before(from) {
		from = snapshotAt
	}
	return from.Add(timelineEventWait)
}

func (s *Service) consume(ctx context.Context, actor string, engagementID shared.ID, state correlation.State) (Result, error) {
	cp := state.Checkpoint
	signals, more, err := s.state.ListStagedCorrelationSignals(ctx, engagementID, cp.Snapshot, cp.StagedCursor, s.cfg.PageSize)
	if err != nil {
		return Result{}, fmt.Errorf("read staged correlation page: %w", err)
	}
	ids := make([]shared.ID, len(signals))
	for i, signal := range signals {
		ids[i] = signal.ID
	}
	state, err = s.state.LoadCorrelationState(ctx, engagementID, ids, s.cfg.MaxActiveSessions)
	if err != nil {
		return Result{}, fmt.Errorf("load correlation consume state: %w", err)
	}
	if state.Checkpoint.Revision != cp.Revision || state.Checkpoint.Snapshot != cp.Snapshot || state.Checkpoint.StagedCursor != cp.StagedCursor || state.Checkpoint.Phase != correlation.PhaseConsume {
		return Result{}, fmt.Errorf("%w: correlation consume checkpoint changed", shared.ErrConflict)
	}
	if !s.continuesPolicy(state.Checkpoint.PolicyDigest) {
		return Result{}, fmt.Errorf("%w: correlation policy changed during snapshot", shared.ErrConflict)
	}
	final := !more
	if final {
		// Detections recorded after this snapshot began wait for the next one, so the work is not done.
		if _, more, err = s.source.CorrelationHighWater(ctx, engagementID, cp.Snapshot, s.now().UTC()); err != nil {
			return Result{}, fmt.Errorf("read correlation high-water: %w", err)
		}
	}
	cfg := s.cfg
	cfg.EngagementID = engagementID
	plan, err := correlation.CorrelateIncrementalPage(cfg, state, signals, s.now().UTC(), final)
	if err != nil {
		return Result{}, fmt.Errorf("correlate staged page: %w", err)
	}
	next := plan.Next
	if len(signals) > 0 {
		last := signals[len(signals)-1]
		next.StagedCursor = correlation.SignalPosition{OccurredAt: last.OccurredAt.UTC(), ID: last.ID}
	}
	if !final {
		next.Phase = correlation.PhaseConsume
	}
	next.Revision = state.Checkpoint.Revision + 1
	if final {
		next.Phase = ""
	}
	var created, updated []incident.Incident
	unaudited, err := s.commitStep(ctx, actor, engagementID, func(commitCtx context.Context) (stepCounts, error) {
		var err error
		created, updated, err = s.incidents.RecordCorrelation(commitCtx, plan.Events)
		if err != nil {
			return stepCounts{}, fmt.Errorf("record correlation: %w", err)
		}
		if err = s.state.CommitCorrelationConsume(commitCtx, engagementID, state.Checkpoint.Revision, next, plan.Added, plan.ActiveSessions, cp.Snapshot, final); err != nil {
			return stepCounts{}, fmt.Errorf("commit correlation consume page: %w", err)
		}
		return stepCounts{created: len(created), updated: len(updated), tooLate: plan.TooLate, suppressed: plan.Suppressed, evicted: plan.Evicted}, nil
	})
	if err != nil {
		return Result{}, err
	}
	if final && !more {
		// A detection can be stored behind the snapshot while this page commits.
		more, err = s.storedLate(ctx, engagementID, cp.Snapshot)
		if err != nil {
			s.log.Warn("post-commit correlation lookback failed", "engagement", engagementID, "err", err)
			more = true
		}
	}
	result := Result{Created: created, Updated: updated, Evicted: plan.Evicted, Phase: next.Phase, HasMore: more}
	for _, inc := range append(append([]incident.Incident(nil), created...), updated...) {
		if s.reassessor == nil {
			break
		}
		scored, err := s.reassessor.Reassess(ctx, actor, inc.ID)
		if err != nil {
			result.ReassessFailed++
			continue
		}
		if !replaceIncident(result.Created, scored) {
			replaceIncident(result.Updated, scored)
		}
		result.Reassessed++
	}
	return result, unaudited
}

// commitStep runs write, which stores one step, and the audit entry for it in one tenant transaction. A step
// that loses its audit entry is therefore rolled back, and the next run repeats it. The audit entry comes last,
// because with PostgreSQL it holds back the audit entries of every other writer until the transaction ends.
//
// Without a transaction runner the step stays when its entry is lost. unaudited is then the reason, for the
// caller to return once it has finished the step.
func (s *Service) commitStep(ctx context.Context, actor string, engagementID shared.ID, write func(context.Context) (stepCounts, error)) (unaudited, err error) {
	if s.transactions == nil {
		counts, err := write(ctx)
		if err != nil {
			return nil, err
		}
		return s.auditStep(ctx, actor, engagementID, counts), nil
	}
	tenant, ok := shared.TenantFrom(ctx)
	if !ok || tenant.IsZero() {
		return nil, fmt.Errorf("%w: correlation transaction requires tenant", shared.ErrValidation)
	}
	return nil, s.transactions.Run(ctx, tenant, func(txCtx context.Context) error {
		counts, err := write(txCtx)
		if err != nil {
			return err
		}
		return s.auditStep(txCtx, actor, engagementID, counts)
	})
}

// stepCounts are what the audit entry of a step reports.
type stepCounts struct {
	created, updated, tooLate, suppressed, evicted, timelineSkipped int
}

func (s *Service) auditStep(ctx context.Context, actor string, engagementID shared.ID, n stepCounts) error {
	err := s.audit.Record(ctx, ports.AuditEntry{Actor: actor, Action: "fleet.correlate_engagement", Target: engagementID.String(), At: s.now().UTC(), Metadata: map[string]string{
		"created": strconv.Itoa(n.created), "updated": strconv.Itoa(n.updated), "too_late": strconv.Itoa(n.tooLate),
		"suppressed": strconv.Itoa(n.suppressed), "evicted": strconv.Itoa(n.evicted), "timeline_skipped": strconv.Itoa(n.timelineSkipped),
	}})
	if err != nil {
		return fmt.Errorf("audit correlate: %w", err)
	}
	return nil
}

// earlierTimelineRefsPerDetection is the MaxTimelineRefsPerDetection default of earlier releases.
const earlierTimelineRefsPerDetection = 32

// continuesPolicy reports whether a snapshot that began under digest may go on under the current
// policy. A snapshot begun under the earlier per-detection default goes on after the upgrade raised it:
// that limit only decides whether one detection's timeline is fetched. Any other change is refused.
func (s *Service) continuesPolicy(digest string) bool {
	if digest == policyDigest(s.cfg) {
		return true
	}
	earlier := s.cfg
	earlier.MaxTimelineRefsPerDetection = earlierTimelineRefsPerDetection
	return digest == policyDigest(earlier)
}
func policyDigest(cfg correlation.Config) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("v1|%s|%d|%d|%d|%d|%d|%d", cfg.Window, cfg.MaxPerIncident, cfg.AllowedLateness, cfg.PageSize, cfg.MaxActiveSessions, cfg.MaxTimelineRefsPerDetection, cfg.MaxTimelineRefsPerPage)))
	return hex.EncodeToString(sum[:])
}
func telemetryIDs(t detectionprovenance.Transition) []shared.ID {
	ids := make([]shared.ID, 0, len(t.TelemetryRefs))
	for _, r := range t.TelemetryRefs {
		ids = append(ids, r.EventID)
	}
	return ids
}
func timelineSignalID(d, e shared.ID) shared.ID {
	return shared.ID("timeline:" + d.String() + ":" + e.String())
}
func replaceIncident(items []incident.Incident, replacement incident.Incident) bool {
	for i := range items {
		if items[i].ID == replacement.ID {
			items[i] = replacement
			return true
		}
	}
	return false
}
func signalsFromDetections(records []detection.Record) []correlation.Signal {
	signals := make([]correlation.Signal, 0, len(records))
	for _, r := range records {
		d := r.Detection
		signals = append(signals, correlation.Signal{ID: r.ID, AssetID: r.AssetID, EntityID: d.HostID, OccurredAt: d.Observed, Severity: d.Severity, RuleID: d.RuleID, Title: string(d.Class) + ": " + d.RuleID})
	}
	return signals
}
