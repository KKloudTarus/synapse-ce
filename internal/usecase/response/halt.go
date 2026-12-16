package response

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/responsesaga"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type responseFlight struct {
	actionID shared.ID
	tenantID shared.ID
	reversal bool
	cancel   context.CancelFunc
	done     chan struct{}
}

// registerFlightLocked installs the local kill-switch cancellation fence. The caller holds effectMu.
func (s *Service) registerFlightLocked(parent context.Context, tenantID, actionID shared.ID, reversal bool) (context.Context, func(), error) {
	direction := "apply"
	if reversal {
		direction = "revert"
	}
	key := responseFlightKey(tenantID, actionID, reversal)
	if _, exists := s.inFlight[key]; exists {
		return nil, nil, fmt.Errorf("%w: response %s already has an in-flight %s", shared.ErrConflict, actionID, direction)
	}
	ctx, cancel := context.WithCancel(parent)
	flight := &responseFlight{actionID: actionID, tenantID: tenantID, reversal: reversal, cancel: cancel, done: make(chan struct{})}
	s.inFlight[key] = flight
	finish := func() {
		s.effectMu.Lock()
		delete(s.inFlight, key)
		close(flight.done)
		s.effectMu.Unlock()
		cancel()
	}
	return ctx, finish, nil
}

// HaltResponses is the count-and-error form of HaltResponsesReport, kept for callers that only need
// the aggregate: the error is nil only when every halt operation was proven safe.
func (s *Service) HaltResponses(ctx context.Context, tenantID shared.ID, actor, reason string) (int, error) {
	report, err := s.HaltResponsesReport(ctx, tenantID, actor, reason)
	return report.Halted, err
}

// HaltResponsesReport cancels every pending (admitted-but-not-yet-applied) response action for the
// tenant, exactly as the kill switch halts offensive work, and fences every active attempt. It is the
// ResponseHalter the #418 kill switch drives. A single operator action, audited with the operator and
// reason.
//
// The report keeps three facts apart:
//   - DispatchHalt is confirmed once the halt generation is durably written, and stays confirmed whatever
//     happens afterwards. It is unknown when that write fails, because a failed write cannot prove the
//     fence is absent either.
//   - PendingVerification lists commands dispatched before the halt whose effect still awaits independent
//     verification. The halt cannot retract them and does not claim they succeeded.
//   - Failures counts halt operations that failed outright.
//
// PendingVerification also lists unresolved commands from before this halt that the halt did not touch,
// so they stay visible. They do not change the aggregate, which is the same as before the report
// existed: the error is nil only when there are no failures and nothing this halt touched is pending.
func (s *Service) HaltResponsesReport(ctx context.Context, tenantID shared.ID, actor, reason string) (ports.ResponseHaltReport, error) {
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" {
		// Nothing was read or written, so the report asserts nothing about the stored fence.
		return ports.ResponseHaltReport{DispatchHalt: ports.ResponseDispatchHaltUnknown},
			fmt.Errorf("%w: a halt must name the operator and a reason", shared.ErrValidation)
	}
	ctx = shared.WithTenant(ctx, tenantID) // scope the halt to the tenant the kill switch named
	haltGeneration, haltIntent, haltDispatch, err := s.advanceHaltGeneration(ctx, tenantID, actor, reason)
	if err != nil {
		return ports.ResponseHaltReport{DispatchHalt: ports.ResponseDispatchHaltUnknown},
			fmt.Errorf("advance response halt generation: %w", err)
	}
	report := ports.ResponseHaltReport{DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: haltGeneration}
	// pendingVerification holds the directions this halt touched; it drives the aggregate.
	// earlierPending holds unresolved commands from before the halt in directions it did not touch:
	// they are reported but leave the aggregate as it was.
	pendingVerification := make(map[string]ports.ResponsePendingVerification)
	earlierPending := make(map[string]ports.ResponsePendingVerification)
	markPending := func(actionID shared.ID, reversal bool, state responsesaga.SagaState) {
		pendingVerification[responseFlightKey(tenantID, actionID, reversal)] = ports.ResponsePendingVerification{
			ActionID: actionID, Reversal: reversal, State: state,
		}
	}
	reportedPending := func() []ports.ResponsePendingVerification {
		all := make(map[string]ports.ResponsePendingVerification, len(pendingVerification)+len(earlierPending))
		for key, p := range earlierPending {
			all[key] = p
		}
		for key, p := range pendingVerification {
			all[key] = p
		}
		return sortedPendingVerification(all)
	}
	// incomplete returns the report for a halt that stopped before it could read every attempt. The
	// dispatch fence is still confirmed; the pending list is marked as possibly incomplete.
	incomplete := func(halted, failed int) ports.ResponseHaltReport {
		report.Halted = halted
		report.Failures = failed
		report.PendingVerification = reportedPending()
		return report
	}
	s.effectMu.Lock()
	flights := make([]*responseFlight, 0)
	for _, flight := range s.inFlight {
		if flight.tenantID == tenantID {
			flight.cancel()
			flights = append(flights, flight)
		}
	}
	executorHaltCtx, cancelExecutorHalt := context.WithTimeout(ctx, 5*time.Second)
	executorHaltErr := s.deliverHaltDispatch(executorHaltCtx, haltDispatch)
	cancelExecutorHalt()
	failed := 0
	// journalUnsettled is set when a halt journal write for an undispatched attempt failed.
	journalUnsettled := false
	if executorHaltErr != nil {
		failed++
	}
	active, err := s.store.ListAttemptsByState(ctx,
		responsesaga.StateIssued, responsesaga.StateClaimed, responsesaga.StateExecuting, responsesaga.StateOutcomeUnknown,
		responsesaga.StateCommandApplied, responsesaga.StateVerifying,
		responsesaga.StateRollbackRequested, responsesaga.StateRollingBack,
		responsesaga.StateRollbackVerifying, responsesaga.StateRollbackUnknown)
	if err != nil {
		s.effectMu.Unlock()
		return incomplete(0, failed+1), fmt.Errorf("%w: response dispatch halt confirmed at generation %d, but active attempts could not be listed: %w",
			shared.ErrSaturated, haltGeneration, err)
	}
	pending, err := s.store.ListByState(ctx, StatePending)
	if err != nil {
		s.effectMu.Unlock()
		return incomplete(0, failed+1), fmt.Errorf("%w: response dispatch halt confirmed at generation %d, but pending actions could not be listed: %w",
			shared.ErrSaturated, haltGeneration, err)
	}
	haltedActions := make(map[shared.ID]Record)
	haltedDirections := make(map[string]bool)
	for _, rec := range pending {
		rec.State = StateCancelled
		rec.UpdatedAt = s.clock.Now().UTC()
		intent := responseAuditIntent(
			fmt.Sprintf("response-halt:v1:%s:%d:action:%s:cancelled", tenantID, haltGeneration, rec.ID),
			actor, "response.cancelled_by_halt", rec.ID.String(), rec.UpdatedAt,
			map[string]string{"reason": reason, "generation": fmt.Sprint(haltGeneration), "kind": string(rec.Action.Kind), "target": rec.Action.Target.String()},
		)
		var (
			transitioned  bool
			committed     ports.ResponseAuditIntent
			transitionErr error
		)
		// A pending projection can lag an apply attempt after a crash. The
		// deterministic apply-attempt key lets us inspect that single saga without
		// scanning history: any existing attempt owns the terminal fact, so this
		// parent cancellation must not fabricate a halted response.finished source.
		deferTerminalSource := s.notifications != nil
		if s.notifications != nil {
			_, found, attemptErr := s.store.GetAttempt(ctx, responseAttemptKey(rec.Action, false))
			if attemptErr != nil {
				// Continue cancelling and journaling the parent record, but return a
				// failed halt rather than claim a terminal fact while its saga cannot
				// be inspected.
				failed++
			} else {
				deferTerminalSource = found
			}
		}
		if deferTerminalSource {
			transitioned, committed, transitionErr = s.store.TransitionWithAudit(ctx, rec, StatePending, intent)
		} else {
			transitioned, committed, transitionErr = s.transitionWithAuditAndNotification(ctx, rec, StatePending, intent, "halted", actor)
		}
		if transitionErr != nil || !transitioned {
			// A pending, production-changing action that could NOT be cancelled must not vanish from the
			// count and read as a clean halt — it is a hard failure the operator must see.
			failed++
			continue
		}
		if err := s.deliverResponseAudit(ctx, committed); err != nil {
			failed++
		}
		haltedActions[rec.ID] = rec
		haltedDirections[responseFlightKey(tenantID, rec.ID, false)] = true
	}
	for _, attempt := range active {
		from := attempt.State
		to := responsesaga.StateCommandFailed
		alreadyAmbiguous := from == responsesaga.StateOutcomeUnknown ||
			from == responsesaga.StateRollbackVerifying || from == responsesaga.StateRollbackUnknown
		postEffectVerification := from == responsesaga.StateCommandApplied || from == responsesaga.StateVerifying ||
			(!attempt.IsReversal && from == responsesaga.StateRollbackRequested)
		if from == responsesaga.StateExecuting {
			to = responsesaga.StateOutcomeUnknown
		} else if from == responsesaga.StateRollingBack {
			to = responsesaga.StateRollbackUnknown
		} else if attempt.IsReversal {
			to = responsesaga.StateRollbackFailed
		}
		if !alreadyAmbiguous && !postEffectVerification {
			attempt.State = to
			attempt.CommandOutcome = "cancelled_by_kill_switch"
			operation := "apply"
			if attempt.IsReversal {
				operation = "revert"
			}
			// unjournaled keeps a halt journal write that did not land visible in the report, the same way
			// HaltStatus reads the stored record afterwards.
			unjournaled := func() {
				failed++
				if interruptedAttempt(from) {
					// Dispatch had begun and the journal still says so: the effect may have happened.
					haltedDirections[responseFlightKey(tenantID, attempt.ActionID, attempt.IsReversal)] = true
					markPending(attempt.ActionID, attempt.IsReversal, from)
					return
				}
				// Nothing was dispatched, but the journal still holds a state the halt meant to settle.
				journalUnsettled = true
			}
			record, found, getErr := s.store.Get(ctx, attempt.ActionID)
			if getErr != nil || !found {
				unjournaled()
				continue
			}
			_, committed, claimErr := s.commitAttemptOutcome(ctx, attempt, from, to, "response.attempt_halted", actor, record.Action,
				map[string]string{
					"reason": reason, "generation": fmt.Sprint(haltGeneration), "operation": operation,
					"from_state": string(from), "to_state": string(to), "attempt_idempotency_key": attempt.IdempotencyKey,
				},
			)
			if claimErr != nil {
				if errors.Is(claimErr, shared.ErrConflict) {
					stored, found, readErr := s.store.GetAttempt(ctx, attempt.IdempotencyKey)
					if readErr == nil && found && stored.State == to {
						claimErr = nil
					}
				}
				if claimErr != nil {
					unjournaled()
					continue
				}
			}
			if committed.ID != "" && s.deliverResponseAudit(ctx, committed) != nil {
				failed++
			}
		}
		rec, found, getErr := s.store.Get(ctx, attempt.ActionID)
		if getErr != nil || !found {
			failed++
			continue
		}
		haltedActions[attempt.ActionID] = rec
		haltedDirections[responseFlightKey(tenantID, attempt.ActionID, attempt.IsReversal)] = true
		if from == responsesaga.StateExecuting || from == responsesaga.StateRollingBack || alreadyAmbiguous || postEffectVerification {
			// Once dispatch began, cancellation is not proof that no effect occurred. The durable fence blocks
			// a false terminal projection, and the command stays pending until target-bound telemetry
			// reconciles it. It is reported as pending verification, not as a failure to halt dispatch.
			markPending(attempt.ActionID, attempt.IsReversal, attempt.State)
		}
	}
	s.effectMu.Unlock()
	// Fence the executor before attempting any external audit delivery. Both obligations are durable,
	// but a slow audit sink must never delay cancellation of a production-changing side effect.
	if err := s.deliverResponseAudit(ctx, haltIntent); err != nil {
		failed++
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, 5*time.Second)
	defer cancelWait()
	for _, flight := range flights {
		select {
		case <-flight.done:
		case <-waitCtx.Done():
			return incomplete(len(haltedActions), failed+1), errors.Join(fmt.Errorf("%w: wait for halted response %s", shared.ErrSaturated, flight.actionID), waitCtx.Err())
		}
		rec, found, getErr := s.store.Get(ctx, flight.actionID)
		if getErr != nil || !found {
			failed++
			continue
		}
		haltedActions[flight.actionID] = rec
		haltedDirections[responseFlightKey(tenantID, flight.actionID, flight.reversal)] = true
		settled := rec.State == StateCancelled
		if flight.reversal {
			settled = rec.State == StateApplied
		}
		if settled {
			continue
		}
		// The interrupted flight already dispatched. Its journal says whether the effect is merely
		// unverified (pending) or reached an outcome the halt did not stop (a failure).
		attempt, found, attemptErr := s.store.GetAttempt(ctx, responseAttemptKey(rec.Action, flight.reversal))
		if attemptErr == nil && found && (verificationPendingAttempt(attempt) || interruptedAttempt(attempt.State)) {
			markPending(attempt.ActionID, attempt.IsReversal, attempt.State)
			continue
		}
		delete(pendingVerification, responseFlightKey(tenantID, flight.actionID, flight.reversal))
		failed++
	}
	postEffectStates := []responsesaga.SagaState{
		responsesaga.StateCommandApplied, responsesaga.StateOutcomeUnknown, responsesaga.StateVerifying, responsesaga.StateRollbackRequested,
		responsesaga.StateVerifiedSucceeded, responsesaga.StateVerificationFailed,
		responsesaga.StateVerificationUnknown, responsesaga.StateTimedOut, responsesaga.StateManualIntervention,
		responsesaga.StateCompleted,
		responsesaga.StateRollbackVerifying, responsesaga.StateRollbackUnknown, responsesaga.StateRolledBack,
	}
	if len(pendingVerification) > 0 {
		postEffectStates = append(postEffectStates, responsesaga.StateCommandFailed, responsesaga.StateRollbackFailed)
	}
	postEffect, err := s.store.ListAttemptsByState(ctx, postEffectStates...)
	if err != nil {
		return incomplete(len(haltedActions), failed+1), fmt.Errorf("%w: response dispatch halt confirmed at generation %d, but post-effect attempts could not be listed: %w",
			shared.ErrSaturated, haltGeneration, err)
	}
	for _, attempt := range postEffect {
		key := responseFlightKey(tenantID, attempt.ActionID, attempt.IsReversal)
		// Unresolved effects can predate this halt. One in a direction the halt touched counts
		// against the aggregate; an earlier one in an untouched direction is only reported, so the
		// aggregate matches the count-and-error result existing clients already rely on.
		if verificationPendingAttempt(attempt) {
			if haltedDirections[key] {
				markPending(attempt.ActionID, attempt.IsReversal, attempt.State)
			} else {
				earlierPending[key] = ports.ResponsePendingVerification{
					ActionID: attempt.ActionID, Reversal: attempt.IsReversal, State: attempt.State,
				}
			}
			continue
		}
		if attempt.State == responsesaga.StateCommandFailed || attempt.State == responsesaga.StateRollbackFailed {
			// Only a failure that supersedes an observed pending effect changes the report.
			// The halt itself also uses these states for successful pre-dispatch cancellations.
			if _, pending := pendingVerification[key]; !pending {
				continue
			}
		}
		if attempt.State == responsesaga.StateRollbackRequested || !haltedDirections[key] {
			continue
		}
		// A halted direction that reached a settled post-effect outcome ran despite the halt. Its latest
		// journal state supersedes an earlier pending classification.
		delete(pendingVerification, key)
		failed++
	}
	haltEvent := "response.halted"
	if failed > 0 || len(pendingVerification) > 0 {
		haltEvent = "response.halt_failed"
	}
	summaryIntent := responseAuditIntent(
		fmt.Sprintf("response-halt:v1:%s:%d:result", tenantID, haltGeneration), actor, haltEvent,
		tenantID.String(), s.clock.Now().UTC(), map[string]string{
			"reason": reason, "generation": fmt.Sprint(haltGeneration),
			"halted_actions": fmt.Sprint(len(haltedActions)), "failures": fmt.Sprint(failed),
			"dispatch_halt": string(ports.ResponseDispatchHaltConfirmed), "pending_verification": fmt.Sprint(len(pendingVerification)),
			"earlier_pending_verification": fmt.Sprint(len(earlierPending)),
		},
	)
	committedSummary, auditErr := s.store.EnqueueResponseAudit(ctx, summaryIntent)
	if auditErr == nil {
		auditErr = s.deliverResponseAudit(ctx, committedSummary)
	}
	if auditErr != nil {
		failed++
	}
	for _, rec := range haltedActions {
		intent := responseAuditIntent(
			fmt.Sprintf("response-halt:v1:%s:%d:%s:%s", tenantID, haltGeneration, rec.ID, haltEvent),
			actor, haltEvent, rec.ID.String(), s.clock.Now().UTC(),
			map[string]string{
				"reason": reason, "generation": fmt.Sprint(haltGeneration), "kind": string(rec.Action.Kind), "target": rec.Action.Target.String(),
			},
		)
		committed, auditErr := s.store.EnqueueResponseAudit(ctx, intent)
		if auditErr == nil {
			auditErr = s.deliverResponseAudit(ctx, committed)
		}
		if auditErr != nil {
			failed++
		}
	}
	report.Halted = len(haltedActions)
	report.Failures = failed
	report.VerificationKnown = !journalUnsettled
	report.PendingVerification = reportedPending()
	switch {
	case failed > 0:
		return report, fmt.Errorf("%w: response dispatch halt confirmed at generation %d; %d response cancellation operation(s) failed and %d command(s) await independent verification",
			shared.ErrSaturated, haltGeneration, failed, len(pendingVerification))
	case len(pendingVerification) > 0:
		return report, fmt.Errorf("%w: response dispatch halt confirmed at generation %d; %d command(s) dispatched before the halt await independent verification",
			shared.ErrSaturated, haltGeneration, len(pendingVerification))
	}
	return report, nil
}

// HaltStatus reads the stored halt state back without changing it, so a confirmed dispatch halt and the
// commands still awaiting verification stay visible after a restart. A failed generation read reports
// unknown, never confirmed or absent; a failed journal read leaves VerificationKnown false. So does an
// attempt from before the fence that a halt could not journal: an interrupted one is listed as pending,
// and an undispatched one leaves the list unasserted.
func (s *Service) HaltStatus(ctx context.Context, tenantID shared.ID) (ports.ResponseHaltStatus, error) {
	ctx = shared.WithTenant(ctx, tenantID)
	unknown := ports.ResponseHaltStatus{DispatchHalt: ports.ResponseDispatchHaltUnknown}
	generation, err := s.store.CurrentHaltGeneration(ctx)
	if err != nil {
		return unknown, fmt.Errorf("read response halt generation: %w", err)
	}
	// The generation is monotonic. Match the reads bracketing the journal, retrying once
	// if a concurrent halt changed which attempts belong in the report.
	for range 2 {
		status, err := s.haltStatusAt(ctx, tenantID, generation)
		if err != nil {
			return status, err
		}
		current, err := s.store.CurrentHaltGeneration(ctx)
		if err != nil {
			return unknown, fmt.Errorf("recheck response halt generation: %w", err)
		}
		if current == generation {
			return status, nil
		}
		generation = current
	}
	return unknown, fmt.Errorf("%w: response halt generation changed during readback", shared.ErrSaturated)
}

func (s *Service) haltStatusAt(ctx context.Context, tenantID shared.ID, generation int64) (ports.ResponseHaltStatus, error) {
	status := ports.ResponseHaltStatus{Generation: generation, DispatchHalt: ports.ResponseDispatchHaltAbsent}
	if generation > 0 {
		// The generation only advances, and a positive one latches dispatch off until a separately
		// governed resume (responsesaga.ErrHaltLatched).
		status.DispatchHalt = ports.ResponseDispatchHaltConfirmed
	}
	states := verificationPendingStates
	if generation > 0 {
		// A completed halt moves every attempt issued under an earlier generation out of these
		// states. One still here is a record the halt could not journal.
		states = append(append([]responsesaga.SagaState{}, verificationPendingStates...), unsettledStates...)
	}
	attempts, err := s.store.ListAttemptsByState(ctx, states...)
	if err != nil {
		return status, fmt.Errorf("read response attempts awaiting verification: %w", err)
	}
	pending := make(map[string]ports.ResponsePendingVerification, len(attempts))
	unsettled := false
	for _, attempt := range attempts {
		predatesFence := generation > 0 && attempt.HaltGeneration < generation
		switch {
		case verificationPendingAttempt(attempt), predatesFence && interruptedAttempt(attempt.State):
			// An interrupted dispatch may have taken effect, so it is listed like any unverified one.
			pending[responseFlightKey(tenantID, attempt.ActionID, attempt.IsReversal)] = ports.ResponsePendingVerification{
				ActionID: attempt.ActionID, Reversal: attempt.IsReversal, State: attempt.State,
			}
		case predatesFence && unsettledAttempt(attempt):
			// Not dispatched, but the halt could not record its cancellation. The stored journal does
			// not match what the halt decided, so the list is not asserted complete.
			unsettled = true
		}
	}
	status.VerificationKnown = !unsettled
	status.PendingVerification = sortedPendingVerification(pending)
	return status, nil
}

// verificationPendingStates are the attempt states whose effect may have happened and is not yet
// independently verified. An apply attempt in RollbackRequested is included because its effect is live
// and unreconciled; HaltResponsesReport classifies it the same way.
var verificationPendingStates = []responsesaga.SagaState{
	responsesaga.StateCommandApplied, responsesaga.StateVerifying, responsesaga.StateOutcomeUnknown,
	responsesaga.StateVerificationUnknown, responsesaga.StateRollbackRequested,
	responsesaga.StateRollbackVerifying, responsesaga.StateRollbackUnknown,
}

// unsettledStates are the attempt states a halt moves out of, beyond verificationPendingStates: issued
// or claimed attempts become failed, and interrupted ones (executing, rolling back) become an unknown
// outcome. An attempt from an earlier generation still in one of them is a halt journal write that did
// not land.
var unsettledStates = []responsesaga.SagaState{
	responsesaga.StateIssued, responsesaga.StateClaimed, responsesaga.StateExecuting, responsesaga.StateRollingBack,
}

// interruptedAttempt reports a state in which dispatch has begun and no outcome is journaled yet.
func interruptedAttempt(state responsesaga.SagaState) bool {
	return state == responsesaga.StateExecuting || state == responsesaga.StateRollingBack
}

// unsettledAttempt reports an attempt a halt would have moved out of its state: issued, claimed or
// interrupted, or a reversal that was requested and not started.
func unsettledAttempt(attempt responsesaga.ResponseAttempt) bool {
	switch attempt.State {
	case responsesaga.StateIssued, responsesaga.StateClaimed:
		return true
	case responsesaga.StateRollbackRequested:
		return attempt.IsReversal
	}
	return interruptedAttempt(attempt.State)
}

func verificationPendingAttempt(attempt responsesaga.ResponseAttempt) bool {
	if attempt.State == responsesaga.StateRollbackRequested {
		return !attempt.IsReversal
	}
	for _, state := range verificationPendingStates {
		if attempt.State == state {
			return true
		}
	}
	return false
}

func sortedPendingVerification(pending map[string]ports.ResponsePendingVerification) []ports.ResponsePendingVerification {
	out := make([]ports.ResponsePendingVerification, 0, len(pending))
	for _, p := range pending {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ActionID != out[j].ActionID {
			return out[i].ActionID < out[j].ActionID
		}
		return !out[i].Reversal && out[j].Reversal
	})
	return out
}

func (s *Service) advanceHaltGeneration(ctx context.Context, tenantID shared.ID, actor, reason string) (int64, ports.ResponseAuditIntent, ports.ResponseHaltDispatch, error) {
	for {
		current, err := s.haltWriter.CurrentHaltGeneration(ctx)
		if err != nil {
			return 0, ports.ResponseAuditIntent{}, ports.ResponseHaltDispatch{}, err
		}
		next := current + 1
		intent := responseAuditIntent(
			fmt.Sprintf("response-halt:v1:%s:%d:intent", tenantID, next), actor, "response.halt_intent",
			tenantID.String(), s.clock.Now().UTC(), map[string]string{"reason": reason, "generation": fmt.Sprint(next)},
		)
		generation, committed, dispatch, err := s.haltWriter.AdvanceHaltGenerationWithAudit(ctx, current, intent)
		if err == nil {
			return generation, committed, dispatch, nil
		}
		if !errors.Is(err, shared.ErrConflict) {
			return 0, ports.ResponseAuditIntent{}, ports.ResponseHaltDispatch{}, err
		}
		latest, readErr := s.haltWriter.CurrentHaltGeneration(ctx)
		if readErr != nil || latest == current {
			return 0, ports.ResponseAuditIntent{}, ports.ResponseHaltDispatch{}, errors.Join(err, readErr)
		}
	}
}

// haltFencedDispatch reports whether the attempt journal refused a new attempt because of the durable
// response halt fence: a latched halt, or a generation that advanced while the operation was admitted.
func haltFencedDispatch(err error) bool {
	return errors.Is(err, responsesaga.ErrHaltLatched) || errors.Is(err, responsesaga.ErrStaleHaltGeneration)
}

// cancelHaltFencedApply settles an approved apply whose own journal insert the halt fence refused.
// The refusal proves only that this request started no attempt: an overlapping request may already have
// journaled one for the same action before the halt. The journal is read first. When it holds an
// attempt, that attempt and the stored action are left as they are and the conflict names the
// attempt's state. When it holds none, the action is cancelled and the conflict says so, but only once
// the cancellation is durable: a failed write or a state that is not cancelled stays a distinct error,
// so an operator never reads a cancellation nobody persisted.
func (s *Service) cancelHaltFencedApply(ctx context.Context, pending Record, fenceErr error) (Record, error) {
	existing, journaled, err := s.store.GetAttempt(ctx, responseAttemptKey(pending.Action, false))
	if err != nil {
		return Record{}, fmt.Errorf("read response %s attempt journal after the halt fence refused dispatch (%v): %w", pending.ID, fenceErr, err)
	}
	if journaled {
		current, found, err := s.store.Get(ctx, pending.ID)
		if err != nil {
			return Record{}, fmt.Errorf("read response %s after the halt fence refused dispatch (%v): %w", pending.ID, fenceErr, err)
		}
		state := "absent"
		if found {
			state = string(current.State)
		}
		return current, fmt.Errorf("%w: this request did not dispatch response %s because tenant response dispatch is halted; the journal already holds an execution attempt for it in state %s, left unchanged, and the action's stored state is %s (%w)", shared.ErrConflict, pending.ID, existing.State, state, fenceErr)
	}
	cancelled := pending
	cancelled.State = StateCancelled
	cancelled.UpdatedAt = s.clock.Now().UTC()
	transitioned, err := s.store.Transition(ctx, cancelled, StatePending)
	if err != nil {
		return Record{}, fmt.Errorf("cancel response %s after the halt fence refused dispatch (%v): %w", pending.ID, fenceErr, err)
	}
	if !transitioned {
		current, found, err := s.store.Get(ctx, pending.ID)
		if err != nil {
			return Record{}, fmt.Errorf("read response %s after the halt fence refused dispatch (%v): %w", pending.ID, fenceErr, err)
		}
		if !found || current.State != StateCancelled {
			state := "absent"
			if found {
				state = string(current.State)
			}
			return Record{}, fmt.Errorf("response %s was refused by the halt fence (%v) but its stored state is %s, not cancelled", pending.ID, fenceErr, state)
		}
		cancelled = current
	}
	return cancelled, fmt.Errorf("%w: this request did not dispatch response %s because tenant response dispatch is halted; no execution attempt is journaled for it and it is cancelled (%w)", shared.ErrConflict, pending.ID, fenceErr)
}
