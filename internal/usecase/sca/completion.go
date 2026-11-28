package sca

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/aftercommit"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// errRecorderFailed marks a transaction aborted by the Project analysis recorder, so the scan is then
// committed as failed instead.
type errRecorderFailed struct{ err error }

func (e errRecorderFailed) Error() string { return e.err.Error() }
func (e errRecorderFailed) Unwrap() error { return e.err }

// errAtomicCompletionUnavailable refuses to complete a claimed scan through separate writes: a worker that
// binds a claim must also configure atomic completion, or the fence would no longer guard publication.
var errAtomicCompletionUnavailable = errors.New("scan completion: the job was claimed but atomic completion is not configured")

// completeAtomically commits a queued scan's terminal state in one tenant transaction (#1559 section 2):
// the queue acknowledgement, guarded by the claim's fence and an unexpired lease, then the Project
// analysis when the scan succeeded and is one, then the scan job's terminal record. Side effects that
// must not run inside the transaction (retention pruning, forge decoration) run after commit, and
// compensations (source cleanup) after a rollback.
//
// When the recorder fails, the transaction rolls back and a second one commits the scan as failed with
// the same acknowledgement. When the claim is no longer held it writes nothing and returns an error
// wrapping ports.ErrStaleLease, so the worker abandons the delivery instead of acknowledging it. When the
// outcome is unknown, the scan job is read back: a terminal record means the transaction committed;
// otherwise it returns nil without marking the claim, the worker acknowledges the job as it did before
// this change, and SweepStaleScans finalizes the scan.
//
// It reports whether this delivery recorded a terminal outcome.
func (s *Service) completeAtomically(ctx context.Context, engagementID shared.ID, job ports.ScanJob, fin time.Time, result *ScanResult, runErr error, opts ScanOptions, claim ports.QueueClaim) (bool, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return false, fmt.Errorf("%w: scan completion has no tenant", shared.ErrValidation)
	}
	if result != nil {
		result.WebhookContext = opts.WebhookContext
		result.WebhookFork = opts.WebhookContext != nil && opts.NoBuildExecution
	}
	detached := context.WithoutCancel(ctx)

	claim.MarkCompleting()
	commit := func(record, fallback bool, scanErr error) error {
		// Each attempt has its own deadline: a publication that timed out must not leave the failed-scan
		// commit with an expired context.
		base, cancel := context.WithTimeout(detached, s.projectAnalysisCompletionTimeout)
		defer cancel()
		collectCtx, deferred := aftercommit.WithCollector(base)
		final := job
		err := s.completionTx.Run(collectCtx, tenantID, func(txCtx context.Context) error {
			ack := s.leasedCompleter.CompleteLeased
			if fallback {
				ack = s.leasedCompleter.Complete
			}
			if err := ack(txCtx, claim.ID, claim.Fence); err != nil {
				return err
			}
			if record {
				if err := s.projectAnalysisRecorder.RecordProjectAnalysis(txCtx, engagementID, job.ID, fin, result); err != nil {
					return errRecorderFailed{err}
				}
			}
			s.finishScanJob(&final, fin, result, scanErr)
			return s.jobs.Save(txCtx, final)
		})
		if err != nil {
			deferred.Rollback(detached)
			return err
		}
		claim.MarkCompleted()
		after, afterCancel := context.WithTimeout(detached, s.projectAnalysisCompletionTimeout)
		defer afterCancel()
		deferred.Run(after)
		return nil
	}

	record := runErr == nil && opts.ProjectAnalysis && s.projectAnalysisRecorder != nil
	err := commit(record, false, runErr)
	var recorderErr errRecorderFailed
	if errors.As(err, &recorderErr) {
		// The publication failed and rolled back; commit the scan as failed with its reason.
		runErr = recorderErr.err
		// The first transaction held the job's row lock until it rolled back, so the fence alone proves no
		// reclaim happened even if the lease ran out meanwhile.
		err = commit(false, true, runErr)
	}
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ports.ErrStaleLease):
		return false, fmt.Errorf("scan %s completion refused: %w", job.ID, err)
	}
	// Unknown outcome: read the scan job back to learn whether the transaction committed.
	readCtx, readCancel := context.WithTimeout(detached, s.projectAnalysisCompletionTimeout)
	defer readCancel()
	if stored, readErr := s.jobs.GetJob(readCtx, job.ID); readErr == nil && (stored.Status == ports.ScanSucceeded || stored.Status == ports.ScanFailed) {
		claim.MarkCompleted()
		return true, nil
	}
	s.logger().Error("atomic scan completion failed; job left stranded for SweepStaleScans to finalize", "job_id", job.ID, "err", err, "scan_err", runErr)
	return false, nil
}
