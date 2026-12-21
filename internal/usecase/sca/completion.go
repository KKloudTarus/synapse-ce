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
// outcome is unknown, the scan job is read back: a terminal record means the transaction committed.
// A job whose redelivery resumes its sealed run can retry an unconfirmed write: an imported
// license job, or an async pipeline scan, whose run ID is its job ID. Other jobs retain their
// original acknowledgement and rely on the sweeper to finalize stranded records.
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
	stored, readErr := s.jobs.GetJob(readCtx, job.ID)
	if readErr == nil && (stored.Status == ports.ScanSucceeded || stored.Status == ports.ScanFailed) {
		claim.MarkCompleted()
		return true, nil
	}
	_, admitted := inventoryAdmissionFrom(ctx)
	resumable := job.Kind != importedSBOMKind || (opts.Mode == ScanModeLicenses && opts.ImportedSBOMSHA256 != "")
	if !resumable || runErr != nil || result == nil || s.runs == nil || s.runProvenance == nil || (s.scans != nil && !admitted) {
		s.logger().Error("atomic scan completion failed; job left stranded for SweepStaleScans to finalize", "job_id", job.ID, "err", err, "scan_err", runErr)
		return false, nil
	}
	// A permanent rejection must consume an attempt so it reaches dead-letter handling.
	if errors.Is(err, shared.ErrValidation) || errors.Is(err, shared.ErrForbidden) {
		return false, fmt.Errorf("scan %s terminal write rejected: %w", job.ID, err)
	}
	// A delayed first claim still gets a retry. Redelivery must not restart the recovery window.
	if claim.Fence > 1 && !s.clock.Now().Before(s.licenseRecoveryDeadline(job.StartedAt)) {
		return false, fmt.Errorf("scan %s terminal write recovery window expired: %w", job.ID, err)
	}
	if readErr != nil {
		s.logger().Error("atomic scan completion failed and its read-back failed; releasing the delivery for retry", "job_id", job.ID, "err", err, "read_err", readErr, "scan_err", runErr)
		return false, fmt.Errorf("scan %s completion outcome unknown: %w; read back: %w: %w", job.ID, err, readErr, ports.ErrRetryable)
	}
	s.logger().Error("atomic scan completion failed; releasing the delivery for retry", "job_id", job.ID, "status", stored.Status, "err", err, "scan_err", runErr)
	return false, fmt.Errorf("scan %s completion did not commit (job %s): %w: %w", job.ID, stored.Status, err, ports.ErrRetryable)
}

func (s *Service) licenseRecoveryDeadline(startedAt time.Time) time.Time {
	return startedAt.Add(s.timeout).Add(s.projectAnalysisCompletionTimeout)
}

func (s *Service) licenseSweepDeadline(startedAt, sealedAt time.Time) time.Time {
	deadline := s.licenseRecoveryDeadline(startedAt)
	// A late first claim can exhaust publication, the terminal write, its
	// independent rollback and the readback before requesting a retry.
	first := sealedAt.Add(scanPublicationTimeout).Add(s.projectAnalysisCompletionTimeout)
	first = first.Add(ports.TenantRollbackTimeout).Add(s.projectAnalysisCompletionTimeout)
	if first.After(deadline) {
		deadline = first
	}
	// RunScanJob releases its lock before the worker starts the retry backoff.
	return deadline.Add(ports.RunLockReleaseTimeout + ports.DefaultJobBackoff + ports.DefaultJobPoll)
}
