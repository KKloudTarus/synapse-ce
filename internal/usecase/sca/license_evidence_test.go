package sca

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestImportedLicenseLedgerHash(t *testing.T) {
	for _, tc := range []struct {
		name         string
		beforeNative bool
		scheme       int
		corrupt      bool
	}{
		{"modified link before native seal", true, evidence.HashSchemeFramed, true},
		{"modified link after native seal", false, evidence.HashSchemeFramed, true},
		{"unknown scheme and empty hash", false, 99, true},
		{"original scheme", false, 0, false},
		{"legacy scheme", true, evidence.HashSchemeLegacy, false},
		{"framed scheme", false, evidence.HashSchemeFramed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			if tc.beforeNative {
				f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, errTransientJobRead}, f.tx)
			}
			if got := f.deliver(t, job.ID, delivery{interrupt: !tc.beforeNative}); got.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s (%s)", got.Status, got.Error)
			}
			f.svc.SetScanRunProvenance(f.runs, f.tx)
			link := &f.evidence.items[len(f.evidence.items)-1]
			if link.ID != shared.ID(job.ID) {
				t.Fatal("missing reserved license link")
			}
			link.HashScheme = tc.scheme
			link.CreatedAt = time.Unix(200, 123456789)
			link.Hash = evidence.ComputeHash(*link)
			link.CreatedAt = link.CreatedAt.UTC().Truncate(time.Microsecond)
			if tc.corrupt {
				// Keep the same JSON facts while changing the sealed bytes.
				link.Content = append(link.Content, ' ')
			}
			_, snapshots := f.scans.counts()
			links, writes, projections := f.scanEvidenceLinks(), f.race.writes, len(f.observer.projected())
			done := f.deliver(t, job.ID, delivery{})
			if !tc.corrupt {
				if done.Status != ports.ScanSucceeded || f.scanEvidenceLinks() != links {
					t.Fatalf("valid link replay = %s (%s)", done.Status, done.Error)
				}
				return
			}
			if done.Status != ports.ScanFailed || !strings.Contains(done.Error, "start a new license scan") {
				t.Fatalf("corrupt link replay = %s (%s), want refusal", done.Status, done.Error)
			}
			if _, after := f.scans.counts(); !maps.Equal(snapshots, after) || f.scanEvidenceLinks() != links || f.race.writes != writes || len(f.observer.projected()) != projections {
				t.Fatal("published after a ledger hash mismatch")
			}
		})
	}
}

type failingLicenseLedger struct {
	*fakeEvidence
	failAt int
	cause  error
}

func (s *failingLicenseLedger) LookupSealedByID(_ context.Context, _, _ shared.ID) (evidence.Evidence, bool, error) {
	s.failAt--
	if s.failAt == 0 {
		return evidence.Evidence{}, false, s.cause
	}
	return evidence.Evidence{}, false, nil
}

func (s *failingLicenseLedger) Head(ctx context.Context, engagementID shared.ID) (string, error) {
	s.failAt--
	if s.failAt == 0 {
		return "", s.cause
	}
	return s.fakeEvidence.Head(ctx, engagementID)
}

func (f importedLicenseFixture) failLedgerRead(t *testing.T, at int, cause error) {
	t.Helper()
	ledger, err := evidenceuc.NewService(&failingLicenseLedger{f.evidence, at, cause}, nil, f.svc.audit, f.svc.clock, f.svc.ids)
	if err != nil {
		t.Fatal(err)
	}
	f.svc.evidence = ledger
}

func TestImportedLicenseLedgerFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		read  int
		cause error
		retry bool
	}{
		{"reserved link", 1, errTransientJobRead, true},
		{"ledger head", 2, errTransientJobRead, true},
		{"invalid ledger head", 2, shared.ErrValidation, false},
		{"lookup before append", 3, errTransientJobRead, true},
		{"invalid", 1, shared.ErrValidation, false},
		{"denied", 1, shared.ErrForbidden, false},
		{"broken chain", 1, evidence.ErrChainBroken, false},
		{"conflicting pre-append read", 3, shared.ErrConflict, false},
		{"ambiguous append", 0, errTransientJobRead, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			baseline := f.scanEvidenceLinks()
			if tc.read == 1 {
				f.deliver(t, job.ID, delivery{interrupt: true})
			}
			f.maxAttempts = 1
			original := f.svc.evidence
			if tc.read == 0 {
				f.evidence.err = tc.cause
			} else {
				f.failLedgerRead(t, tc.read, tc.cause)
			}
			links, projected := f.scanEvidenceLinks(), len(f.observer.projected())
			got := f.deliver(t, job.ID, delivery{})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || f.scanEvidenceLinks() != links || len(f.observer.projected()) != projected {
				t.Fatalf("unexpected ledger or publication change, queue err=%v", err)
			}
			if !tc.retry {
				if got.Status != ports.ScanFailed || stats.Done != 1 {
					t.Fatalf("permanent failure = %s, queue=%+v", got.Status, stats)
				}
				return
			}
			if got.Status != ports.ScanRunning || stats.Queued != 1 || stats.Failed != 0 {
				t.Fatalf("lookup outage = %s (%s), queue=%+v", got.Status, got.Error, stats)
			}
			f.svc.evidence = original
			if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded || f.scanEvidenceLinks() != baseline+1 {
				t.Fatalf("recovery = %s (%s), links=%d", done.Status, done.Error, f.scanEvidenceLinks())
			}
		})
	}
}

func TestImportedLicenseInlineLedgerFailure(t *testing.T) {
	for _, read := range []int{1, 2} {
		f := newImportedLicenseFixture(t)
		f.svc.SetQueue(nil)
		f.failLedgerRead(t, read, errTransientJobRead)
		released := make(chan struct{})
		f.svc.SetRunLock(inlineLicenseLock{released: released, admitted: func() {}})
		job := f.start(t)
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Fatal("inline license job did not finish")
		}
		done, err := f.jobs.GetJob(f.ctx, job.ID)
		if err != nil || done.Status != ports.ScanFailed || !strings.Contains(done.Error, errTransientJobRead.Error()) || strings.Contains(done.Error, ports.ErrRetryable.Error()) {
			t.Fatalf("inline ledger read %d = %s (%s), err=%v", read, done.Status, done.Error, err)
		}
	}
}
