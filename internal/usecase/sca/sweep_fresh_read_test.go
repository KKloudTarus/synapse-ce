package sca

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// sweepRaceJobStore lets a stale-scan sweep enumerate a running job and then changes
// what the sweep finds under the lock: completeAfterList finishes the job right after
// it is listed, and readErr makes every GetJob fail.
type sweepRaceJobStore struct {
	*fakeJobStore
	completeAfterList bool
	readErr           error
}

func (s *sweepRaceJobStore) ListStaleRunning(ctx context.Context, olderThan time.Time, limit int) ([]ports.StaleScanJob, error) {
	stale, err := s.fakeJobStore.ListStaleRunning(ctx, olderThan, limit)
	if err != nil || !s.completeAfterList {
		return stale, err
	}
	for _, candidate := range stale {
		done := candidate.Job
		finished := done.StartedAt.Add(time.Minute)
		done.Status, done.Stage, done.Progress, done.FinishedAt = ports.ScanSucceeded, "done", 100, &finished
		if err := s.fakeJobStore.Save(ctx, done); err != nil {
			return nil, err
		}
	}
	return stale, nil
}

func (s *sweepRaceJobStore) GetJob(ctx context.Context, id string) (ports.ScanJob, error) {
	if s.readErr != nil {
		return ports.ScanJob{}, s.readErr
	}
	return s.fakeJobStore.GetJob(ctx, id)
}

// TestSweepStaleScansFinalizesOnlyAFreshRunningRecord pins the sweeper to the record it
// reads under the run lock. A completion that commits between enumeration and the lock
// must survive even when the fresh read fails, and an unreadable candidate is reported
// and skipped, never finalized from the enumerated copy.
func TestSweepStaleScansFinalizesOnlyAFreshRunningRecord(t *testing.T) {
	errRead := errors.New("scan job store temporarily unavailable")
	for _, tc := range []struct {
		name       string
		complete   bool
		readErr    error
		wantStatus ports.ScanStatus
		wantErr    bool
	}{
		{name: "completed after listing, fresh read succeeds", complete: true, wantStatus: ports.ScanSucceeded},
		{name: "completed after listing, fresh read fails", complete: true, readErr: errRead, wantStatus: ports.ScanSucceeded, wantErr: true},
		{name: "still running, fresh read fails", readErr: errRead, wantStatus: ports.ScanRunning, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			inner := newFakeJobStore()
			stale := ports.ScanJob{ID: "job-stale", EngagementID: "e1", Status: ports.ScanRunning, Stage: "sbom", StartedAt: time.Unix(1000, 0).UTC()}
			if err := inner.Save(ctx, stale); err != nil {
				t.Fatal(err)
			}
			jobs := &sweepRaceJobStore{fakeJobStore: inner, completeAfterList: tc.complete, readErr: tc.readErr}
			svc := newAsyncSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(10000, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
			svc.SetRunLock(memory.NewRunLock())

			n, err := svc.SweepStaleScans(ctx, 5*time.Minute)
			if n != 0 {
				t.Fatalf("reclaimed = %d, want 0", n)
			}
			if tc.wantErr {
				if !errors.Is(err, errRead) {
					t.Fatalf("sweep error = %v, want the unreadable candidate reported", err)
				}
			} else if err != nil {
				t.Fatalf("sweep error = %v, want nil", err)
			}
			got, err := inner.GetJob(ctx, stale.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.wantStatus || got.Stage == "swept" {
				t.Fatalf("job after the sweep = %s at stage %q, want %s and never swept", got.Status, got.Stage, tc.wantStatus)
			}
		})
	}
}
