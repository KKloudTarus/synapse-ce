package postgres

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/ownershipcapture"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	notificationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/notification"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

// resumeInterrupter cancels one delivery at a chosen point: inside the native
// run transaction (before the seal commits) or inside the lifecycle projection
// (after it committed).
type resumeInterrupter struct {
	mu         sync.Mutex
	cancel     func()
	saves      int
	projected  []shared.ID
	beforeSeal bool
}

func (r *resumeInterrupter) take(beforeSeal bool) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel == nil || r.beforeSeal != beforeSeal {
		return nil
	}
	cancel := r.cancel
	r.cancel = nil
	return cancel
}

func (r *resumeInterrupter) AssessmentScanRunSealed(ctx context.Context, _, _, runID shared.ID) error {
	r.mu.Lock()
	r.projected = append(r.projected, runID)
	r.mu.Unlock()
	if cancel := r.take(false); cancel != nil {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

type interruptibleRunStore struct {
	*ScanRunStore
	interrupter *resumeInterrupter
}

func (s interruptibleRunStore) SaveScanRun(ctx context.Context, run scanrun.ScanRun) error {
	s.interrupter.mu.Lock()
	s.interrupter.saves++
	s.interrupter.mu.Unlock()
	if cancel := s.interrupter.take(true); cancel != nil {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	return s.ScanRunStore.SaveScanRun(ctx, run)
}

type resumeLicensePolicy struct{ component string }

func (p *resumeLicensePolicy) Scan(context.Context, *sbom.SBOM) ([]ports.LicenseFinding, error) {
	return []ports.LicenseFinding{{License: "MIT", Verdict: ports.LicenseDeny, Components: []string{p.component}}}, nil
}

// An imported license job interrupted before or after its native seal must finish
// through durable redelivery with one sealed run, one scan evidence link and one
// terminal outcome. A changed license result must leave a reviewed row intact.
func TestPostgresImportedLicenseJobResumesAcrossNativeSeal(t *testing.T) {
	ctx, pool := setupScanRunTestDB(t)
	for _, tc := range []struct {
		name             string
		beforeSeal       bool
		changedComponent bool
		saves            int
		projected        int
	}{
		{name: "before native seal", beforeSeal: true, saves: 2, projected: 1},
		{name: "after native seal", beforeSeal: false, saves: 1, projected: 2},
		{name: "changed component after review", changedComponent: true, saves: 1, projected: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenantID := shared.ID("license-resume-" + randHex(t)[:10])
			if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, $1)`, tenantID.String()); err != nil {
				t.Fatal(err)
			}
			tenantCtx := shared.WithTenant(ctx, tenantID)
			engagements := NewEngagementRepository(pool)
			eng, err := engagement.New(shared.ID("license-resume-"+randHex(t)[:10]), tenantID, "License inventory", "", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			if err := engagements.Create(tenantCtx, eng); err != nil {
				t.Fatal(err)
			}
			ids, audit, clock := idgen.RandomID{}, NewAuditLog(pool), pipelineTestClock{}
			sealer, err := evidenceuc.NewService(NewEvidenceStore(pool), nil, audit, clock, ids)
			if err != nil {
				t.Fatal(err)
			}
			jobs, queue, tx := NewScanJobStore(pool), NewJobQueue(pool, ids), NewTenantTransactionRunner(pool)
			interrupter := &resumeInterrupter{beforeSeal: tc.beforeSeal}
			runs := interruptibleRunStore{ScanRunStore: NewScanRunStore(pool), interrupter: interrupter}
			findings := NewFindingRepository(pool)
			policy := &resumeLicensePolicy{component: "sample@1.2.3"}
			svc := sca.NewService(engagements, findings, NewScanRepository(pool), NewScanResultStore(pool), jobs, runs, sealer, ids, ports.Provenance{}, clock, audit, shared.SeverityHigh, 0, nil, nil, nil, nil, nil, policy, nil)
			owners, err := NewOwnershipRepository(pool)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.SetOwnershipSource(ownershipcapture.New(nil), owners); err != nil {
				t.Fatal(err)
			}
			svc.SetImportedSBOMStore(NewImportedSBOMStore(pool))
			svc.SetScanRunProvenance(runs, tx)
			svc.SetQueue(queue)
			svc.SetAtomicCompletion(tx, queue)
			svc.SetScanRunObserver(interrupter)
			events := NewNotificationRepository(pool)
			events.SetEventProjector(notificationuc.NewEventBuilders())
			source := NewNotificationSource(pool, events, time.Minute)
			if _, err := source.pollTenant(tenantCtx, tenantID, clock.Now(), 10); err != nil {
				t.Fatal(err)
			}
			// Keep one unversioned component so inventory coverage remains partial.
			catalog := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"catalog"}},"components":[{"name":"unversioned"},{"name":"sample","version":"1.2.3","licenses":[{"license":{"id":"MIT"}}]}]}`)
			if _, err := svc.ImportSBOMFile(tenantCtx, "operator", tenantID, eng.ID, "catalog.cdx.json", catalog); err != nil {
				t.Fatal(err)
			}
			scanLinks := func() int {
				t.Helper()
				var n int
				if err := WithTenant(ctx, pool, tenantID.String(), func(q pgx.Tx) error {
					return q.QueryRow(ctx, `SELECT count(*) FROM evidence WHERE engagement_id=$1 AND kind='scan'`, eng.ID.String()).Scan(&n)
				}); err != nil {
					t.Fatal(err)
				}
				return n
			}
			// inventory counts SBOM snapshot rows and admitted generations, so the test
			// proves the resumed delivery replays the first snapshot.
			inventory := func() (sboms, generations int) {
				t.Helper()
				if err := WithTenant(ctx, pool, tenantID.String(), func(q pgx.Tx) error {
					if err := q.QueryRow(ctx, `SELECT count(*) FROM sboms WHERE engagement_id=$1`, eng.ID.String()).Scan(&sboms); err != nil {
						return err
					}
					return q.QueryRow(ctx, `SELECT COALESCE(sum(latest_admitted_generation),0) FROM vulnerability_inventory_scopes WHERE engagement_id=$1`, eng.ID.String()).Scan(&generations)
				}); err != nil {
					t.Fatal(err)
				}
				return sboms, generations
			}
			baseline := scanLinks()
			job, err := svc.StartScanWithOptions(tenantCtx, "operator", eng.ID, ports.AcquireRequest{}, sca.ScanOptions{Mode: sca.ScanModeLicenses})
			if err != nil {
				t.Fatal(err)
			}
			startSBOMs, startGenerations := inventory()
			if _, err := svc.StartScanWithOptions(tenantCtx, "operator", eng.ID, ports.AcquireRequest{}, sca.ScanOptions{Mode: sca.ScanModeLicenses}); !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("duplicate start = %v, want conflict", err)
			}
			if sboms, generations := inventory(); sboms != startSBOMs || generations != startGenerations {
				t.Fatalf("rejected duplicate changed inventory from %d/%d to %d/%d", startSBOMs, startGenerations, sboms, generations)
			}

			stopCtx, stop := context.WithTimeout(tenantCtx, 30*time.Second)
			defer stop()
			var deliveries int
			var deliveryErrs []error
			var reviewed finding.Finding
			handler := worker.HandlerFunc(func(ctx context.Context, queued ports.QueuedJob) error {
				runCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				interrupter.mu.Lock()
				deliveries++
				first := deliveries == 1
				if first {
					interrupter.cancel = cancel
				}
				interrupter.mu.Unlock()
				err := svc.RunScanJob(runCtx, queued.Payload)
				if first && !tc.beforeSeal {
					// An administrator can review the published row before redelivery.
					row, reviewErr := findings.GetByEngagementAndDedupKey(tenantCtx, eng.ID, "license:MIT")
					if reviewErr == nil {
						row, reviewErr = findings.SetAssignee(tenantCtx, eng.ID, row.ID, "administrator", row.Version)
					}
					if reviewErr == nil {
						reviewed, reviewErr = findings.UpdateStatus(tenantCtx, eng.ID, row.ID, finding.StatusConfirmed, row.Version)
					}
					if reviewErr != nil {
						t.Errorf("review published license before replay: %v", reviewErr)
					}
					if tc.changedComponent {
						policy.component = "replacement@4.5.6"
					}
				}
				interrupter.mu.Lock()
				deliveryErrs = append(deliveryErrs, err)
				interrupter.mu.Unlock()
				if current, getErr := jobs.GetJob(tenantCtx, job.ID); getErr == nil && current.Status != ports.ScanRunning {
					stop()
				}
				return err
			})
			w := worker.New(queue, map[string]worker.Handler{sca.ScanJobKind: handler}, worker.Config{DrainTimeout: time.Second, Backoff: 10 * time.Millisecond, Poll: 10 * time.Millisecond, MaxAttempts: 5}, nil)
			if err := w.Run(stopCtx); !errors.Is(err, context.Canceled) {
				t.Fatalf("worker exit = %v after deliveries %v", err, deliveryErrs)
			}

			done, err := jobs.GetJob(tenantCtx, job.ID)
			if err != nil {
				t.Fatal(err)
			}
			wantEvent := notification.EventScanCompleted
			if tc.changedComponent {
				wantEvent = notification.EventScanFailed
				if done.Status != ports.ScanFailed || done.FinishedAt == nil || !strings.Contains(done.Error, "start a new license scan") {
					t.Errorf("changed replay = %s (%q), want terminal refusal", done.Status, done.Error)
				}
			} else if done.Status != ports.ScanSucceeded || done.FinishedAt == nil || done.EngineCoverage.Status != scanrun.CoveragePartial {
				t.Fatalf("job = %s (%q) coverage=%+v after deliveries %v", done.Status, done.Error, done.EngineCoverage, deliveryErrs)
			}
			if deliveries != 2 || deliveryErrs[0] == nil || !errors.Is(deliveryErrs[0], ports.ErrRetryable) || deliveryErrs[1] != nil {
				t.Fatalf("deliveries = %d with %v, want one interrupted and one completed", deliveries, deliveryErrs)
			}
			rows, err := findings.ListByEngagement(tenantCtx, eng.ID)
			if err != nil || len(rows) != 1 || rows[0].DedupKey != "license:MIT" {
				t.Fatalf("license rows = %d, want one license:MIT (%v)", len(rows), err)
			}
			row := rows[0]
			if row.Description != "Policy-denied license used by: sample@1.2.3" {
				t.Errorf("published license description changed to %q", row.Description)
			}
			if !tc.beforeSeal && (row.ID != reviewed.ID || row.Status != finding.StatusConfirmed || row.Assignee != "administrator" || row.Version != reviewed.Version) {
				t.Errorf("replayed license = %s %s %q v%d, want %s confirmed administrator v%d", row.ID, row.Status, row.Assignee, row.Version, reviewed.ID, reviewed.Version)
			}
			sealed, err := runs.ListScanRuns(tenantCtx, tenantID, eng.ID)
			if err != nil || len(sealed) != 1 || sealed[0].ID != job.ID || !sealed[0].IsSealed() || sealed[0].TerminalStatus != scanrun.StatusPartial {
				t.Fatalf("native runs = %+v, err=%v", sealed, err)
			}
			if hash, hashErr := scanrun.ComputeRunManifestHash(sealed[0].Lanes); hashErr != nil || hash != sealed[0].ManifestHash {
				t.Fatalf("sealed manifest hash = %s, recomputed %s (%v)", sealed[0].ManifestHash, hash, hashErr)
			}
			if got := scanLinks(); got != baseline+1 {
				t.Fatalf("scan evidence links = %d, want %d", got, baseline+1)
			}
			if sboms, generations := inventory(); sboms != startSBOMs+1 || generations != startGenerations {
				t.Fatalf("sboms = %d, admitted generations = %d; want %d and %d (one snapshot, no new admission)", sboms, generations, startSBOMs+1, startGenerations)
			}
			var sources, ready, bound int
			if err := WithTenant(ctx, pool, tenantID.String(), func(q pgx.Tx) error {
				return q.QueryRow(ctx, `SELECT count(*), count(r.source_id), count(*) FILTER (WHERE s.id=$3 AND s.created_at=$4)
					FROM ownership_sources s LEFT JOIN ownership_source_readiness r
					ON (r.tenant_id,r.engagement_id,r.source_id)=(s.tenant_id,s.engagement_id,s.id)
					WHERE s.tenant_id=$1 AND s.engagement_id=$2`, tenantID, eng.ID, job.ID, job.StartedAt).Scan(&sources, &ready, &bound)
			}); err != nil {
				t.Fatal(err)
			}
			if sources != 1 || ready != 1 || bound != 1 {
				t.Errorf("ownership sources=%d ready=%d bound to job=%d, want one of each", sources, ready, bound)
			}
			var history []string
			if err := WithTenant(ctx, pool, tenantID.String(), func(q pgx.Tx) error {
				if _, err := source.pollCaptured(ctx, q, tenantID, "scan_job", clock.Now(), 10); err != nil {
					return err
				}
				return q.QueryRow(ctx, `SELECT array_agg(event_type) FROM notification_events
					WHERE tenant_id=$1 AND source_kind='scan_job' AND source_id=$2`, tenantID, job.ID).Scan(&history)
			}); err != nil {
				t.Fatal(err)
			}
			if len(history) != 1 || history[0] != string(wantEvent) {
				t.Errorf("scan job events = %v, want only %s", history, wantEvent)
			}
			if interrupter.saves != tc.saves || len(interrupter.projected) != tc.projected {
				t.Fatalf("native saves = %d, projections = %v; want %d and %d", interrupter.saves, interrupter.projected, tc.saves, tc.projected)
			}
			for _, runID := range interrupter.projected {
				if runID.String() != job.ID {
					t.Fatalf("projected run %s, want %s", runID, job.ID)
				}
			}
		})
	}
}
