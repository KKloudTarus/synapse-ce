package detectledger

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// A resumed run is bounded, logs why work is left, and writes no audit entry of its own, because it repeats
// every pass while an engagement stays blocked.
func TestResumeCorrelationIsBoundedAndLogsWhyItStopped(t *testing.T) {
	cases := []struct {
		name  string
		step  func(call int) (CorrelationProgress, error)
		calls int
		want  []string // empty: nothing is logged
	}{
		{name: "the backlog drains", calls: 40, step: func(call int) (CorrelationProgress, error) {
			if call == 40 {
				return CorrelationProgress{}, nil
			}
			return CorrelationProgress{Phase: "consume", HasMore: true}, nil
		}},
		{name: "a completed snapshot with more detections goes on", calls: 2, step: func(call int) (CorrelationProgress, error) {
			return CorrelationProgress{HasMore: call == 1}, nil
		}},
		{name: "the backlog is larger than one run", calls: correlationResumeBudget, step: func(int) (CorrelationProgress, error) {
			return CorrelationProgress{Phase: "source", HasMore: true}, nil
		}, want: []string{"reason=iteration_budget_exhausted", "budget=128", "phase=source"}},
		{name: "a step conflicts", calls: 1, step: func(int) (CorrelationProgress, error) {
			return CorrelationProgress{}, fmt.Errorf("%w: missing causal endpoint timeline event", shared.ErrConflict)
		}, want: []string{"reason=step_conflict", "missing causal endpoint timeline event"}},
		{name: "a step fails", calls: 1, step: func(int) (CorrelationProgress, error) {
			return CorrelationProgress{}, errors.New("incident store down")
		}, want: []string{"reason=step_failed", "incident store down"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 0)
			var logs bytes.Buffer
			h.svc.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
			calls := 0
			h.svc.SetCorrelator(func(context.Context, string, shared.ID) (CorrelationProgress, error) {
				calls++
				return tc.step(calls)
			})
			h.svc.ResumeCorrelation(tctx(), "eng-1")
			h.svc.WaitCorrelation()
			if calls != tc.calls {
				t.Fatalf("steps = %d, want %d", calls, tc.calls)
			}
			if len(h.audit.actions) != 0 {
				t.Fatalf("a resumed run audited %v", h.audit.actions)
			}
			if len(tc.want) == 0 && logs.Len() != 0 {
				t.Fatalf("a finished run logged:\n%s", logs.String())
			}
			for _, want := range tc.want {
				if !strings.Contains(logs.String(), want) || !strings.Contains(logs.String(), "detection correlation is behind") {
					t.Fatalf("log misses %q:\n%s", want, logs.String())
				}
			}
		})
	}
}

// When the owner of the pass stops, a resumed run ends after its current step. That step is not
// interrupted, because it commits first and scores and audits after.
func TestResumeCorrelationStopsBetweenSteps(t *testing.T) {
	h := newHarness(t, 0)
	var logs bytes.Buffer
	h.svc.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	ctx, stop := context.WithCancel(tctx())
	calls := 0
	h.svc.SetCorrelator(func(stepCtx context.Context, _ string, _ shared.ID) (CorrelationProgress, error) {
		calls++
		stop()
		return CorrelationProgress{Phase: "consume", HasMore: true}, stepCtx.Err()
	})
	h.svc.ResumeCorrelation(ctx, "eng-1")
	h.svc.WaitCorrelation()
	if calls != 1 || logs.Len() != 0 {
		t.Fatalf("steps = %d, log %q; want one uninterrupted step and no warning", calls, logs.String())
	}
}

// A resume that finds a run of the engagement active leaves it alone: it asks for no rerun, and a rerun a
// batch already asked for keeps its actor and its audit entry. A batch during a resumed run still gets one.
func TestResumeCorrelationLeavesAnActiveRunAlone(t *testing.T) {
	ingest := func(h *harness) { h.svc.scheduleCorrelation(tctx(), "agent-1", "eng-1", 1) }
	largeBatch := func(h *harness) { h.svc.scheduleCorrelation(tctx(), "agent-1", "eng-1", 7) }
	resume := func(h *harness) { h.svc.ResumeCorrelation(tctx(), "eng-1") }
	cases := []struct {
		name   string
		start  func(*harness)
		during []func(*harness)
		actors []string
		audits []string
		sealed string // of the audit entry: the batch that the audited run was for
	}{
		{name: "a pending batch rerun is kept", start: ingest, during: []func(*harness){ingest, resume},
			actors: []string{"agent-1", "agent-1"}, audits: []string{"detection.correlate_on_ingest_failed"}, sealed: "1"},
		{name: "no extra run", start: ingest, during: []func(*harness){resume}, actors: []string{"agent-1"}},
		{name: "a batch during a resumed run", start: resume, during: []func(*harness){largeBatch},
			actors: []string{correlationResumeActor, "agent-1"}, audits: []string{"detection.correlate_on_ingest_failed"}, sealed: "7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 0)
			entered, release := make(chan struct{}), make(chan struct{})
			var actors []string
			h.svc.SetCorrelator(func(_ context.Context, actor string, _ shared.ID) (CorrelationProgress, error) {
				actors = append(actors, actor)
				if len(actors) == 1 {
					close(entered)
					<-release
					return CorrelationProgress{}, nil
				}
				return CorrelationProgress{}, errors.New("incident store down") // a batch run audits this
			})
			tc.start(h)
			<-entered
			for _, request := range tc.during {
				request(h)
			}
			close(release)
			h.svc.WaitCorrelation()
			if !reflect.DeepEqual(actors, tc.actors) {
				t.Fatalf("steps ran as %v, want %v", actors, tc.actors)
			}
			if !slices.Equal(h.audit.actions, tc.audits) {
				t.Fatalf("audited %v, want %v", h.audit.actions, tc.audits)
			}
			if got := h.audit.last["detection.correlate_on_ingest_failed"].Metadata["sealed"]; got != tc.sealed {
				t.Fatalf("audited sealed = %q, want %q", got, tc.sealed)
			}
		})
	}
}

// Every pass resumes the waiting engagements of each tenant under that tenant. A tenant whose discovery
// fails holds back neither its own repairs nor the other tenants, and the context a run gets outlives the
// visit and ends with the owner of the pass.
func TestReconciliationRunnerResumesTheCorrelationBacklogOfEachTenant(t *testing.T) {
	reconciler := &pendingDetectionReconcilerStub{}
	var logs bytes.Buffer
	runner, err := NewReconciliationRunner(detectionTenantStoreStub{tenants: []shared.ID{"a", "b", "c"}}, reconciler, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var resumed []string
	var runs []context.Context
	runner.SetCorrelationResume(func(ctx context.Context) ([]shared.ID, error) {
		tenant, _ := shared.TenantFrom(ctx)
		if tenant == "b" {
			return nil, errors.New("discovery failed")
		}
		return []shared.ID{"eng-1-" + tenant, "eng-2-" + tenant}, nil
	}, func(ctx context.Context, engagementID shared.ID) {
		tenant, _ := shared.TenantFrom(ctx)
		resumed = append(resumed, tenant.String()+"/"+engagementID.String())
		runs = append(runs, ctx)
	})
	owner, stop := context.WithCancel(t.Context())
	if err = runner.RunOnce(owner); err != nil {
		t.Fatal(err)
	}
	if want := []string{"a/eng-1-a", "a/eng-2-a", "c/eng-1-c", "c/eng-2-c"}; !reflect.DeepEqual(resumed, want) {
		t.Fatalf("resumed %v, want %v", resumed, want)
	}
	if want := []shared.ID{"a", "b", "c"}; !reflect.DeepEqual(reconciler.calls, want) {
		t.Fatalf("repaired tenants %v, want %v", reconciler.calls, want)
	}
	for _, want := range []string{"level=ERROR", "correlation backlog discovery failed", "tenant=b", "discovery failed"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log misses %q:\n%s", want, logs.String())
		}
	}
	for _, run := range runs {
		if run.Err() != nil {
			t.Fatalf("a run's context ended with the visit: %v", run.Err())
		}
	}
	stop()
	for _, run := range runs {
		if run.Err() == nil {
			t.Fatal("a run's context outlives the owner of the pass")
		}
	}
}
