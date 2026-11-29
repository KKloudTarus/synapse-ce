package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

type recordingRepairRunner struct {
	calls   []string
	onceErr error
}

func (r *recordingRepairRunner) RunOnce(context.Context) error {
	r.calls = append(r.calls, "once")
	return r.onceErr
}

func (r *recordingRepairRunner) RunPeriodic(_ context.Context, interval time.Duration) {
	r.calls = append(r.calls, "periodic:"+interval.String())
}

// A new leader repairs at once, then enters the periodic loop, even when the first pass fails.
func TestLeaderRepairLoopRunsAPassBeforeThePeriodicLoop(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		name    string
		onceErr error
	}{
		{"first pass succeeds", nil},
		{"first pass fails", errors.New("database unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &recordingRepairRunner{onceErr: tc.onceErr}
			leaderRepairLoop("test", runner, time.Minute, log)(context.Background())
			if want := []string{"once", "periodic:1m0s"}; !reflect.DeepEqual(runner.calls, want) {
				t.Fatalf("calls = %v, want %v", runner.calls, want)
			}
		})
	}
}

// Each reconciliation loop the control worker did not compose produces one warning naming its switch.
func TestReconcilerGapsNameEachMissingLoop(t *testing.T) {
	task := func(context.Context) {}
	for _, tc := range []struct {
		name  string
		moved apiSingletons
		want  []string
	}{
		{"both composed", apiSingletons{promotionReconcile: task, detectionReconcile: task}, nil},
		{"promotion missing", apiSingletons{detectionReconcile: task}, []string{"SYNAPSE_JUDGMENTS_ENABLED"}},
		{"detection missing", apiSingletons{promotionReconcile: task}, []string{"SYNAPSE_FLEET_DETECTION_INGEST_ENABLED"}},
		{"both missing", apiSingletons{}, []string{"SYNAPSE_JUDGMENTS_ENABLED", "SYNAPSE_FLEET_DETECTION_INGEST_ENABLED"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gaps := reconcilerGaps(tc.moved)
			if len(gaps) != len(tc.want) {
				t.Fatalf("gaps = %q, want %d naming %v", gaps, len(tc.want), tc.want)
			}
			for i, want := range tc.want {
				if !strings.Contains(gaps[i], want) {
					t.Fatalf("gap %d = %q, want it to name %s", i, gaps[i], want)
				}
			}
		})
	}
}
