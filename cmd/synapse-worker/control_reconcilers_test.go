package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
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

// Each reconciliation loop the control worker did not compose produces one warning naming its switch, and
// response reconciliation without live execution produces one naming SYNAPSE_RESPONSE_EXECUTION_ENABLED.
func TestReconcilerGapsNameEachMissingLoop(t *testing.T) {
	task := func(context.Context) {}
	for _, tc := range []struct {
		name  string
		moved apiSingletons
		live  bool
		want  []string
	}{
		{"both composed, live response", apiSingletons{promotionReconcile: task, detectionReconcile: task}, true, nil},
		{"both composed, simulated response", apiSingletons{promotionReconcile: task, detectionReconcile: task}, false, []string{"SYNAPSE_RESPONSE_EXECUTION_ENABLED"}},
		{"promotion missing", apiSingletons{detectionReconcile: task}, true, []string{"SYNAPSE_JUDGMENTS_ENABLED"}},
		{"detection missing", apiSingletons{promotionReconcile: task}, true, []string{"SYNAPSE_FLEET_DETECTION_INGEST_ENABLED"}},
		{"all missing", apiSingletons{}, false, []string{"SYNAPSE_JUDGMENTS_ENABLED", "SYNAPSE_FLEET_DETECTION_INGEST_ENABLED", "SYNAPSE_RESPONSE_EXECUTION_ENABLED"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gaps := reconcilerGaps(tc.moved, tc.live)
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

// With live response execution on, the control worker fails startup without the response command signing
// key or the work-order signer key, before it opens a store, as the API does.
func TestResponseReconcileTaskRefusesLiveExecutionWithoutItsKeys(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	key := writeResponseSigningKey(t)
	for _, tc := range []struct {
		name, keyFile, fleetKey, want string
	}{
		{name: "no command key", fleetKey: "0123456789abcdef0123456789abcdef", want: "SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE"},
		{name: "unreadable command key", keyFile: filepath.Join(t.TempDir(), "missing.json"), fleetKey: "0123456789abcdef0123456789abcdef", want: "SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE"},
		{name: "short work-order key", keyFile: key, fleetKey: "short", want: "SYNAPSE_FLEET_SIGNER_KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Config{ResponseExecutionEnabled: true, ResponseCommandSigningKeyFile: tc.keyFile, FleetSignerKey: tc.fleetKey}
			task, err := responseReconcileTask(cfg, nil, nil, nil, "", nil, idgen.SystemClock{}, idgen.RandomID{}, log)
			if err == nil || task != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("task=%v err=%v, want an error naming %s", task != nil, err, tc.want)
			}
		})
	}
}
