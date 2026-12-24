package detectledger

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// correlateBatchLogs seals one batch with the given correlator and returns what the background
// correlation run wrote to the service log.
func correlateBatchLogs(t *testing.T, correlate CorrelateFunc) string {
	t.Helper()
	h := newHarness(t, 0)
	var logs bytes.Buffer
	h.svc.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	h.svc.SetCorrelator(correlate)
	items := []IngestItem{{ID: "d1", AssetID: "asset-1", Detection: mkDetection(t, "ps")}}
	batch := h.signedBatch(t, 1, items)
	if _, err := h.svc.Ingest(tctx(), batch.AgentID, batch, items); err != nil {
		t.Fatal(err)
	}
	h.svc.WaitCorrelation()
	return logs.String()
}

// A background correlation run that stops while detections still wait says so in the service log, with
// the engagement and the reason, so an operator does not need the audit log to see it.
func TestBackgroundCorrelationLogsWhyItIsBehind(t *testing.T) {
	cases := []struct {
		name      string
		correlate CorrelateFunc
		want      []string
		absent    []string
	}{
		{
			name: "a step fails",
			correlate: func(context.Context, string, shared.ID) (CorrelationProgress, error) {
				return CorrelationProgress{}, errors.New("incident store down")
			},
			want: []string{"reason=step_failed", "incident store down"},
		},
		{
			name: "the step budget runs out",
			correlate: func(context.Context, string, shared.ID) (CorrelationProgress, error) {
				return CorrelationProgress{Phase: "consume", HasMore: true}, nil
			},
			want:   []string{"reason=iteration_budget_exhausted", "phase=consume"},
			absent: []string{"last_error"},
		},
		{
			name: "every step conflicts",
			correlate: func(context.Context, string, shared.ID) (CorrelationProgress, error) {
				return CorrelationProgress{}, fmt.Errorf("%w: correlation policy changed during snapshot", shared.ErrConflict)
			},
			want: []string{"reason=iteration_budget_exhausted", "correlation policy changed during snapshot"},
		},
		{
			name: "a conflict clears before the budget runs out",
			correlate: func() CorrelateFunc {
				calls := 0
				return func(context.Context, string, shared.ID) (CorrelationProgress, error) {
					calls++
					if calls == 1 {
						return CorrelationProgress{}, fmt.Errorf("%w: state update", shared.ErrConflict)
					}
					return CorrelationProgress{Phase: "source", HasMore: true}, nil
				}
			}(),
			want:   []string{"reason=iteration_budget_exhausted", "phase=source"},
			absent: []string{"last_error"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := correlateBatchLogs(t, tc.correlate)
			for _, want := range append([]string{"level=WARN", "detection correlation is behind", "engagement=eng-1", "tenant=t1"}, tc.want...) {
				if !strings.Contains(logs, want) {
					t.Fatalf("log misses %q:\n%s", want, logs)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(logs, absent) {
					t.Fatalf("log has %q:\n%s", absent, logs)
				}
			}
		})
	}
}

// A run that finishes its work does not report correlation as behind.
func TestBackgroundCorrelationThatFinishesDoesNotLogBehind(t *testing.T) {
	logs := correlateBatchLogs(t, func(context.Context, string, shared.ID) (CorrelationProgress, error) {
		return CorrelationProgress{}, nil
	})
	if strings.Contains(logs, "correlation is behind") {
		t.Fatalf("a finished run reported correlation as behind:\n%s", logs)
	}
}
