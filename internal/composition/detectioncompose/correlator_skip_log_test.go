package detectioncompose

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	incidentuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
)

// The composed correlator reports a detection it correlates without its causal timeline on the
// logger the binary passes in, not on the process default.
func TestNewCorrelatorLogsASkippedTimelineOnTheGivenLogger(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "t1")
	observed := time.Now().UTC().Add(-time.Hour)
	rule, ok := detection.Lookup("det.process_enumeration")
	if !ok {
		t.Fatal("missing detection rule fixture")
	}
	detected, err := detection.NewDetection(rule, "host-1", "agent-1", []detection.Event{{Class: detection.ClassProcess, At: observed, Host: "host-1", Process: &detection.ProcessEvent{PID: 1, Comm: "ps", Path: "/usr/bin/ps"}}}, observed)
	if err != nil {
		t.Fatal(err)
	}
	records := memory.NewDetectionRecordStore()
	if err := records.AppendDetection(ctx, detection.Record{ID: "d1", TenantID: "t1", EngagementID: "e1", AssetID: "asset-1", AgentID: "agent-1", EvidenceID: "ev1", RecordedAt: observed, Detection: detected}); err != nil {
		t.Fatal(err)
	}
	refs := []fleetagent.TelemetryReference{
		{StreamID: "stream-1", Epoch: 1, Sequence: 1, EventID: "ev-1", Digest: "digest"},
		{StreamID: "stream-1", Epoch: 1, Sequence: 2, EventID: "ev-2", Digest: "digest"},
		{StreamID: "stream-1", Epoch: 1, Sequence: 3, EventID: "ev-3", Digest: "digest"},
	}
	provenance := memory.NewDetectionProvenanceStore()
	received := detectionprovenance.SealTransition(detectionprovenance.Transition{TenantID: "t1", EngagementID: "e1", DetectionID: "d1", Sequence: 1, Kind: detectionprovenance.Received, Status: detectionprovenance.StatusPending, AgentID: "agent-1", AssetID: "asset-1", OccurredAt: observed, TelemetryRefs: refs}, "")
	if err := provenance.AdmitPending(ctx, detectionprovenance.Current{TenantID: "t1", EngagementID: "e1", DetectionID: "d1", Status: detectionprovenance.StatusPending, PendingInput: []byte("x"), UpdatedAt: observed}, received); err != nil {
		t.Fatal(err)
	}
	incidents, err := incidentuc.NewService(memory.NewIncidentEventStore())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cfg := config.Config{FleetCorrelationWindow: time.Hour, FleetCorrelationAllowedLateness: time.Minute, FleetCorrelationMaxPerIncident: 50,
		FleetCorrelationMaxTimelineRefsPerDetection: 2, FleetCorrelationMaxTimelineRefsPerPage: 10}
	corr, err := NewCorrelator(cfg, CorrelatorDeps{
		Detections: records, Provenance: provenance, Timeline: memory.NewEndpointTimelineStore(),
		State: memory.NewCorrelationStateStore(), Incidents: incidents, Audit: audit{}, Clock: idgen.SystemClock{},
		Log: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	created := 0
	for range 32 {
		res, err := corr.CorrelateEngagement(ctx, "system:test", "e1")
		if err != nil {
			t.Fatal(err)
		}
		created += len(res.Created)
		if res.Phase == "" && !res.HasMore {
			break
		}
	}
	if created != 1 {
		t.Fatalf("the detection over its reference limit made %d incidents, want 1", created)
	}
	for _, want := range []string{"correlation staged a detection without its causal timeline", "detection=d1", "references=3", "limit=2"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("correlator log misses %q:\n%s", want, logs.String())
		}
	}
}
