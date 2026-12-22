package detectioncompose

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	correlationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
	incidentuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type audit struct{}

func (audit) Record(context.Context, ports.AuditEntry) error                 { return nil }
func (audit) RecordOnce(context.Context, ports.AuditEntry) error             { return nil }
func (audit) RecordFirstObservation(context.Context, ports.AuditEntry) error { return nil }

type telemetry struct{}

func (telemetry) ResolveTelemetryReferences(context.Context, shared.ID, shared.ID, string, []fleetagent.TelemetryReference) (ports.TelemetryReferenceStatus, error) {
	return ports.TelemetryReferencesMissing, nil
}

type tenants []shared.ID

func (t tenants) ListTenantIDs(context.Context) ([]shared.ID, error) { return t, nil }

// acknowledgedProvenance reports one pending detection whose history is already acknowledged, so a
// reconciliation pass completes it without needing signed agent input.
type acknowledgedProvenance struct {
	ports.DetectionProvenanceStore
	current detectionprovenance.Current
}

func (p acknowledgedProvenance) ListPending(context.Context, ports.PendingCursor, int) ([]detectionprovenance.Current, error) {
	return []detectionprovenance.Current{p.current}, nil
}

func (p acknowledgedProvenance) ListTransitions(context.Context, shared.ID, shared.ID) ([]detectionprovenance.Transition, error) {
	return []detectionprovenance.Transition{
		{Kind: detectionprovenance.Received, Status: detectionprovenance.StatusPending},
		{Kind: detectionprovenance.Acknowledged, Status: detectionprovenance.StatusComplete, EvidenceID: "ev1"},
	}, nil
}

type correlator struct {
	mu          sync.Mutex
	engagements []shared.ID
	skipped     []shared.ID
}

func (c *correlator) CorrelateEngagement(_ context.Context, _ string, engagementID shared.ID) (correlationuc.Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.engagements = append(c.engagements, engagementID)
	return correlationuc.Result{TimelineSkipped: c.skipped}, nil
}

func (c *correlator) UnfinishedEngagements(context.Context) ([]shared.ID, error) { return nil, nil }

func ledgerDeps(t *testing.T) LedgerDeps {
	t.Helper()
	evidence, err := evidenceuc.NewService(memory.NewEvidenceStore(), blob.NewMemory(), audit{}, idgen.SystemClock{}, idgen.RandomID{})
	if err != nil {
		t.Fatal(err)
	}
	return LedgerDeps{
		Records: memory.NewDetectionRecordStore(),
		Provenance: acknowledgedProvenance{current: detectionprovenance.Current{
			TenantID: "t1", EngagementID: "e1", DetectionID: "d1", Status: detectionprovenance.StatusPending,
		}},
		Telemetry: telemetry{}, Evidence: evidence, Keys: memory.NewAgentSigningKeyStore(),
		LegalHolds: memory.NewLegalHoldStore(), Tenants: tenants{"t1"}, Engagements: memory.NewEngagementRepository(),
		Audit: audit{}, Clock: idgen.SystemClock{}, IDs: idgen.RandomID{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// TestNewLedgerRefusesAMissingDependency: each required dependency is checked at composition.
func TestNewLedgerRefusesAMissingDependency(t *testing.T) {
	cases := map[string]func(*LedgerDeps){
		"records":     func(d *LedgerDeps) { d.Records = nil },
		"provenance":  func(d *LedgerDeps) { d.Provenance = nil },
		"telemetry":   func(d *LedgerDeps) { d.Telemetry = nil },
		"evidence":    func(d *LedgerDeps) { d.Evidence = nil },
		"keys":        func(d *LedgerDeps) { d.Keys = nil },
		"legal holds": func(d *LedgerDeps) { d.LegalHolds = nil },
		"tenants":     func(d *LedgerDeps) { d.Tenants = nil },
		"engagements": func(d *LedgerDeps) { d.Engagements = nil },
		"audit":       func(d *LedgerDeps) { d.Audit = nil },
		"clock":       func(d *LedgerDeps) { d.Clock = nil },
		"ids":         func(d *LedgerDeps) { d.IDs = nil },
		"log":         func(d *LedgerDeps) { d.Log = nil },
	}
	for name, drop := range cases {
		t.Run(name, func(t *testing.T) {
			d := ledgerDeps(t)
			drop(&d)
			if _, err := NewLedger(d); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("NewLedger without %s = %v, want ErrValidation", name, err)
			}
		})
	}
}

// TestLedgerRunnerCorrelatesARepairedDetection: a detection the reconciliation runner completes is
// folded into incidents by the attached correlator, in the worker as in the API.
func TestLedgerRunnerCorrelatesARepairedDetection(t *testing.T) {
	cases := []struct {
		name string
		corr *correlator
		want int
	}{
		{name: "with correlation", corr: &correlator{}, want: 1},
		{name: "without correlation", corr: nil, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := ledgerDeps(t)
			if tc.corr != nil {
				d.Correlator = tc.corr
			}
			ledger, err := NewLedger(d)
			if err != nil {
				t.Fatal(err)
			}
			if err := ledger.Runner.RunOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			ledger.Service.WaitCorrelation()
			if tc.corr == nil {
				return
			}
			tc.corr.mu.Lock()
			defer tc.corr.mu.Unlock()
			if len(tc.corr.engagements) != tc.want || tc.corr.engagements[0] != "e1" {
				t.Fatalf("correlated engagements = %v, want [e1]", tc.corr.engagements)
			}
		})
	}
}

// TestLedgerHonoursALegalHold: the composed ledger consults the legal hold before an erasure, so a held
// engagement's detections cannot be purged.
func TestLedgerHonoursALegalHold(t *testing.T) {
	ledger, err := NewLedger(ledgerDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(context.Background(), "t1")
	if _, err := ledger.LegalHolds.Place(ctx, "human:dpo", "e1", "litigation"); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Service.Purge(ctx, "e1", "human:dpo", "erasure request"); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("purge under a legal hold = %v, want ErrForbidden", err)
	}
}

type transactions struct{ runs int }

func (t *transactions) Run(ctx context.Context, _ shared.ID, fn func(context.Context) error) error {
	t.runs++
	return fn(ctx)
}

// TestNewCorrelatorAttachesTheTransactions: each consume page commits through the transaction runner when
// the API or the worker passes one, and correlation still creates the incident without it.
func TestNewCorrelatorAttachesTheTransactions(t *testing.T) {
	cases := []struct {
		name     string
		optional bool
	}{
		{name: "with transactions", optional: true},
		{name: "without them"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := shared.WithTenant(context.Background(), "t1")
			records := memory.NewDetectionRecordStore()
			observed := time.Now().UTC().Add(-time.Hour)
			rule, ok := detection.Lookup("det.process_enumeration")
			if !ok {
				t.Fatal("missing detection rule fixture")
			}
			detected, err := detection.NewDetection(rule, "host-1", "agent-1", []detection.Event{{Class: detection.ClassProcess, At: observed, Host: "host-1", Process: &detection.ProcessEvent{PID: 1, Comm: "ps", Path: "/usr/bin/ps"}}}, observed)
			if err != nil {
				t.Fatal(err)
			}
			if err := records.AppendDetection(ctx, detection.Record{
				ID: "d1", TenantID: "t1", EngagementID: "e1", AssetID: "asset-1", AgentID: "agent-1", EvidenceID: "ev1", RecordedAt: observed, Detection: detected,
			}); err != nil {
				t.Fatal(err)
			}
			incidents, err := incidentuc.NewService(memory.NewIncidentEventStore())
			if err != nil {
				t.Fatal(err)
			}
			tx := &transactions{}
			d := CorrelatorDeps{
				Detections: records, Provenance: memory.NewDetectionProvenanceStore(), Timeline: memory.NewEndpointTimelineStore(),
				State: memory.NewCorrelationStateStore(), Incidents: incidents, Audit: audit{}, Clock: idgen.SystemClock{},
			}
			if tc.optional {
				d.Transactions = tx
			}
			cfg := config.Config{FleetCorrelationWindow: time.Hour, FleetCorrelationAllowedLateness: time.Minute, FleetCorrelationMaxPerIncident: 50}
			corr, err := NewCorrelator(cfg, d)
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
			if created == 0 {
				t.Fatal("correlation created no incident from the seeded detection")
			}
			if !tc.optional {
				return
			}
			if tx.runs == 0 {
				t.Fatal("correlation never committed through the transaction runner")
			}
		})
	}
}

// TestLedgerChecksTheBatchEngagementTenant: the composed ledger admits a batch into an engagement of the
// agent's tenant and refuses one naming another tenant's engagement before it writes provenance (#1825).
func TestLedgerChecksTheBatchEngagementTenant(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "t1")
	engagements := memory.NewEngagementRepository()
	for id, tenant := range map[shared.ID]shared.ID{"e-own": "t1", "e-other": "t2"} {
		if err := engagements.Create(context.Background(), &engagement.Engagement{ID: id, TenantID: tenant, Name: id.String(), Client: "c", Status: engagement.StatusActive}); err != nil {
			t.Fatal(err)
		}
	}
	keys, provenance := memory.NewAgentSigningKeyStore(), memory.NewDetectionProvenanceStore()
	d := ledgerDeps(t)
	d.Engagements, d.Keys, d.Provenance = engagements, keys, provenance
	ledger, err := NewLedger(d)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	key, err := fleetagent.NewSigningKey("agent-1", fleetagent.PurposeDetectionBatch, pub, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Register(ctx, key); err != nil {
		t.Fatal(err)
	}
	rule, ok := detection.Lookup("det.process_enumeration")
	if !ok {
		t.Fatal("missing detection rule fixture")
	}
	observed := now.Add(-time.Minute)
	detected, err := detection.NewDetection(rule, "host-1", "agent-1", []detection.Event{{Class: detection.ClassProcess, At: observed, Host: "host-1", Process: &detection.ProcessEvent{PID: 1, Comm: "ps", Path: "/usr/bin/ps"}}}, observed)
	if err != nil {
		t.Fatal(err)
	}
	ingest := func(engagementID shared.ID, sequence uint64) error {
		item := fleetagent.DetectionBatchItemV2{
			ID: "d1", Detection: detected, AssetID: "asset-1",
			TelemetryRefs:         []fleetagent.TelemetryReference{{StreamID: "s1", Epoch: 1, Sequence: sequence, EventID: "ev-1", Digest: strings.Repeat("a", 64)}},
			Rulepack:              fleetagent.RulepackReference{ID: "builtin", Version: 1, Digest: strings.Repeat("b", 64)},
			RedactionPolicyDigest: strings.Repeat("c", 64),
		}
		ref, err := item.Reference()
		if err != nil {
			t.Fatal(err)
		}
		batch := fleetagent.AgentBatchV2{Context: "synapse-agent-detection-batch:v2", Version: 2, AgentID: "agent-1", EngagementID: engagementID,
			Sequence: sequence, KeyID: key.KeyID, Detections: []fleetagent.DetectionRefV2{ref}}
		batch.Signature = fleetagent.SignBatchV2(priv, batch)
		_, err = ledger.Service.IngestV2(ctx, "agent-1", batch, []fleetagent.DetectionBatchItemV2{item})
		return err
	}
	if err := ingest("e-own", 1); err != nil {
		t.Fatalf("own engagement: %v", err)
	}
	if err := ingest("e-other", 2); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("another tenant's engagement = %v, want ErrForbidden", err)
	}
	if rows, err := provenance.ListCurrent(ctx, "e-other"); err != nil || len(rows) != 0 {
		t.Fatalf("provenance under another tenant's engagement: %d rows, err %v", len(rows), err)
	}
}

// TestRunnerFinishesACorrelationLeftOpen: after a restart, the runner's first pass finishes a snapshot that
// was left open under other limits, and the detections recorded after it. No batch or request is needed.
func TestRunnerFinishesACorrelationLeftOpen(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "t1")
	records, state := memory.NewDetectionRecordStore(), memory.NewCorrelationStateStore()
	base := time.Now().UTC().Add(-time.Hour)
	ids := make([]shared.ID, 5)
	for i := range ids {
		ids[i] = shared.ID(fmt.Sprintf("left-%d", i))
		at := base.Add(time.Duration(i) * time.Second)
		if err := records.AppendDetection(ctx, detection.Record{ID: ids[i], TenantID: "t1", EngagementID: "e2", AssetID: "a1", AgentID: "agent", EvidenceID: "ev", BatchSeq: 1, RecordedAt: at,
			Detection: detection.Detection{RuleID: "r1", RuleVersion: 1, Class: detection.ClassProcess, Severity: shared.SeverityHigh, HostID: "h1", AgentID: "agent", Observed: at,
				Evidence: []detection.Event{{Class: detection.ClassProcess, At: at, Process: &detection.ProcessEvent{PID: 1, Comm: "ps"}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := state.BeginCorrelationSnapshot(ctx, "e2", 0, correlation.SourcePosition{RecordedAt: base.Add(time.Second), ID: ids[1]}, base.Add(time.Second), "earlier-limits"); err != nil {
		t.Fatal(err)
	}
	incidents, err := incidentuc.NewService(memory.NewIncidentEventStore())
	if err != nil {
		t.Fatal(err)
	}
	corr, err := NewCorrelator(config.Config{FleetCorrelationWindow: time.Hour, FleetCorrelationMaxPerIncident: 50, FleetCorrelationPageSize: 1}, CorrelatorDeps{
		Detections: records, Provenance: memory.NewDetectionProvenanceStore(), Timeline: memory.NewEndpointTimelineStore(),
		State: state, Incidents: incidents, Audit: audit{}, Clock: idgen.SystemClock{},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := ledgerDeps(t)
	d.Provenance, d.Correlator = memory.NewDetectionProvenanceStore(), corr
	ledger, err := NewLedger(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Runner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	ledger.Service.WaitCorrelation()
	got, err := state.LoadCorrelationState(ctx, "e2", ids, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.KnownSignalIDs) != len(ids) || got.Checkpoint.Phase != "" {
		t.Fatalf("assigned %d of %d detections, phase %q", len(got.KnownSignalIDs), len(ids), got.Checkpoint.Phase)
	}
}

// TestLedgerLogsDetectionsCorrelatedWithoutTheirTimeline: the skipped detections reach the ledger's log.
func TestLedgerLogsDetectionsCorrelatedWithoutTheirTimeline(t *testing.T) {
	var logs bytes.Buffer
	d := ledgerDeps(t)
	d.Correlator, d.Log = &correlator{skipped: []shared.ID{"d-large"}}, slog.New(slog.NewTextHandler(&logs, nil))
	ledger, err := NewLedger(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Runner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	ledger.Service.WaitCorrelation()
	if !strings.Contains(logs.String(), "without timeline references") || !strings.Contains(logs.String(), "d-large") {
		t.Fatalf("log = %q, want the skipped detection", logs.String())
	}
}
