package responsecompose

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	rdom "github.com/KKloudTarus/synapse-ce/internal/domain/response"
	"github.com/KKloudTarus/synapse-ce/internal/domain/responsesaga"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/workorder"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/responsekey"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/signing"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/platform/worksign"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	incidentuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetwork"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	responseuc "github.com/KKloudTarus/synapse-ce/internal/usecase/response"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

type audit struct {
	mu      sync.Mutex
	entries []ports.AuditEntry
}

func (a *audit) Record(_ context.Context, e ports.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	return nil
}

func (a *audit) RecordOnce(ctx context.Context, e ports.AuditEntry) error { return a.Record(ctx, e) }

func (a *audit) Authorize(context.Context, ports.ExecutionRequest) (time.Time, error) {
	return time.Now().UTC(), nil
}

type fixture struct {
	deps    Deps
	agents  *memory.FleetAgentStore
	work    *fleetwork.Service
	orders  *memory.WorkOrderStore
	bindTo  *memory.TelemetryTransportStore
	signer  ports.ResponseCommandSigner
	tenants *memory.EngagementRepository
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	log := &audit{}
	clock := idgen.SystemClock{}
	engagements := memory.NewEngagementRepository()
	evidence, err := evidenceuc.NewService(memory.NewEvidenceStore(), blob.NewMemory(), log, clock, idgen.RandomID{})
	if err != nil {
		t.Fatal(err)
	}
	evidenceSigner, err := signing.NewEd25519Signer(nil)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := execution.NewGuard(engagements, clock, log)
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := approval.NewService(memory.NewApprovalStore(), log, clock, agent.ModeManual, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := safety.NewGate(guard, approvals, evidence)
	if err != nil {
		t.Fatal(err)
	}
	agents := memory.NewFleetAgentStore()
	transport := memory.NewTelemetryTransportStore()
	orders := memory.NewWorkOrderStore()
	workSigner, err := worksign.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	work, err := fleetwork.NewService(orders, workSigner, log, clock, idgen.RandomID{})
	if err != nil {
		t.Fatal(err)
	}
	work.SetExecutionAuthorizer(log)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	commandSigner, err := responsekey.NewSigner(private, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	responses := memory.NewResponseStore()
	return fixture{
		deps: Deps{
			Gate: gate, Store: responses, Verifications: memory.NewResponseVerificationStore(), Timeline: memory.NewEndpointTimelineStore(),
			Coverage: memory.NewCoverageWindowStore(), Evidence: evidence, EvidencePublicKey: evidenceSigner.PublicKey(),
			SigningKeys: memory.NewAgentSigningKeyStore(), Approvals: approvals, Audit: log, Clock: clock, VerificationTimeout: time.Minute,
			HaltWriter: responses,
			Fleet:      Fleet{Agents: agents, Bindings: transport, Observers: memory.NewResponseObserverBindingStore(), AgentStaleAfter: time.Minute},
		},
		agents: agents, work: work, orders: orders, bindTo: transport, signer: commandSigner, tenants: engagements,
	}
}

// enrolHaltAgent enrols an active agent advertising the response halt capability on a tenant asset.
func (f fixture) enrolHaltAgent(t *testing.T, ctx context.Context) {
	t.Helper()
	now := time.Now().UTC()
	a, err := fleetagent.NewAgent("agent-1", "tenant-1", "endpoint-1", "linux", "test", "test",
		[]string{workorder.CapabilityResponseProcess, workorder.CapabilityResponseHalt}, "token-hash", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.agents.CreateAgent(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := f.bindTo.BindTelemetryAsset(ctx, ports.TelemetryAssetBinding{TenantID: "tenant-1", AgentID: a.ID, AssetID: "asset-1", UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
}

// TestNewRefusesAMissingDependency: each required dependency is checked, so a binary that forgot one fails
// at startup instead of running a reconciler that skips a step.
func TestNewRefusesAMissingDependency(t *testing.T) {
	cases := map[string]func(*Deps){
		"gate":                 func(d *Deps) { d.Gate = nil },
		"store":                func(d *Deps) { d.Store = nil },
		"verifications":        func(d *Deps) { d.Verifications = nil },
		"timeline":             func(d *Deps) { d.Timeline = nil },
		"coverage":             func(d *Deps) { d.Coverage = nil },
		"evidence":             func(d *Deps) { d.Evidence = nil },
		"evidence key":         func(d *Deps) { d.EvidencePublicKey = " " },
		"signing keys":         func(d *Deps) { d.SigningKeys = nil },
		"approvals":            func(d *Deps) { d.Approvals = nil },
		"audit":                func(d *Deps) { d.Audit = nil },
		"clock":                func(d *Deps) { d.Clock = nil },
		"verification timeout": func(d *Deps) { d.VerificationTimeout = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := newFixture(t).deps
			mutate(&d)
			if _, err := New(d); err == nil {
				t.Fatal("New accepted a missing dependency")
			}
		})
	}
}

// TestNewRefusesLiveExecutionWithoutItsParts: live execution needs the work service, the command signer
// and the observer bindings; without one New fails instead of composing a simulation.
func TestNewRefusesLiveExecutionWithoutItsParts(t *testing.T) {
	f := newFixture(t)
	cases := map[string]func(*Deps){
		"work":      func(d *Deps) { d.Live.Work = nil },
		"signer":    func(d *Deps) { d.Live.Signer = nil },
		"observers": func(d *Deps) { d.Fleet.Observers = nil },
		"bindings":  func(d *Deps) { d.Fleet.Bindings = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := f.deps
			d.Live = &Live{Work: f.work, Signer: f.signer, CommandTTL: time.Minute, PollInterval: time.Millisecond}
			mutate(&d)
			if _, err := New(d); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("err=%v, want ErrValidation", err)
			}
		})
	}
}

// TestHaltReplayFollowsTheExecutor: a reconciled halt reaches an active halt-capable agent as a signed work
// order through the live executor. The simulation acknowledges it with no work order, with or without
// own-attempt reconciliation, as the API's simulation did before #1559.
func TestHaltReplayFollowsTheExecutor(t *testing.T) {
	for _, tc := range []struct {
		name          string
		live, ownOnly bool
		wantOrders    int
	}{
		{name: "live", live: true, wantOrders: 1},
		{name: "simulation"},
		{name: "simulation, own attempts only", ownOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			ctx := shared.WithTenant(context.Background(), "tenant-1")
			f.enrolHaltAgent(t, ctx)
			// An API in simulation commits the halt and its dispatch; the reconciler replays the dispatch.
			api, err := New(f.deps)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := api.HaltResponses(ctx, "tenant-1", "operator@example.com", "test halt"); err != nil {
				t.Fatalf("halt: %v", err)
			}
			d := f.deps
			if tc.ownOnly {
				d.OwnAttemptsLog = slog.New(slog.NewTextHandler(io.Discard, nil))
			}
			if tc.live {
				d.Live = &Live{Work: f.work, Signer: f.signer, CommandTTL: time.Minute, PollInterval: time.Millisecond}
			}
			service, err := New(d)
			if err != nil {
				t.Fatal(err)
			}
			incidents, err := incidentuc.NewService(memory.NewIncidentEventStore())
			if err != nil {
				t.Fatal(err)
			}
			_, runner, err := NewRunner(service, incidents, tenantList{"tenant-1"}, d.Clock, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if err := runner.RunOnce(context.Background()); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			orders, err := f.orders.ListByTenant(ctx, "tenant-1")
			if err != nil {
				t.Fatal(err)
			}
			if len(orders) != tc.wantOrders {
				t.Fatalf("work orders=%d, want %d", len(orders), tc.wantOrders)
			}
		})
	}
}

func TestNewRunnerRefusesAMissingDependency(t *testing.T) {
	f := newFixture(t)
	service, err := New(f.deps)
	if err != nil {
		t.Fatal(err)
	}
	incidents, err := incidentuc.NewService(memory.NewIncidentEventStore())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, _, err := NewRunner(nil, incidents, tenantList{}, f.deps.Clock, log); err == nil {
		t.Fatal("NewRunner accepted a nil service")
	}
	if _, _, err := NewRunner(service, nil, tenantList{}, f.deps.Clock, log); err == nil {
		t.Fatal("NewRunner accepted a nil incident service")
	}
	if _, _, err := NewRunner(service, incidents, nil, f.deps.Clock, log); err == nil {
		t.Fatal("NewRunner accepted a nil tenant lister")
	}
	coordinator, runner, err := NewRunner(service, incidents, tenantList{}, f.deps.Clock, log)
	if err != nil || coordinator == nil || runner == nil {
		t.Fatalf("coordinator=%v runner=%v err=%v", coordinator != nil, runner != nil, err)
	}
}

// TestLiveExecutionAttachesTheObserverDispatcher: with live execution the verifier asks an observer agent
// for a signed post-condition; in simulation nothing is dispatched.
func TestLiveExecutionAttachesTheObserverDispatcher(t *testing.T) {
	for _, live := range []bool{false, true} {
		f := newFixture(t)
		d := f.deps
		if live {
			d.Live = &Live{Work: f.work, Signer: f.signer, CommandTTL: time.Minute, PollInterval: time.Millisecond}
		}
		verifier, err := responseuc.NewTelemetryEffectVerifier(VerifierIdentity, d.Verifications, d.Verifications, d.Timeline, d.Coverage, d.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := newExecutor(d, verifier); err != nil {
			t.Fatal(err)
		}
		ctx := shared.WithTenant(context.Background(), "tenant-1")
		_, err = verifier.Verify(ctx, responseuc.VerificationRequest{TenantID: "tenant-1", AttemptKey: "attempt-1"})
		dispatched := err != nil && strings.Contains(err.Error(), "dispatch response observer")
		if dispatched != live {
			t.Fatalf("live=%v: verify err=%v, want an observer dispatch only when live", live, err)
		}
	}
}

// TestOwnAttemptsLogLimitsReconciliation: with OwnAttemptsLog set, a simulation service leaves an attempt
// the live fleet executor journaled alone. Without it, the same service tries to reconcile the attempt.
func TestOwnAttemptsLogLimitsReconciliation(t *testing.T) {
	for _, ownOnly := range []bool{false, true} {
		f := newFixture(t)
		d := f.deps
		if ownOnly {
			d.OwnAttemptsLog = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		service, err := New(d)
		if err != nil {
			t.Fatal(err)
		}
		ctx := shared.WithTenant(context.Background(), "tenant-1")
		action, err := rdom.NewAction("action-1", rdom.KindStopProcess, "pe_11111111111111111111111111111111")
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		// The response record is absent, so any attempt to act on this attempt reports it.
		attempt := responsesaga.ResponseAttempt{
			ActionID: action.ID, Attempt: 1, IdempotencyKey: "attempt-1", State: responsesaga.StateIssued,
			Target:    responsesaga.TargetFingerprint{Kind: responsesaga.FingerprintProcess, ProcessAssetID: "asset-1", ProcessEntityID: action.Target},
			DecidedBy: "bob", At: now, DeadlineAt: now.Add(time.Minute),
			ExecutorID: "control-plane:fleet-response-dispatcher", ExecutorAgentID: "agent-1",
			VerificationChallenge: strings.Repeat("a", 64),
		}
		if _, _, err := d.Store.StartAttempt(ctx, attempt); err != nil {
			t.Fatal(err)
		}
		err = service.ReconcileVerifications(ctx)
		if ownOnly != (err == nil) {
			t.Fatalf("ownOnly=%v: reconcile err=%v, want an attempt to act only without the option", ownOnly, err)
		}
	}
}

type tenantList []shared.ID

func (l tenantList) ListTenantIDs(context.Context) ([]shared.ID, error) { return l, nil }
