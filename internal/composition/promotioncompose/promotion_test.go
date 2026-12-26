package promotioncompose

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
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

type recorders struct{ threat, sast, dast int }

func (r *recorders) RecordConfirmedThreat(context.Context, string, judgment.Judgment) error {
	r.threat++
	return nil
}
func (r *recorders) RecordConfirmedSAST(context.Context, string, judgment.Judgment) error {
	r.sast++
	return nil
}
func (r *recorders) RecordConfirmedDAST(context.Context, string, judgment.Judgment) error {
	r.dast++
	return nil
}

func deps(t *testing.T) (Deps, *recorders, *memory.JudgmentStore) {
	t.Helper()
	findings := memory.NewFindingRepository()
	engagements := memory.NewEngagementRepository()
	promotions, err := memory.NewPromotionStore(findings, engagements)
	if err != nil {
		t.Fatal(err)
	}
	log := &audit{}
	evidence, err := evidenceuc.NewService(memory.NewEvidenceStore(), blob.NewMemory(), log, idgen.SystemClock{}, idgen.RandomID{})
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := dastworkflowuc.NewProofReviewer(evidence, dastchecks.NewEvaluator(), dastactive.Verifier{})
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorders{}
	judgments := memory.NewJudgmentStore()
	return Deps{
		Judgments: judgments, Evidence: evidence, DASTProofs: proofs, Findings: rec, Promotions: promotions, FindingRepo: findings,
		Engagements: engagements, Scopes: engagements, AttackPaths: memory.NewAttackPathStore(), Assets: memory.NewAssetStore(),
		Detections: memory.NewDetectionRecordStore(), Audit: log, Clock: idgen.SystemClock{}, IDs: idgen.RandomID{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, rec, judgments
}

// TestNewRefusesAMissingDependency: each required dependency is checked, so a binary that forgot one fails
// at startup instead of running a runner that skips a step.
func TestNewRefusesAMissingDependency(t *testing.T) {
	cases := map[string]func(*Deps){
		"judgments":    func(d *Deps) { d.Judgments = nil },
		"evidence":     func(d *Deps) { d.Evidence = nil },
		"dast proofs":  func(d *Deps) { d.DASTProofs = nil },
		"findings":     func(d *Deps) { d.Findings = nil },
		"promotions":   func(d *Deps) { d.Promotions = nil },
		"finding repo": func(d *Deps) { d.FindingRepo = nil },
		"engagements":  func(d *Deps) { d.Engagements = nil },
		"scopes":       func(d *Deps) { d.Scopes = nil },
		"attack paths": func(d *Deps) { d.AttackPaths = nil },
		"assets":       func(d *Deps) { d.Assets = nil },
		"detections":   func(d *Deps) { d.Detections = nil },
		"audit":        func(d *Deps) { d.Audit = nil },
		"clock":        func(d *Deps) { d.Clock = nil },
		"ids":          func(d *Deps) { d.IDs = nil },
		"log":          func(d *Deps) { d.Log = nil },
	}
	for name, drop := range cases {
		t.Run(name, func(t *testing.T) {
			d, _, _ := deps(t)
			drop(&d)
			if _, err := New(d); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("New without %s = %v, want ErrValidation", name, err)
			}
		})
	}
}

// TestGraphAttachesTheConfirmedFindingRecorders: a confirmed threat judgment reaches the findings
// recorder through the composed judgment service, so the worker's graph emits the same findings as the
// API's.
func TestGraphAttachesTheConfirmedFindingRecorders(t *testing.T) {
	d, rec, _ := deps(t)
	graph, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(context.Background(), "t1")
	j, err := graph.Judgments.Propose(ctx, "agent:s1", "e1", judgment.CapThreat, judgment.SubjectComponent, "api", judgment.ThreatClaim{Category: judgment.Spoofing})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := graph.Judgments.Verify(ctx, "human:bob", "e1", j.ID, 80, "real", j.Version); err != nil {
		t.Fatal(err)
	}
	if rec.threat != 1 {
		t.Fatalf("threat recorder calls = %d, want 1", rec.threat)
	}
}

// TestRunnerRecoversJudgmentGovernance: the runner delivers a proposal audit left in the judgment outbox,
// which only happens when the governance reconciler is attached.
func TestRunnerRecoversJudgmentGovernance(t *testing.T) {
	d, _, judgments := deps(t)
	engagements := d.Engagements.(*memory.EngagementRepository)
	ctx := shared.WithTenant(context.Background(), "t1")
	eng, err := engagement.New("e1", "t1", "assessment", "client", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := engagements.Create(ctx, eng); err != nil {
		t.Fatal(err)
	}
	graph, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	j, err := judgment.New("j1", eng.ID, judgment.CapReachability, judgment.SubjectFinding, "f1",
		judgment.ReachabilityClaim{Reachable: "not_reachable", Tier: "tier-1.5", Confidence: 90}, "agent:s1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The proposal is stored with its audit but the delivery never ran, as after a crash.
	entry := ports.AuditEntry{Actor: "agent:s1", Action: "judgment.proposed", Target: j.ID.String(), Metadata: map[string]string{"idempotency_key": "judgment.proposed:j1"}}
	if err := judgments.SaveWithProposalAudit(ctx, j, entry); err != nil {
		t.Fatal(err)
	}
	if err := graph.Runner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	pending, err := judgments.ListPendingJudgmentAudits(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("the runner left %d judgment audits pending; the governance reconciler is not attached", len(pending))
	}
	delivered := false
	for _, e := range d.Audit.(*audit).entries {
		delivered = delivered || e.Action == "judgment.proposed"
	}
	if !delivered {
		t.Fatal("the pending proposal audit never reached the audit log")
	}
}
