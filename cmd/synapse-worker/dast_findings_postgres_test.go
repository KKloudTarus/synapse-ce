package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	ddast "github.com/KKloudTarus/synapse-ce/internal/domain/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	analysisuc "github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	dastrunuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrun"
	dastrunneruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	dastverifieruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

// probeURL uses a host name because a verifier probe refuses an address. resolveProbeHost answers for it
// without DNS, and the tool runner in these tests is a stub that sends nothing.
const probeURL = "https://probe.example.test/search"

func resolveProbeHost(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

// dastWorkerConfig turns notifications on, so a finding, its audit entry and its event commit in one
// tenant transaction.
var dastWorkerConfig = config.Config{NotificationEnabled: true}

type stubProbeRunner struct{ status string }

func (r stubProbeRunner) Run(context.Context, ports.ToolSpec) (ports.ToolResult, error) {
	return ports.ToolResult{Stdout: []byte("canary\nSYNAPSE_HTTP_STATUS:" + r.status + "\n")}, nil
}

// dastWorker is the durable DAST stack of a separate worker over PostgreSQL, connected as a role that
// row-level security applies to.
type dastWorker struct {
	t        *testing.T
	admin    *pgxpool.Pool
	pool     *pgxpool.Pool
	repo     *postgres.EngagementRepository
	audit    *postgres.AuditLog
	evidence *evidenceuc.Service
	ids      idgen.RandomID
	clock    idgen.SystemClock
}

func newDASTWorker(t *testing.T) *dastWorker {
	t.Helper()
	admin := testPool(t)
	ctx := context.Background()
	suffix := strings.ToLower(idgen.RandomID{}.NewID().String())
	role := pgx.Identifier{"dast_worker_" + strings.ReplaceAll(suffix, "-", "")[:12]}.Sanitize()
	for _, stmt := range []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD 'test-password' NOSUPERUSER NOBYPASSRLS",
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + role,
		"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO " + role,
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("create worker role: %v", err)
		}
	}
	cfg := admin.Config().Copy()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = strings.Trim(role, `"`), "test-password"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(ctx, "DROP OWNED BY "+role); err != nil {
			t.Errorf("drop worker grants: %v", err)
		}
		if _, err := admin.Exec(ctx, "DROP ROLE "+role); err != nil {
			t.Errorf("drop worker role: %v", err)
		}
	})
	audit := postgres.NewAuditLog(pool)
	return &dastWorker{t: t, admin: admin, pool: pool, repo: postgres.NewEngagementRepository(pool), audit: audit, evidence: testEvidence(t, pool, audit)}
}

// judgments builds the judgment service exactly as the worker binary composes it.
func (w *dastWorker) judgments() *analysisuc.Service {
	w.t.Helper()
	recorder, err := newRecorderFindings(dastWorkerConfig, w.pool, postgres.NewFindingRepository(w.pool), w.repo, postgres.NewAssetRepository(w.pool), postgres.NewAttackPathStore(w.pool), w.audit, w.clock, w.ids)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.judgmentsWith(recorder)
}

func (w *dastWorker) judgmentsWith(recorder ports.ConfirmedDASTRecorder) *analysisuc.Service {
	w.t.Helper()
	svc, err := newDASTJudgmentService(postgres.NewJudgmentRepository(w.pool), w.evidence, recorder, w.audit, w.clock, w.ids)
	if err != nil {
		w.t.Fatal(err)
	}
	return svc
}

// judgmentsWithoutRecorder is the service an earlier worker used: it confirms and records no finding.
func (w *dastWorker) judgmentsWithoutRecorder() *analysisuc.Service {
	w.t.Helper()
	svc, err := analysisuc.NewService(postgres.NewJudgmentRepository(w.pool), w.evidence, w.audit, w.clock, w.ids)
	if err != nil {
		w.t.Fatal(err)
	}
	return svc
}

type dastTarget struct {
	ctx        context.Context
	tenant, id shared.ID
}

func (w *dastWorker) engagement() dastTarget {
	w.t.Helper()
	tenant := w.ids.NewID()
	if _, err := w.admin.Exec(context.Background(), `INSERT INTO tenants (id, name) VALUES ($1, $1)`, tenant.String()); err != nil {
		w.t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := w.admin.Exec(context.Background(), `INSERT INTO notification_source_state (tenant_id, source_kind, source_id, fingerprint, active, observed_at) VALUES ($1, 'framework', 'activation', 'v1', true, $2)`, tenant.String(), now.Add(-time.Minute)); err != nil {
		w.t.Fatal(err)
	}
	eng, err := engagement.New(w.ids.NewID(), tenant, "dast worker", "client", now)
	if err != nil {
		w.t.Fatal(err)
	}
	from, to := now.Add(-time.Hour), now.Add(time.Hour)
	if err := eng.SetAuthorizationWindow(&from, &to, "UTC", now); err != nil {
		w.t.Fatal(err)
	}
	eng.Status = engagement.StatusActive
	eng.Scope = engagement.Scope{InScope: []engagement.Target{{Kind: engagement.TargetURL, Value: probeURL}}}
	ctx := shared.WithTenant(context.Background(), tenant)
	if err := w.repo.Create(ctx, eng); err != nil {
		w.t.Fatal(err)
	}
	return dastTarget{ctx: ctx, tenant: tenant, id: eng.ID}
}

func (w *dastWorker) propose(tg dastTarget, location string) judgment.Judgment {
	w.t.Helper()
	j, err := w.judgmentsWithoutRecorder().Propose(tg.ctx, "system:taint-scan", tg.id, judgment.CapSAST, judgment.SubjectDataFlow, shared.ID(location),
		judgment.SASTClaim{CWE: "CWE-89", Location: location, Rule: "taint-sql-injection"})
	if err != nil {
		w.t.Fatal(err)
	}
	return j
}

// run submits one probe that alice proposes and bob approves, and returns the delivery of its job on a
// worker that confirms through judgments.
func (w *dastWorker) run(tg dastTarget, j judgment.Judgment, judgments *analysisuc.Service, status string) (deliver func(context.Context) error, runID shared.ID) {
	w.t.Helper()
	deliver, runID, _ = w.runProposedBy(tg, j, judgments, status, "alice")
	return deliver, runID
}

func (w *dastWorker) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.admin.Exec(context.Background(), sql, args...); err != nil {
		w.t.Fatal(err)
	}
}

func (w *dastWorker) runProposedBy(tg dastTarget, j judgment.Judgment, judgments *analysisuc.Service, status, proposer string) (deliver func(context.Context) error, runID, actionID shared.ID) {
	w.t.Helper()
	must := func(err error) {
		w.t.Helper()
		if err != nil {
			w.t.Fatal(err)
		}
	}
	verifier, err := dastverifieruc.NewService(judgments)
	must(err)
	runner, err := dastrunneruc.NewService(stubProbeRunner{status: status}, w.evidence, verifier, "curl", time.Second, 4096, dastrunneruc.WithResolver(resolveProbeHost))
	must(err)
	store := postgres.NewApprovalStore(w.pool)
	approvals, err := approval.NewService(store, w.audit, w.clock, agent.ModeFilter, time.Hour)
	must(err)
	guard, err := execution.NewGuard(w.repo, w.clock, w.audit)
	must(err)
	gate, err := safety.NewGate(guard, approvals, w.evidence)
	must(err)
	workflow, err := dastworkflowuc.NewService(gate, approvals, store, runner, w.evidence, w.clock, w.ids)
	must(err)
	must(workflow.SetTransactionRunner(postgres.NewTenantTransactionRunner(w.pool)))
	runs, err := dastrunuc.NewService(postgres.NewDASTRunStore(w.pool), workflow, w.audit, w.clock, w.ids)
	must(err)
	runs.SetCustodyReader(w.evidence)

	probe := dastrunneruc.Probe{JudgmentID: j.ID, URL: probeURL, ExpectedStatus: 200, ScoreIfConfirmed: 90, ScoreIfRefuted: 10, ExpectedVersion: j.Version}
	proposal, err := workflow.Propose(tg.ctx, proposer, tg.id, probe)
	must(err)
	if proposer == "bob" { // name someone else in the approval, because this release refuses to run bob's own
		w.exec(`UPDATE agent_approvals SET session_id = split_part(session_id, '#', 1) || '#proposer=YWxpY2U' WHERE action_id = $1`, proposal.Action.ID.String())
	}
	_, err = workflow.Decide(tg.ctx, "bob", tg.id, proposal.Action.ID, true, "in scope")
	must(err)
	run, err := runs.Submit(tg.ctx, tg.id, proposal.Action.ID, "alice", probe)
	must(err)
	payload, err := json.Marshal(ports.DASTRunJob{TenantID: tg.tenant, RunID: run.ID, Probe: probe})
	must(err)
	return func(ctx context.Context) error { return runs.RunJob(ctx, payload) }, run.ID, proposal.Action.ID
}

func (w *dastWorker) findings(tg dastTarget) []finding.Finding {
	w.t.Helper()
	list, err := postgres.NewFindingRepository(w.pool).ListByEngagement(tg.ctx, tg.id)
	if err != nil {
		w.t.Fatal(err)
	}
	return list
}

func (w *dastWorker) judgment(tg dastTarget, id shared.ID) judgment.Judgment {
	w.t.Helper()
	all, err := postgres.NewJudgmentRepository(w.pool).ListByEngagement(tg.ctx, tg.id)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, j := range all {
		if j.ID == id {
			return j
		}
	}
	w.t.Fatalf("judgment %s was not stored", id)
	return judgment.Judgment{}
}

func (w *dastWorker) auditCount(action, target, actor string) (n int) {
	w.t.Helper()
	if err := w.admin.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2 AND actor=$3`, action, target, actor).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// reconcile runs one pass of the promotion reconciliation the control worker's leader runs.
func (w *dastWorker) reconcile() {
	w.t.Helper()
	w.reconcileWith(dastWorkerConfig)
}

func (w *dastWorker) reconcileWith(cfg config.Config) {
	w.t.Helper()
	graph, err := newPromotionGraph(cfg, w.pool, w.repo, w.evidence, w.audit, w.clock, w.ids, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		w.t.Error(err)
		return
	}
	if err := graph.Runner.RunOnce(context.Background()); err != nil {
		w.t.Error(err)
	}
}

// requireOne checks that the engagement has exactly one finding, the DAST finding of j, promoted once in
// the name of the person who approved the probe, and that its judgment names the sealed probe result.
func (w *dastWorker) requireOne(tg dastTarget, j judgment.Judgment, runID shared.ID) finding.Finding {
	w.t.Helper()
	list := w.findings(tg)
	if len(list) != 1 || list[0].Kind != finding.KindDAST || list[0].DedupKey != finding.DASTDedupKey(j.ID.String(), "", "") {
		w.t.Fatalf("findings = %+v, want one DAST finding of judgment %s", list, j.ID)
	}
	if n := w.auditCount("finding.dast_promoted", list[0].ID.String(), "bob"); n != 1 {
		w.t.Fatalf("promotion audit entries by the approver = %d, want 1", n)
	}
	var events int
	if err := w.admin.QueryRow(context.Background(), `SELECT count(*) FROM notification_source_records WHERE tenant_id=$1 AND source_kind='finding_created' AND source_id=$2`, tg.tenant.String(), list[0].ID.String()).Scan(&events); err != nil || events != 1 {
		w.t.Fatalf("finding created events = %d, err=%v, want 1", events, err)
	}
	sealed, ok, err := w.evidence.LookupSealedByID(tg.ctx, tg.id, ports.DASTResultEvidenceID(runID))
	if err != nil || !ok || !strings.Contains(string(sealed.Content), j.ID.String()) {
		w.t.Fatalf("sealed probe result found=%v err=%v content=%s", ok, err, sealed.Content)
	}
	if stored := w.judgment(tg, j.ID); !strings.Contains(stored.VerdictRationale, "evidence_id="+sealed.ID.String()+";") {
		w.t.Fatalf("verdict %q does not name sealed result %s", stored.VerdictRationale, sealed.ID)
	}
	return list[0]
}

func TestSeparateWorkerProbeRecordsOneDASTFinding(t *testing.T) {
	w := newDASTWorker(t)
	tg, other := w.engagement(), w.engagement()
	j := w.propose(tg, "/search")
	deliver, runID := w.run(tg, j, w.judgments(), "200")
	if err := deliver(tg.ctx); err != nil {
		t.Fatal(err)
	}
	first := w.requireOne(tg, j, runID)

	// A redelivered job and later reconciliation passes leave the one finding as it was.
	if err := deliver(tg.ctx); err != nil {
		t.Fatal(err)
	}
	w.reconcile()
	w.reconcile()
	if again := w.requireOne(tg, j, runID); again.ID != first.ID || again.Version != first.Version {
		t.Fatalf("finding changed from %s v%d to %s v%d", first.ID, first.Version, again.ID, again.Version)
	}
	// A second approved probe of the confirmed judgment updates the same finding.
	repeat, _ := w.run(tg, w.judgment(tg, j.ID), w.judgments(), "200")
	if err := repeat(tg.ctx); err != nil {
		t.Fatal(err)
	}
	if again := w.requireOne(tg, j, runID); again.ID != first.ID {
		t.Fatalf("a second probe replaced finding %s with %s", first.ID, again.ID)
	}
	// A probe that refutes the confirmed judgment changes nothing either.
	refuting, _ := w.run(tg, w.judgment(tg, j.ID), w.judgments(), "404")
	if err := refuting(tg.ctx); err != nil {
		t.Fatal(err)
	}
	w.requireOne(tg, j, runID)

	// Row-level security hides the finding from another tenant and refuses a write under it.
	if list, err := postgres.NewFindingRepository(w.pool).ListByEngagement(other.ctx, tg.id); err != nil || len(list) != 0 {
		t.Fatalf("another tenant reads %d findings, err=%v", len(list), err)
	}
	recorder, err := newRecorderFindings(dastWorkerConfig, w.pool, postgres.NewFindingRepository(w.pool), w.repo, postgres.NewAssetRepository(w.pool), postgres.NewAttackPathStore(w.pool), w.audit, w.clock, w.ids)
	if err != nil {
		t.Fatal(err)
	}
	foreign := w.judgment(tg, j.ID)
	foreign.ID = w.ids.NewID()
	if err := recorder.RecordConfirmedDAST(other.ctx, "bob", foreign); err == nil {
		t.Fatal("a finding was recorded under another tenant")
	}
	if len(w.findings(tg)) != 1 || len(w.findings(other)) != 0 {
		t.Fatal("the refused write left a finding")
	}
}

// stoppedRecorder is a worker that stops after the judgment is confirmed and before its finding is stored.
type stoppedRecorder struct{ stop context.CancelFunc }

func (r stoppedRecorder) RecordConfirmedDAST(ctx context.Context, _ string, _ judgment.Judgment) error {
	r.stop()
	return ctx.Err()
}

func TestStoppedWorkerFindingIsRecordedOnce(t *testing.T) {
	w := newDASTWorker(t)
	tg := w.engagement()
	j := w.propose(tg, "/search")
	ctx, stop := context.WithCancel(tg.ctx)
	defer stop()
	deliver, runID := w.run(tg, j, w.judgmentsWith(stoppedRecorder{stop}), "200")
	if err := deliver(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped delivery = %v, want context canceled", err)
	}
	if got := w.judgment(tg, j.ID); got.State != judgment.StateConfirmed || len(w.findings(tg)) != 0 {
		t.Fatalf("after the stop: judgment %s with %d findings, want confirmed with none", got.State, len(w.findings(tg)))
	}
	if err := deliver(tg.ctx); err != nil { // the queue redelivers the job
		t.Fatal(err)
	}
	run, err := postgres.NewDASTRunStore(w.pool).GetDASTRun(tg.ctx, tg.tenant, runID)
	if err != nil || run.Status != ddast.RunFailed || run.ErrorCode != "interrupted" {
		t.Fatalf("redelivered run = %+v, err=%v", run, err)
	}
	w.reconcile()
	w.reconcile()
	w.requireOne(tg, j, runID)
}

func TestReconciliationRecordsEarlierConfirmationsPerTenant(t *testing.T) {
	w := newDASTWorker(t)
	type confirmed struct {
		target dastTarget
		j      judgment.Judgment
		runID  shared.ID
	}
	var earlier []confirmed
	for range 2 {
		tg := w.engagement()
		j := w.propose(tg, "/search")
		deliver, runID := w.run(tg, j, w.judgmentsWithoutRecorder(), "200")
		if err := deliver(tg.ctx); err != nil {
			t.Fatal(err)
		}
		if len(w.findings(tg)) != 0 || w.auditCount("dast_finding.emit_failed", j.ID.String(), "bob") != 1 {
			t.Fatalf("a worker without a recorder left %d findings and no single audit entry", len(w.findings(tg)))
		}
		// A refuted probe and a reviewer's own verdict that quotes the sealed result stay without a DAST finding.
		refuted := w.propose(tg, "/refuted")
		deliver, refutedRun := w.run(tg, refuted, w.judgmentsWithoutRecorder(), "404")
		if err := deliver(tg.ctx); err != nil {
			t.Fatal(err)
		}
		for i, quoted := range []shared.ID{ports.DASTResultEvidenceID(runID), ports.DASTResultEvidenceID(refutedRun), "missing"} {
			static := w.propose(tg, "/static-"+string(rune('a'+i)))
			if _, err := w.judgmentsWithoutRecorder().Verify(tg.ctx, "bob", tg.id, static.ID, 90, "proof_class=runtime_confirmed; read the code; evidence_id="+quoted.String()+"; status=200", static.Version); err != nil {
				t.Fatal(err)
			}
		}
		earlier = append(earlier, confirmed{tg, j, runID})
	}
	w.reconcile()
	w.reconcile()
	for _, c := range earlier {
		f := w.requireOne(c.target, c.j, c.runID)
		var tenant string
		if err := w.admin.QueryRow(context.Background(), `SELECT tenant_id FROM findings WHERE id=$1`, f.ID.String()).Scan(&tenant); err != nil || tenant != c.target.tenant.String() {
			t.Fatalf("finding tenant = %q, err=%v, want %s", tenant, err, c.target.tenant)
		}
	}
}

// A judgment that a reviewer confirmed and a probe then refuted gets no DAST finding from either path.
func TestRefutingWorkerProbeRecordsNoFinding(t *testing.T) {
	w := newDASTWorker(t)
	tg := w.engagement()
	j := w.propose(tg, "/search")
	if _, err := w.judgmentsWithoutRecorder().Verify(tg.ctx, "carol", tg.id, j.ID, 90, "read the code", j.Version); err != nil {
		t.Fatal(err)
	}
	deliver, _ := w.run(tg, w.judgment(tg, j.ID), w.judgments(), "404")
	if err := deliver(tg.ctx); err != nil {
		t.Fatal(err)
	}
	w.reconcile()
	if got := w.judgment(tg, j.ID); got.State != judgment.StateConfirmed || got.VerifiedBy != "carol" {
		t.Fatalf("judgment = %+v", got)
	}
	if list := w.findings(tg); len(list) != 0 {
		t.Fatalf("findings = %+v, want none", list)
	}
}

// Earlier releases let one person propose and approve a probe, and their approvals do not name the proposer.
func TestReconciliationRefusesSelfApprovedConfirmations(t *testing.T) {
	w := newDASTWorker(t)
	for _, tc := range []struct {
		name, proposer string
		lose           string
		want           int
	}{
		{"same person", "bob", "", 0},
		{"same person, no durable run", "bob", `DELETE FROM dast_runs WHERE action_id = $1`, 0},
		{"two people", "alice", "", 1},
		{"approval no longer stored", "bob", `DELETE FROM agent_approvals WHERE action_id = $1`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tg := w.engagement()
			j := w.propose(tg, "/search")
			deliver, runID, actionID := w.runProposedBy(tg, j, w.judgmentsWithoutRecorder(), "200", tc.proposer)
			if err := deliver(tg.ctx); err != nil {
				t.Fatal(err)
			}
			w.exec(`UPDATE agent_approvals SET session_id = split_part(session_id, '#', 1) WHERE action_id = $1`, actionID.String())
			if tc.lose != "" {
				w.exec(tc.lose, actionID.String())
			}
			w.reconcile()
			// A later probe that refutes the judgment does not change who confirmed it.
			refuting, _ := w.run(tg, w.judgment(tg, j.ID), w.judgments(), "404")
			if err := refuting(tg.ctx); err != nil {
				t.Fatal(err)
			}
			w.reconcile()
			var refused int
			if err := w.admin.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action='dast_finding.emit_failed' AND target=$1 AND actor='bob' AND metadata->>'reason'='probe_self_approved'`, j.ID.String()).Scan(&refused); err != nil {
				t.Fatal(err)
			}
			if got := len(w.findings(tg)); got != tc.want || refused != 1-tc.want {
				t.Fatalf("findings = %d, refusals = %d, want %d and %d", got, refused, tc.want, 1-tc.want)
			}
			// A new probe that another person approves records the finding.
			again, _ := w.run(tg, w.judgment(tg, j.ID), w.judgments(), "200")
			if err := again(tg.ctx); err != nil {
				t.Fatal(err)
			}
			w.requireOne(tg, j, runID)
		})
	}
}

func TestConcurrentReconciliationPromotesOnce(t *testing.T) {
	w := newDASTWorker(t)
	for name, cfg := range map[string]config.Config{
		"notifications on": dastWorkerConfig, "notifications off": {}, "fleet assets on": {NotificationEnabled: true, FleetAssetsEnabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			tg := w.engagement()
			j := w.propose(tg, "/search")
			deliver, _ := w.run(tg, j, w.judgmentsWithoutRecorder(), "200")
			if err := deliver(tg.ctx); err != nil {
				t.Fatal(err)
			}
			var passes sync.WaitGroup
			for range 6 {
				passes.Go(func() { w.reconcileWith(cfg) })
			}
			passes.Wait()
			list := w.findings(tg)
			if len(list) != 1 || list[0].Kind != finding.KindDAST {
				t.Fatalf("findings = %+v, want one DAST finding", list)
			}
			if n := w.auditCount("finding.dast_promoted", list[0].ID.String(), "bob"); n != 1 {
				t.Fatalf("promotion audit entries = %d, want 1", n)
			}
		})
	}
}
