package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	dastrunuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrun"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/jackc/pgx/v5"
)

// The child half of TestDASTRunOutcomeSurvivesProcessRestart reads these. The runtime DSN carries the
// fixture's per-process random role password, so it is passed through the child's environment only.
const (
	restartChildEnv  = "SYNAPSE_DAST_RESTART_FIXTURE_CHILD"
	restartDSNEnv    = "SYNAPSE_DAST_RESTART_FIXTURE_RUNTIME_DSN"
	restartTenantEnv = "SYNAPSE_DAST_RESTART_FIXTURE_TENANT"
	restartRunsEnv   = "SYNAPSE_DAST_RESTART_FIXTURE_RUNS"
	restartOutEnv    = "SYNAPSE_DAST_RESTART_FIXTURE_OUT"
)

type restartClock struct{}

func (restartClock) Now() time.Time { return time.Now().UTC() }

type restartIDs struct{ prefix string }

func (g restartIDs) NewID() shared.ID {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return shared.ID(g.prefix + hex.EncodeToString(b[:]))
}

type restartAudit struct{}

func (restartAudit) Record(context.Context, ports.AuditEntry) error { return nil }

type restartObservation struct {
	Run     dastrun.Run     `json:"run"`
	Outcome dastrun.Outcome `json:"outcome"`
}

// A worker dies after the approval consumption committed and, for one run, after the verdict was sealed.
// Each later process start is a separate OS process with its own pool: the first redelivers the jobs and
// reads status, the second only reads. Both must resolve the same outcomes and the same receipt ids, the
// unresolved run must never read as succeeded or failed, and no restart may re-execute a probe.
func TestDASTRunOutcomeSurvivesProcessRestart(t *testing.T) {
	f := newRLS817Fixture(t)
	suffix := randHex(t)
	tenant := shared.ID("dast-restart-" + suffix)
	engagementID := shared.ID("dast-restart-eng-" + suffix)
	action := shared.ID("dast-restart-action-" + suffix)
	ctx := shared.WithTenant(context.Background(), tenant)
	if _, err := f.owner.Exec(context.Background(), `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Exec(context.Background(), `INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,'DAST restart')`, engagementID, tenant); err != nil {
		t.Fatal(err)
	}
	// The legacy action stands for an approval consumed by a release that bound no run to the
	// consumption and sealed its receipt under a generated id.
	legacyAction := shared.ID("dast-restart-legacy-action-" + suffix)
	if err := WithTenant(ctx, f.runtime, tenant.String(), func(tx pgx.Tx) error {
		for _, approval := range []struct {
			action shared.ID
			state  string
		}{{action, "approved"}, {legacyAction, "consumed"}} {
			if _, err := tx.Exec(ctx, `INSERT INTO agent_approvals (action_id,tenant_id,session_id,engagement_id,tool,action,argv,egress_preview,risk,proposed_at,decision_state,decided_by,decided_at) VALUES ($1,$2,'session',$3,'run_dast_verifier','dast.safe_http_probe','[]','[]','intrusive',now(),$4,'reviewer',now())`, approval.action, tenant, engagementID, approval.state); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := NewDASTRunStore(f.runtime)
	ev, err := evidenceuc.NewService(NewEvidenceStore(f.runtime), nil, restartAudit{}, restartClock{}, restartIDs{prefix: "ev-"})
	if err != nil {
		t.Fatal(err)
	}
	notConsumed, consumed, sealed := shared.ID("restart-none-"+suffix), shared.ID("restart-receipt-"+suffix), shared.ID("restart-verdict-"+suffix)
	legacy := shared.ID("restart-legacy-" + suffix)
	for _, id := range []shared.ID{notConsumed, consumed, sealed, legacy} {
		runAction := action
		if id == legacy {
			runAction = legacyAction
		}
		run := dastrun.Run{ID: id, TenantID: tenant, EngagementID: engagementID, ActionID: runAction, Actor: "operator", Status: dastrun.RunQueued, StartedAt: time.Now()}
		payload, _ := json.Marshal(ports.DASTRunJob{TenantID: tenant, RunID: id})
		if err := store.EnqueueDASTRun(ctx, run, dastrunuc.JobKind, payload); err != nil {
			t.Fatal(err)
		}
		run.Status = dastrun.RunRunning
		if won, err := store.StartRun(ctx, tenant, run); err != nil || !won {
			t.Fatalf("start %s: %v %v", id, won, err)
		}
		if id == notConsumed {
			continue
		}
		if id == legacy {
			legacyReceipt := []byte(`{"action_id":"` + legacyAction.String() + `","actor":"operator"}`)
			if _, err := ev.Seal(ctx, engagementID, ports.DASTConsumptionEvidenceKind, legacyReceipt, "operator"); err != nil {
				t.Fatal(err)
			}
			continue
		}
		receipt, _ := json.Marshal(ports.DASTApprovalConsumption{TenantID: tenant, EngagementID: engagementID, RunID: id, ActionID: action, Actor: "operator", AdmissionID: "adm-" + id})
		if _, err := ev.SealWithID(ctx, ports.DASTConsumptionEvidenceID(id), engagementID, ports.DASTConsumptionEvidenceKind, receipt, "operator"); err != nil {
			t.Fatal(err)
		}
		if id == sealed {
			if _, err := ev.SealWithID(ctx, ports.DASTResultEvidenceID(id), engagementID, ports.DASTResultEvidenceKind, []byte(`{"proof":"runtime_confirmed"}`), "reviewer"); err != nil {
				t.Fatal(err)
			}
		}
	}

	runs := []shared.ID{notConsumed, consumed, sealed, legacy}
	first := runRestartChild(t, f, tenant, runs, "redeliver")
	second := runRestartChild(t, f, tenant, runs, "read")
	want := map[shared.ID]struct {
		state   dastrun.OutcomeState
		reason  dastrun.OutcomeReason
		receipt shared.ID
		result  shared.ID
	}{
		notConsumed: {dastrun.OutcomeFailed, dastrun.ReasonNotConsumed, "", ""},
		consumed:    {dastrun.OutcomeUnresolved, dastrun.ReasonConsumedNoResult, ports.DASTConsumptionEvidenceID(consumed), ""},
		sealed:      {dastrun.OutcomeCommitted, dastrun.ReasonResultSealed, ports.DASTConsumptionEvidenceID(sealed), ports.DASTResultEvidenceID(sealed)},
		legacy:      {dastrun.OutcomeUnresolved, dastrun.ReasonLegacyCustody, "", ""},
	}
	for _, id := range runs {
		a, b := first[id], second[id]
		w := want[id]
		if a.Outcome != b.Outcome {
			t.Fatalf("%s: outcome changed across restart: %+v -> %+v", id, a.Outcome, b.Outcome)
		}
		if a.Outcome.State != w.state || a.Outcome.Reason != w.reason || a.Outcome.ReceiptID != w.receipt || a.Outcome.ResultID != w.result {
			t.Fatalf("%s: outcome = %+v, want %+v", id, a.Outcome, w)
		}
		// The run record keeps saying the worker did not observe the end; only custody resolves it.
		if b.Run.Status != dastrun.RunFailed || b.Run.ErrorCode != "interrupted" || b.Run.Verdict != "" {
			t.Fatalf("%s: run record rewritten after restart: %+v", id, b.Run)
		}
	}
	if second[sealed].Run.EvidenceID != ports.DASTResultEvidenceID(sealed) {
		t.Fatalf("interrupted record does not link the sealed verdict: %q", second[sealed].Run.EvidenceID)
	}
	// No restart consumed, sealed, or re-enqueued anything.
	items, err := NewEvidenceStore(f.runtime).ListByEngagement(ctx, engagementID)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 4 {
		t.Fatalf("restarts changed the ledger: %d links, want 4", len(items))
	}
	// Another tenant cannot read the run's status.
	foreign := runRestartChild(t, f, rls817TenantB, []shared.ID{consumed}, "read")
	if _, ok := foreign[consumed]; ok {
		t.Fatal("another tenant read the run's outcome")
	}
}

func runRestartChild(t *testing.T, f *rls817Fixture, tenant shared.ID, runs []shared.ID, mode string) map[shared.ID]restartObservation {
	t.Helper()
	out := filepath.Join(t.TempDir(), "observations.json")
	ids := make([]string, len(runs))
	for i, id := range runs {
		ids[i] = id.String()
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDASTRunOutcomeRestartChild$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		restartChildEnv+"="+mode,
		restartDSNEnv+"="+f.runtime.Config().ConnString(),
		restartTenantEnv+"="+tenant.String(),
		restartRunsEnv+"="+strings.Join(ids, ","),
		restartOutEnv+"="+out,
	)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restart child %s: %v\n%s", mode, err, output)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got := map[shared.ID]restartObservation{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestDASTRunOutcomeRestartChild is the restarted process. It runs only when the parent test starts it.
func TestDASTRunOutcomeRestartChild(t *testing.T) {
	mode := os.Getenv(restartChildEnv)
	if mode == "" {
		t.Skip("started only by TestDASTRunOutcomeSurvivesProcessRestart")
	}
	ctx := context.Background()
	pool, err := Connect(ctx, os.Getenv(restartDSNEnv))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tenant := shared.ID(os.Getenv(restartTenantEnv))
	tctx := shared.WithTenant(ctx, tenant)
	ev, err := evidenceuc.NewService(NewEvidenceStore(pool), nil, restartAudit{}, restartClock{}, restartIDs{prefix: "ev-"})
	if err != nil {
		t.Fatal(err)
	}
	// No prober: a restarted worker must resolve a running run without executing anything.
	svc, err := dastrunuc.NewService(NewDASTRunStore(pool), nil, restartAudit{}, restartClock{}, restartIDs{prefix: "run-"})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCustodyReader(ev)
	svc.SetApprovalOwnershipReader(NewApprovalStore(pool))
	got := map[shared.ID]restartObservation{}
	for _, raw := range strings.Split(os.Getenv(restartRunsEnv), ",") {
		id := shared.ID(raw)
		if mode == "redeliver" {
			payload, _ := json.Marshal(ports.DASTRunJob{TenantID: tenant, RunID: id})
			if err := svc.RunJob(tctx, payload); err != nil {
				t.Fatalf("redeliver %s: %v", id, err)
			}
		}
		run, outcome, err := svc.GetRunStatus(ctx, tenant, id)
		if errors.Is(err, shared.ErrNotFound) {
			continue // not visible to this tenant
		}
		if err != nil {
			t.Fatalf("status %s: %v", id, err)
		}
		got[id] = restartObservation{Run: run, Outcome: outcome}
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv(restartOutEnv), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
