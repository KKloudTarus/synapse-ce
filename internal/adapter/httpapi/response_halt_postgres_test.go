package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/composition/responsecompose"
	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	rdom "github.com/KKloudTarus/synapse-ce/internal/domain/response"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/signing"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	offensiveuc "github.com/KKloudTarus/synapse-ce/internal/usecase/offensivepolicy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

// haltAPI is the API over PostgreSQL as an operator uses it, for one tenant.
type haltAPI struct {
	t      *testing.T
	pool   *pgxpool.Pool
	routes http.Handler
	tenant string
}

// newHaltAPI composes the response service, the kill switch and the routes as the API does, with the simulation
// executor. A second one over the same pool is the API after a restart.
func newHaltAPI(t *testing.T, pool *pgxpool.Pool, tenant string) haltAPI {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	clock, ids, audit := idgen.SystemClock{}, idgen.RandomID{}, postgres.NewAuditLog(pool)
	engagements, responses := postgres.NewEngagementRepository(pool), postgres.NewResponseRepository(pool)
	evidence, err := evidenceuc.NewService(postgres.NewEvidenceStore(pool), blob.NewMemory(), audit, clock, ids)
	must(err)
	signer, err := signing.NewEd25519Signer(nil)
	must(err)
	guard, err := execution.NewGuard(engagements, clock, audit)
	must(err)
	approvals, err := approval.NewService(postgres.NewApprovalStore(pool), audit, clock, agent.ModeManual, time.Hour)
	must(err)
	gate, err := safety.NewGate(guard, approvals, evidence)
	must(err)
	service, err := responsecompose.New(responsecompose.Deps{
		Gate: gate, Store: responses, Verifications: memory.NewResponseVerificationStore(), Timeline: memory.NewEndpointTimelineStore(),
		Coverage: memory.NewCoverageWindowStore(), Evidence: evidence, EvidencePublicKey: signer.PublicKey(),
		SigningKeys: memory.NewAgentSigningKeyStore(), Approvals: approvals, Audit: audit, Clock: clock, VerificationTimeout: time.Hour,
		HaltWriter: postgres.NewResponseHaltWriterRepository(pool),
	})
	must(err)
	killSwitch, err := offensiveuc.NewKillSwitch(postgres.NewWorkOrderRepository(pool), audit, nil, nil)
	must(err)
	killSwitch.SetResponseHalter(service)
	rt := &Router{log: discardLog(), eng: enguc.NewService(engagements, clock, ids, audit)}
	rt.SetResponse(service, ids)
	rt.SetOffensiveKillSwitch(killSwitch)
	return haltAPI{t: t, pool: pool, routes: rt.routes(), tenant: tenant}
}

func (a haltAPI) call(method, path, user, role, body string, out any) int {
	a.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), principalKey, testPrincipal(user, role, a.tenant)))
	w := httptest.NewRecorder()
	a.routes.ServeHTTP(w, req)
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			a.t.Fatalf("%s %s: code=%d body=%s: %v", method, path, w.Code, w.Body.String(), err)
		}
	}
	return w.Code
}

// submit records an action that waits for a second human.
func (a haltAPI) submit(host string) string {
	a.t.Helper()
	var rec responseRecordDTO
	body := fmt.Sprintf(`{"kind":"isolate_host","target":%q,"target_kind":"domain","fingerprint":{"kind":"host","host_id":%q,"netpol_generation":1}}`, host, host)
	if code := a.call(http.MethodPost, "/api/v1/blueteam/engagements/"+a.tenant+"-eng/response/apply", "alice", "consultant", body, &rec); code != http.StatusAccepted || rec.State != "pending" {
		a.t.Fatalf("submit: code=%d record=%+v", code, rec)
	}
	return rec.ID
}

func (a haltAPI) approve(id string, out any) int {
	a.t.Helper()
	return a.call(http.MethodPost, "/api/v1/blueteam/response/"+id+"/decide", "bob", "reviewer", `{"approve":true,"reason":"contain"}`, out)
}

// ledger returns the state of each action in the operator's list.
func (a haltAPI) ledger() map[string]string {
	a.t.Helper()
	states := map[string]string{}
	for _, state := range []rdom.State{rdom.StatePending, rdom.StateApplied, rdom.StateReverted, rdom.StateCancelled, rdom.StateViolation} {
		var list struct {
			Responses []responseRecordDTO `json:"responses"`
		}
		if code := a.call(http.MethodGet, "/api/v1/blueteam/response?state="+string(state), "viewer", "readonly", "", &list); code != http.StatusOK {
			a.t.Fatalf("list %s actions: code=%d", state, code)
		}
		for _, rec := range list.Responses {
			states[rec.ID] = rec.State
		}
	}
	return states
}

type storedHalt struct {
	generation int64
	actions    map[string]string // state by id
	attempts   map[string]string // state by action id
}

func (a haltAPI) stored() storedHalt {
	a.t.Helper()
	got := storedHalt{actions: map[string]string{}, attempts: map[string]string{}}
	ctx := shared.WithTenant(context.Background(), shared.ID(a.tenant))
	if err := postgres.WithTenant(ctx, a.pool, a.tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(generation),0) FROM response_halt_fences`).Scan(&got.generation); err != nil {
			return err
		}
		for query, into := range map[string]map[string]string{
			`SELECT id, state FROM response_actions`:         got.actions,
			`SELECT action_id, state FROM response_attempts`: got.attempts,
		} {
			rows, err := tx.Query(ctx, query)
			if err != nil {
				return err
			}
			var id, state string
			if _, err := pgx.ForEachRow(rows, []any{&id, &state}, func() error { into[id] = state; return nil }); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		a.t.Fatal(err)
	}
	return got
}

// check compares the readback and the operator's list with what PostgreSQL has.
func (a haltAPI) check(step string, generation int64, actions map[string]string, pending ...string) {
	a.t.Helper()
	stored := a.stored()
	if stored.generation != generation || fmt.Sprint(stored.actions) != fmt.Sprint(actions) {
		a.t.Fatalf("%s: stored=%+v, want generation %d and %v", step, stored, generation, actions)
	}
	if ledger := a.ledger(); fmt.Sprint(ledger) != fmt.Sprint(stored.actions) {
		a.t.Fatalf("%s: the list shows %v, stored is %v", step, ledger, stored.actions)
	}
	var status responseHaltStatusDTO
	if code := a.call(http.MethodGet, "/api/v1/blueteam/response/halt", "viewer", "readonly", "", &status); code != http.StatusOK {
		a.t.Fatalf("%s: readback code=%d", step, code)
	}
	wantDispatch := "absent"
	if generation > 0 {
		wantDispatch = "confirmed"
	}
	if status.DispatchHalt != wantDispatch || status.Generation != generation || !status.VerificationKnown {
		a.t.Fatalf("%s: readback=%+v", step, status)
	}
	a.checkPending(step, status.PendingVerification, stored, pending)
}

func (a haltAPI) checkPending(step string, got []responsePendingVerifyDTO, stored storedHalt, want []string) {
	a.t.Helper()
	ids := []string{}
	for _, command := range got {
		ids = append(ids, command.ActionID)
		if command.State != stored.attempts[command.ActionID] {
			a.t.Fatalf("%s: %+v, stored attempt is %q", step, command, stored.attempts[command.ActionID])
		}
	}
	if !slices.Equal(ids, want) {
		a.t.Fatalf("%s: pending verification=%v, want %v", step, ids, want)
	}
}

// halt pulls the kill switch and compares the answer with what PostgreSQL has afterwards.
func (a haltAPI) halt(step string, code int, generation int64, pending ...string) {
	a.t.Helper()
	var body haltResponse
	got := a.call(http.MethodPost, "/api/v1/redteam/halt", "root", "admin", `{"reason":"stop"}`, &body)
	rh := body.ResponseHalt
	if got != code || body.Halted != (code == http.StatusOK) || rh == nil || rh.DispatchHalt != "confirmed" || rh.Generation != generation || rh.Failures != 0 || !rh.VerificationKnown {
		a.t.Fatalf("%s: code=%d body=%+v response_halt=%+v", step, got, body, rh)
	}
	stored := a.stored()
	if stored.generation != generation {
		a.t.Fatalf("%s: stored generation=%d, want %d", step, stored.generation, generation)
	}
	a.checkPending(step, rh.PendingVerification, stored, pending)
}

// The API, the operator's list and PostgreSQL agree on a halt: with an action that waits for approval, and with a
// simulated command that also awaits verification. That holds for a repeated halt and after a restart.
func TestResponseHaltMatchesPostgres(t *testing.T) {
	pool := ownershipHTTPPool(t)
	now := time.Now().UTC()
	seed := func(t *testing.T, tenant string) haltAPI {
		t.Helper()
		ctx := shared.WithTenant(context.Background(), shared.ID(tenant))
		if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant); err != nil {
			t.Fatal(err)
		}
		eng, err := engagement.New(shared.ID(tenant+"-eng"), shared.ID(tenant), "Halt", "Client", now)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.SetScope([]engagement.Target{{Kind: engagement.TargetDomain, Value: "host-1.example.test"}, {Kind: engagement.TargetDomain, Value: "host-2.example.test"}}, nil, now); err != nil {
			t.Fatal(err)
		}
		if err := postgres.NewEngagementRepository(pool).Create(ctx, eng); err != nil {
			t.Fatal(err)
		}
		return newHaltAPI(t, pool, tenant)
	}
	type states = map[string]string

	t.Run("waiting only", func(t *testing.T) {
		api := seed(t, "halt-waiting")
		waiting := api.submit("host-1.example.test")
		api.check("before", 0, states{waiting: "pending"})
		api.halt("first halt", http.StatusOK, 1)
		api.check("after the first halt", 1, states{waiting: "cancelled"})
		api.halt("repeated halt", http.StatusOK, 2)
		api.check("after the repeated halt", 2, states{waiting: "cancelled"})
		newHaltAPI(t, pool, api.tenant).check("after a restart", 2, states{waiting: "cancelled"})
	})

	t.Run("prior command awaiting verification", func(t *testing.T) {
		api := seed(t, "halt-prior")
		prior := api.submit("host-1.example.test")
		var rec responseRecordDTO
		if code := api.approve(prior, &rec); code != http.StatusAccepted || rec.Verification != "pending" {
			t.Fatalf("approve: code=%d record=%+v", code, rec)
		}
		waiting := api.submit("host-2.example.test")
		priorState := api.stored().actions[prior]
		want := states{prior: priorState, waiting: "cancelled"}
		// The command is not proven safe, so the aggregate stays a failure while the dispatch halt is confirmed.
		api.halt("first halt", http.StatusInternalServerError, 1, prior)
		api.check("after the first halt", 1, want, prior)
		api.halt("repeated halt", http.StatusInternalServerError, 2, prior)
		api.check("after the repeated halt", 2, want, prior)

		restarted := newHaltAPI(t, pool, api.tenant)
		restarted.check("after a restart", 2, want, prior)
	})

	t.Run("approval blocked by the halt", func(t *testing.T) {
		api := seed(t, "halt-blocked")
		api.halt("halt", http.StatusOK, 1)
		blocked := api.submit("host-1.example.test")
		for _, step := range []struct {
			name string
			api  haltAPI
		}{{"first", api}, {"repeated", api}, {"after a restart", newHaltAPI(t, pool, api.tenant)}} {
			if code := step.api.approve(blocked, nil); code != http.StatusConflict {
				t.Fatalf("%s approval: code=%d, want 409", step.name, code)
			}
			step.api.check(step.name, 1, states{blocked: "cancelled"})
			if attempts := step.api.stored().attempts; len(attempts) != 0 {
				t.Fatalf("%s approval: attempts=%v", step.name, attempts)
			}
		}
	})

	t.Run("permissions", func(t *testing.T) {
		api := seed(t, "halt-roles")
		waiting := api.submit("host-1.example.test")
		for _, role := range []string{"consultant", "reviewer", "readonly", "agent"} {
			if code := api.call(http.MethodPost, "/api/v1/redteam/halt", "someone", role, `{"reason":"stop"}`, nil); code != http.StatusForbidden {
				t.Fatalf("%s: code=%d, want 403", role, code)
			}
		}
		api.check("after refused halts", 0, states{waiting: "pending"})
	})

	t.Run("unavailable database", func(t *testing.T) {
		config := pool.Config()
		closed, err := pgxpool.NewWithConfig(context.Background(), config)
		if err != nil {
			t.Fatal(err)
		}
		api := newHaltAPI(t, closed, "halt-prior")
		closed.Close()
		var status responseHaltStatusDTO
		if code := api.call(http.MethodGet, "/api/v1/blueteam/response/halt", "viewer", "readonly", "", &status); code != http.StatusServiceUnavailable || status.DispatchHalt != "unknown" || status.VerificationKnown {
			t.Fatalf("readback: code=%d status=%+v", code, status)
		}
		var body haltResponse
		if code := api.call(http.MethodPost, "/api/v1/redteam/halt", "root", "admin", `{"reason":"stop"}`, &body); code != http.StatusInternalServerError || body.Halted || body.ResponseHalt == nil || body.ResponseHalt.DispatchHalt != "unknown" {
			t.Fatalf("halt: code=%d body=%+v", code, body)
		}
	})
}
