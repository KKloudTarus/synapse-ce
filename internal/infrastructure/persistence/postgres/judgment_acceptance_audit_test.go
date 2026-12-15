package postgres

import (
	"context"
	"errors"
	"maps"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The acceptance outbox shares the append-only judgment_verdict_audit_status table, whose
// FK to judgments is ON DELETE RESTRICT. Rows written here cannot be removed, so every
// fixture uses a fresh engagement and judgment ID and the test is safe to run twice
// against one database.
func acceptanceFixture(t *testing.T) (context.Context, string, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	return ctx, dsn, pool
}

func proposeNarrativeJudgment(t *testing.T, ctx context.Context, pool *pgxpool.Pool) (shared.ID, shared.ID) {
	t.Helper()
	eid := shared.ID("jat-" + randHex(t))
	e, err := engagement.New(eid, "", "judgment-acceptance-test", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ctx, e); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	jid := shared.ID("jaj-" + randHex(t))
	j, err := judgment.New(jid, eid, judgment.CapRiskNarrative, judgment.SubjectFinding, "f1",
		judgment.RiskNarrativeClaim{Drivers: []string{"kev"}, Priority: 1}, "agent:s1", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewJudgmentRepository(pool).Save(ctx, j); err != nil {
		t.Fatalf("save judgment: %v", err)
	}
	return eid, jid
}

// acceptanceRuntimePool connects as a fresh NOSUPERUSER NOBYPASSRLS login role that may
// only append to audit_log. The role name is random because roles are cluster-wide.
func acceptanceRuntimePool(t *testing.T, ctx context.Context, admin *pgxpool.Pool, dsn string) *pgxpool.Pool {
	t.Helper()
	role := "ja_probe_" + randHex(t)
	password := identityRandomHex(t, 24)
	for _, stmt := range []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "' NOSUPERUSER NOBYPASSRLS",
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT, INSERT ON audit_log TO " + role,
		"GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq TO " + role,
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("create runtime role: %v", err)
		}
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect runtime role: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		bg := context.Background()
		_, _ = admin.Exec(bg, "DROP OWNED BY "+role)
		_, _ = admin.Exec(bg, "DROP ROLE IF EXISTS "+role)
	})
	return pool
}

func pgAcceptanceEntry(actor string, eid, jid shared.ID) ports.AuditEntry {
	return ports.AuditEntry{
		Actor: actor, Action: ports.JudgmentAcceptedAction, Target: jid.String(),
		Metadata: map[string]string{
			"idempotency_key": "judgment.accepted:" + jid.String() + ":2",
			"engagement":      eid.String(),
			"state":           string(judgment.StateConfirmed),
		},
		At: time.Now().UTC().Truncate(time.Microsecond),
	}
}

func pendingAcceptances(t *testing.T, ctx context.Context, repo *JudgmentRepository, eid shared.ID) []ports.PendingJudgmentAudit {
	t.Helper()
	all, err := repo.ListPendingJudgmentAudits(ctx, eid)
	if err != nil {
		t.Fatalf("list pending: %v", err)
	}
	var out []ports.PendingJudgmentAudit
	for _, p := range all {
		if p.Kind == ports.JudgmentAcceptanceAudit {
			out = append(out, p)
		}
	}
	return out
}

func storedJudgment(t *testing.T, ctx context.Context, repo *JudgmentRepository, eid shared.ID) judgment.Judgment {
	t.Helper()
	list, err := repo.ListByEngagement(ctx, eid)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListByEngagement: %+v err=%v", list, err)
	}
	return list[0]
}

// An acceptance commits state and its audit obligation in one transaction. The
// obligation survives a new connection pool, a duplicate delivery adds one audit row,
// and only an acceptance acknowledgement completes it.
func TestJudgmentAcceptanceAuditCommitDeliverAcknowledge(t *testing.T) {
	ctx, dsn, pool := acceptanceFixture(t)
	repo := NewJudgmentRepository(pool)
	eid, jid := proposeNarrativeJudgment(t, ctx, pool)
	entry := pgAcceptanceEntry("human:bob", eid, jid)
	entry.Metadata["evidence_id"] = "ev-" + randHex(t)

	got, err := repo.SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 1, entry)
	if err != nil {
		t.Fatalf("SetAcceptedStateWithAudit: %v", err)
	}
	if got.Version != 2 || got.State != judgment.StateConfirmed || got.VerifiedBy != "" || got.VerdictRationale != "" {
		t.Fatalf("result = %#v", got)
	}

	// A restarted process sees the same obligation.
	reconnect := func() *pgxpool.Pool {
		t.Helper()
		p, err := Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("reconnect: %v", err)
		}
		t.Cleanup(p.Close)
		return p
	}
	pool2 := reconnect()
	repo2 := NewJudgmentRepository(pool2)
	checkAcceptance := func(r *JudgmentRepository, wantPending bool) {
		t.Helper()
		saved, pending, err := r.AcceptanceAudit(ctx, eid, jid, got.Version)
		if err != nil || pending != wantPending || saved.Actor != entry.Actor || saved.Action != entry.Action ||
			saved.Target != entry.Target || !saved.At.Equal(entry.At) || !maps.Equal(saved.Metadata, entry.Metadata) {
			t.Fatalf("AcceptanceAudit = %#v, pending=%v, err=%v, want %#v, pending=%v", saved, pending, err, entry, wantPending)
		}
	}
	checkAcceptance(repo2, true)
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		eid, jid shared.ID
		version  int
	}{
		{"tenant", shared.WithTenant(ctx, "other-tenant"), eid, jid, got.Version},
		{"engagement", ctx, "other-" + eid, jid, got.Version},
		{"judgment", ctx, eid, "other-" + jid, got.Version},
		{"version", ctx, eid, jid, got.Version - 1},
	} {
		if _, _, err := repo2.AcceptanceAudit(tc.ctx, tc.eid, tc.jid, tc.version); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("AcceptanceAudit with wrong %s = %v, want ErrNotFound", tc.name, err)
		}
	}
	pending := pendingAcceptances(t, ctx, repo2, eid)
	if len(pending) != 1 {
		t.Fatalf("pending acceptances after restart = %d, want 1", len(pending))
	}
	p := pending[0]
	if p.JudgmentID != jid || p.Version != 2 || p.EngagementID != eid || p.Entry.Actor != "human:bob" ||
		p.Entry.Action != ports.JudgmentAcceptedAction || p.Entry.Metadata["idempotency_key"] != entry.Metadata["idempotency_key"] {
		t.Fatalf("pending entry = %#v", p)
	}
	if stored := storedJudgment(t, ctx, repo2, eid); stored.Version != 2 || stored.State != judgment.StateConfirmed || stored.VerifiedBy != "" {
		t.Fatalf("stored = %#v", stored)
	}

	// Delivery twice through the real idempotent audit log writes one row. RecordOnce
	// dedupes on the tenant chain, which needs the production posture: a role that cannot
	// bypass RLS (CheckRLSRuntimeRole refuses to serve otherwise).
	audit := NewAuditLog(acceptanceRuntimePool(t, ctx, pool, dsn))
	for i := 0; i < 2; i++ {
		if err := audit.RecordOnce(ctx, p.Entry); err != nil {
			t.Fatalf("RecordOnce %d: %v", i+1, err)
		}
	}
	var rows int
	if err := pool2.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND idempotency_key=$2`,
		ports.JudgmentAcceptedAction, entry.Metadata["idempotency_key"]).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("audit rows for acceptance = %d err=%v, want 1", rows, err)
	}

	// The verdict kind does not complete an acceptance obligation.
	if err := repo2.AcknowledgeJudgmentAudit(ctx, ports.JudgmentVerdictAudit, jid, 2); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("verdict ack of an acceptance = %v, want ErrNotFound", err)
	}
	for i := 0; i < 2; i++ {
		if err := repo2.AcknowledgeJudgmentAudit(ctx, ports.JudgmentAcceptanceAudit, jid, 2); err != nil {
			t.Fatalf("acceptance ack %d: %v", i+1, err)
		}
	}
	if n := len(pendingAcceptances(t, ctx, repo2, eid)); n != 0 {
		t.Fatalf("pending after ack = %d, want 0", n)
	}
	checkAcceptance(NewJudgmentRepository(reconnect()), false)
	if _, err := repo2.SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 2, pgAcceptanceEntry("human:carol", eid, jid)); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("accepted a confirmed judgment: %v", err)
	}
}

// A rolled-back attempt names one seal, the committing retry names another. After a
// restart the pending obligation and the delivered audit row carry the retry's evidence
// id, and the rolled-back seal appears nowhere.
func TestJudgmentAcceptanceAuditDeliversTheWinningEvidenceAfterRestart(t *testing.T) {
	ctx, dsn, pool := acceptanceFixture(t)
	repo := NewJudgmentRepository(pool)
	eid, jid := proposeNarrativeJudgment(t, ctx, pool)
	lost := "ev-lost-" + randHex(t)
	winner := "ev-winner-" + randHex(t)

	// First attempt fails and writes nothing (the store refuses its entry), the way a
	// rolled-back attempt leaves no state and no obligation behind.
	first := pgAcceptanceEntry("human:bob", eid, jid)
	first.Metadata["evidence_id"] = lost
	first.Action = "judgment.verdict"
	if _, err := repo.SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 1, first); err == nil {
		t.Fatal("first attempt committed")
	}
	if stored := storedJudgment(t, ctx, repo, eid); stored.Version != 1 || stored.State != judgment.StateProposed {
		t.Fatalf("rolled-back attempt moved the judgment: %#v", stored)
	}

	// Retry by the same reviewer with its own seal commits.
	retry := pgAcceptanceEntry("human:bob", eid, jid)
	retry.Metadata["evidence_id"] = winner
	if _, err := repo.SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 1, retry); err != nil {
		t.Fatalf("retry: %v", err)
	}

	// Restart: a new pool reads the obligation.
	pool2, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	defer pool2.Close()
	repo2 := NewJudgmentRepository(pool2)
	pending := pendingAcceptances(t, ctx, repo2, eid)
	if len(pending) != 1 || pending[0].Entry.Metadata["evidence_id"] != winner {
		t.Fatalf("pending after restart = %#v, want one obligation naming %s", pending, winner)
	}

	audit := NewAuditLog(acceptanceRuntimePool(t, ctx, pool, dsn))
	if err := audit.RecordOnce(ctx, pending[0].Entry); err != nil {
		t.Fatalf("RecordOnce: %v", err)
	}
	var delivered string
	if err := pool2.QueryRow(ctx, `SELECT metadata->>'evidence_id' FROM audit_log WHERE action=$1 AND idempotency_key=$2`,
		ports.JudgmentAcceptedAction, retry.Metadata["idempotency_key"]).Scan(&delivered); err != nil {
		t.Fatalf("read delivered audit row: %v", err)
	}
	if delivered != winner {
		t.Fatalf("delivered audit row names evidence %q, want %q", delivered, winner)
	}
	var lostRows int
	if err := pool2.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE metadata->>'evidence_id'=$1`, lost).Scan(&lostRows); err != nil || lostRows != 0 {
		t.Fatalf("audit rows naming the rolled-back seal = %d err=%v, want 0", lostRows, err)
	}
}

// If the obligation cannot be written, the state change rolls back with it.
func TestJudgmentAcceptanceAuditRollsBackWithoutObligation(t *testing.T) {
	ctx, _, pool := acceptanceFixture(t)
	repo := NewJudgmentRepository(pool)

	t.Run("outbox insert fails", func(t *testing.T) {
		eid, jid := proposeNarrativeJudgment(t, ctx, pool)
		// Occupy the (tenant, judgment, version 2) key so the outbox insert violates the PK
		// after the judgment UPDATE has already run inside the transaction.
		if _, err := pool.Exec(ctx, `INSERT INTO judgment_verdict_audit_status (tenant_id, judgment_id, version, engagement_id, actor, action, target, metadata, occurred_at) VALUES ($1,$2,2,$3,'human:mallory','judgment.verdict',$2,'{}',now())`,
			shared.DefaultTenant.String(), jid.String(), eid.String()); err != nil {
			t.Fatalf("seed conflicting outbox row: %v", err)
		}
		if _, _, err := repo.AcceptanceAudit(ctx, eid, jid, 2); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("AcceptanceAudit for verdict = %v, want ErrNotFound", err)
		}
		if _, err := repo.SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 1, pgAcceptanceEntry("human:bob", eid, jid)); err == nil {
			t.Fatal("acceptance committed although its obligation could not be written")
		}
		if stored := storedJudgment(t, ctx, repo, eid); stored.Version != 1 || stored.State != judgment.StateProposed {
			t.Fatalf("judgment moved without its obligation: %#v", stored)
		}
		if n := len(pendingAcceptances(t, ctx, repo, eid)); n != 0 {
			t.Fatalf("pending acceptances = %d, want 0", n)
		}
	})

	t.Run("non-acceptance action", func(t *testing.T) {
		eid, jid := proposeNarrativeJudgment(t, ctx, pool)
		entry := pgAcceptanceEntry("human:bob", eid, jid)
		entry.Action = "judgment.verdict"
		if _, err := repo.SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 1, entry); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("err = %v, want ErrValidation", err)
		}
		if stored := storedJudgment(t, ctx, repo, eid); stored.Version != 1 || stored.State != judgment.StateProposed {
			t.Fatalf("stored = %#v", stored)
		}
	})

	t.Run("stale version and unknown judgment", func(t *testing.T) {
		eid, jid := proposeNarrativeJudgment(t, ctx, pool)
		if _, err := repo.SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 2, pgAcceptanceEntry("human:bob", eid, jid)); !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("stale version err = %v, want ErrConflict", err)
		}
		if _, err := repo.SetAcceptedStateWithAudit(ctx, eid, "missing-"+jid, 0, judgment.StateConfirmed, 1, pgAcceptanceEntry("human:bob", eid, jid)); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("unknown judgment err = %v, want ErrNotFound", err)
		}
		if n := len(pendingAcceptances(t, ctx, repo, eid)); n != 0 {
			t.Fatalf("pending acceptances = %d, want 0", n)
		}
	})
}

// Two reviewers accepting the same version concurrently: one commits with one
// obligation, the other gets ErrConflict.
func TestJudgmentAcceptanceAuditConcurrentReviewers(t *testing.T) {
	ctx, _, pool := acceptanceFixture(t)
	repo := NewJudgmentRepository(pool)
	for round := 0; round < 10; round++ {
		eid, jid := proposeNarrativeJudgment(t, ctx, pool)
		actors := []string{"human:bob", "human:carol"}
		errs := make([]error, len(actors))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, actor := range actors {
			wg.Add(1)
			go func(i int, actor string) {
				defer wg.Done()
				<-start
				_, errs[i] = repo.SetAcceptedStateWithAudit(ctx, eid, jid, 0, judgment.StateConfirmed, 1, pgAcceptanceEntry(actor, eid, jid))
			}(i, actor)
		}
		close(start)
		wg.Wait()
		winner := ""
		for i, err := range errs {
			switch {
			case err == nil:
				if winner != "" {
					t.Fatalf("round %d: both reviewers committed", round)
				}
				winner = actors[i]
			case errors.Is(err, shared.ErrConflict):
			default:
				t.Fatalf("round %d: unexpected error %v", round, err)
			}
		}
		if winner == "" {
			t.Fatalf("round %d: no reviewer committed: %v", round, errs)
		}
		pending := pendingAcceptances(t, ctx, repo, eid)
		if len(pending) != 1 || pending[0].Entry.Actor != winner {
			t.Fatalf("round %d: pending = %#v, want one entry by %s", round, pending, winner)
		}
		if stored := storedJudgment(t, ctx, repo, eid); stored.Version != 2 {
			t.Fatalf("round %d: version = %d, want 2", round, stored.Version)
		}
	}
}
