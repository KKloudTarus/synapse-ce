package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// RecordOnce must stay idempotent on the legacy v1 global chain when the connection bypasses
// audit_log RLS: a matching replay keeps one row, a changed timestamp is a conflict, and a new
// key adds a row.
func TestAuditRecordOnceDeduplicatesOnGlobalChainWhenRLSInactive(t *testing.T) {
	pool, _ := freshAuditChainPool(t)
	ctx := context.Background()
	var rlsEnforced bool
	if err := pool.QueryRow(ctx, `SELECT row_security_active('audit_log'::regclass)`).Scan(&rlsEnforced); err != nil {
		t.Fatalf("inspect audit RLS: %v", err)
	}
	if rlsEnforced {
		t.Fatal("isolated admin pool must exercise the RLS-bypassing global audit chain")
	}

	tenant := shared.ID("audit-record-once-" + randHex(t))
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant.String()); err != nil {
		t.Fatalf("seed audit tenant: %v", err)
	}
	tenantCtx := shared.WithTenant(ctx, tenant)
	log := NewAuditLog(pool)
	key := "evidence.captured:" + randHex(t)
	entry := ports.AuditEntry{
		Actor:  "system",
		Action: "evidence.captured",
		Target: tenant.String(),
		Metadata: map[string]string{
			"idempotency_key": key,
			"evidence_id":     "evidence-" + randHex(t),
		},
		At: time.Unix(2000, 0).UTC(),
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := log.RecordOnce(tenantCtx, entry); err != nil {
			t.Fatalf("RecordOnce attempt %d: %v", attempt, err)
		}
	}
	var keyed, matching int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE action=$1 AND idempotency_key=$2`,
		entry.Action, key).Scan(&keyed); err != nil {
		t.Fatalf("count keyed audit rows: %v", err)
	}
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE action=$1 AND metadata->>'idempotency_key'=$2`,
		entry.Action, key).Scan(&matching); err != nil {
		t.Fatalf("count matching audit payloads: %v", err)
	}
	if keyed != 1 || matching != 1 {
		t.Fatalf("keyed audit rows = %d, matching payloads = %d, want 1 and 1 after replay", keyed, matching)
	}
	report, err := log.VerifyGlobal(ctx)
	if err != nil || !report.Intact {
		t.Fatalf("global chain report=%+v err=%v", report, err)
	}

	later := entry
	later.At = entry.At.Add(time.Second)
	if err := log.RecordOnce(tenantCtx, later); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("same key with a different timestamp error=%v, want conflict", err)
	}
	other := entry
	other.Metadata = map[string]string{"idempotency_key": key + "-other", "evidence_id": entry.Metadata["evidence_id"]}
	if err := log.RecordOnce(tenantCtx, other); err != nil {
		t.Fatalf("different key RecordOnce: %v", err)
	}
	var rows int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2`,
		entry.Action, entry.Target).Scan(&rows); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if rows != 2 {
		t.Fatalf("audit rows for the target = %d, want 2 after a different key", rows)
	}
}

// A keyed capture replayed after the pool is closed and reopened must keep exactly one evidence
// link and one evidence.captured audit row.
func TestCaptureArtifactOnceReplayAfterPoolReopenLeavesOneAuditRow(t *testing.T) {
	pool, dsn := freshAuditChainPool(t)
	ctx := context.Background()
	var rlsEnforced bool
	if err := pool.QueryRow(ctx, `SELECT row_security_active('audit_log'::regclass)`).Scan(&rlsEnforced); err != nil {
		t.Fatalf("inspect audit RLS: %v", err)
	}
	if rlsEnforced {
		t.Fatal("isolated admin pool must exercise the RLS-bypassing global audit chain")
	}

	tenant := shared.ID("evidence-capture-replay-" + randHex(t))
	engagement := shared.ID("engagement-" + randHex(t))
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant.String()); err != nil {
		t.Fatalf("seed evidence tenant: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,'capture replay')`,
		engagement.String(), tenant.String()); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	tenantCtx := shared.WithTenant(ctx, tenant)
	blobs := blob.NewMemory()
	clock := captureReservationClock{at: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	svc, err := evidenceuc.NewService(NewEvidenceStore(pool), blobs, NewAuditLog(pool), clock, &captureReservationIDs{})
	if err != nil {
		t.Fatalf("build evidence service: %v", err)
	}
	data := []byte("replayed capture payload")
	first, replayed, err := svc.CaptureArtifactOnce(tenantCtx, engagement, "op@example.com", "key-restart", "screenshot", "a.png", data, "note")
	if err != nil {
		t.Fatalf("first capture: %v", err)
	}
	if replayed {
		t.Fatal("first capture reported a replay")
	}

	pool.Close()
	reopened, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("reopen isolated database: %v", err)
	}
	t.Cleanup(reopened.Close)
	svc, err = evidenceuc.NewService(NewEvidenceStore(reopened), blobs, NewAuditLog(reopened),
		captureReservationClock{at: clock.at.Add(time.Hour)}, &captureReservationIDs{})
	if err != nil {
		t.Fatalf("rebuild evidence service: %v", err)
	}
	again, replayed, err := svc.CaptureArtifactOnce(tenantCtx, engagement, "op@example.com", "key-restart", "screenshot", "a.png", data, "note")
	if err != nil {
		t.Fatalf("replayed capture: %v", err)
	}
	if !replayed || again.ID != first.ID {
		t.Fatalf("replay = %s replayed=%v, want %s replayed=true", again.ID, replayed, first.ID)
	}
	var auditRows int
	if err := reopened.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE action='evidence.captured' AND metadata->>'evidence_id'=$1`,
		first.ID.String()).Scan(&auditRows); err != nil {
		t.Fatalf("count capture audit rows: %v", err)
	}
	if auditRows != 1 {
		t.Fatalf("evidence.captured rows = %d, want 1 after replay", auditRows)
	}
	var links int
	if err := reopened.QueryRow(ctx,
		`SELECT count(*) FROM evidence WHERE engagement_id=$1`, engagement.String()).Scan(&links); err != nil {
		t.Fatalf("count evidence links: %v", err)
	}
	if links != 1 {
		t.Fatalf("evidence links = %d, want 1 after replay", links)
	}
	report, err := NewAuditLog(reopened).VerifyGlobal(ctx)
	if err != nil || !report.Intact {
		t.Fatalf("global chain report=%+v err=%v", report, err)
	}
}
