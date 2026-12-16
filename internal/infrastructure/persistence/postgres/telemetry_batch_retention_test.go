package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const retentionRedactionDigest = "0000000000000000000000000000000000000000000000000000000000000000"

type retentionEvent struct {
	name       string
	tenant     shared.ID
	agent      shared.ID
	stream     shared.ID
	sequence   uint64
	receivedAt time.Time
}

func (e retentionEvent) eventID() shared.ID { return shared.ID("evt-" + e.name) }
func (e retentionEvent) digest() string     { return "digest-" + e.name }

func (e retentionEvent) ref() fleetagent.TelemetryReference {
	return fleetagent.TelemetryReference{StreamID: e.stream, Epoch: 1, Sequence: e.sequence, EventID: e.eventID(), Digest: e.digest()}
}

type batchRetentionFixture struct {
	detectionProvenancePostgresFixture
	repo        *TelemetryTransportRepository
	otherAgent  shared.ID
	stream      shared.ID
	cutoff      time.Time
	detectionNo int
}

func newBatchRetentionFixture(t *testing.T) *batchRetentionFixture {
	t.Helper()
	base := newDetectionProvenancePostgresFixture(t) // migrates, seeds both tenants and engagements
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, tenant := range []shared.ID{base.tenant, base.otherTenant} {
			if _, err := base.pool.Exec(ctx, `DELETE FROM telemetry_batch_events WHERE tenant_id=$1`, tenant.String()); err != nil {
				t.Errorf("clean telemetry batch events for %s: %v", tenant, err)
			}
		}
		// Retention obligations may still be pending, and the intent trigger refuses to delete a pending
		// one. The cleanup runs with triggers off, as the base fixture's own cleanup does.
		conn, err := base.pool.Acquire(ctx)
		if err != nil {
			t.Errorf("acquire retention audit cleanup connection: %v", err)
			return
		}
		defer conn.Release()
		if _, err := conn.Exec(ctx, `SET session_replication_role = replica`); err != nil {
			t.Errorf("disable retention audit cleanup triggers: %v", err)
			return
		}
		defer func() {
			if _, err := conn.Exec(ctx, `SET session_replication_role = origin`); err != nil {
				t.Errorf("restore retention audit cleanup triggers: %v", err)
			}
		}()
		for _, tenant := range []shared.ID{base.tenant, base.otherTenant} {
			if _, err := conn.Exec(ctx, `DELETE FROM fleet_audit_intents WHERE tenant_id=$1 AND action=$2`,
				tenant.String(), ports.TelemetryBatchRetentionAuditAction); err != nil {
				t.Errorf("clean telemetry retention audit obligations for %s: %v", tenant, err)
			}
		}
	})
	var now time.Time
	if err := base.pool.QueryRow(context.Background(), `SELECT date_trunc('second', now())`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return &batchRetentionFixture{
		detectionProvenancePostgresFixture: base,
		repo:                               mustNewTelemetryTransportRepository(t, base.pool),
		otherAgent:                         base.agent + "-other",
		stream:                             shared.ID("stream-" + base.detection.String()),
		cutoff:                             now.Add(-24 * time.Hour).UTC(),
	}
}

func (f *batchRetentionFixture) insert(t *testing.T, events ...retentionEvent) {
	t.Helper()
	for _, e := range events {
		if _, err := f.pool.Exec(context.Background(), `INSERT INTO telemetry_batch_events
			(tenant_id,agent_id,stream_id,asset_id,epoch,sequence,event_id,class,digest,redaction_policy_digest,schema_version,payload,observed_at,received_at)
			VALUES ($1,$2,$3,$4,1,$5,$6,'process',$7,$8,1,'\x01',$9,$10)`,
			e.tenant.String(), e.agent.String(), e.stream.String(), f.asset.String(), int64(e.sequence), e.eventID().String(), e.digest(),
			retentionRedactionDigest, e.receivedAt, e.receivedAt); err != nil {
			t.Fatalf("insert batch event %s: %v", e.name, err)
		}
	}
}

// reference records a received provenance transition in tenant that cites refs, the way a detection
// admission does: telemetry_refs is the JSON encoding of []fleetagent.TelemetryReference.
func (f *batchRetentionFixture) reference(t *testing.T, tenant, engagement, agent shared.ID, status string, refs ...fleetagent.TelemetryReference) {
	t.Helper()
	f.detectionNo++
	encoded, err := json.Marshal(refs)
	if err != nil {
		t.Fatal(err)
	}
	detectionID := fmt.Sprintf("%s-ref-%d", f.detection, f.detectionNo)
	if _, err := f.pool.Exec(context.Background(), `INSERT INTO detection_provenance_transitions
		(tenant_id,engagement_id,detection_id,sequence,kind,status,agent_id,asset_id,telemetry_refs,reason,previous_hash,entry_hash,occurred_at)
		VALUES ($1,$2,$3,1,'received',$4,$5,$6,$7::jsonb,'retention fixture','',$8,now())`,
		tenant.String(), engagement.String(), detectionID, status, agent.String(), f.asset.String(), encoded, "hash-"+detectionID); err != nil {
		t.Fatalf("insert referencing transition: %v", err)
	}
}

// pendingRetentionAudits returns the tenant's undelivered retention audit obligations.
func (f *batchRetentionFixture) pendingRetentionAudits(t *testing.T, tenant shared.ID) []ports.FleetAuditIntent {
	t.Helper()
	pending, err := f.repo.ListPendingFleetAudits(shared.WithTenant(context.Background(), tenant))
	if err != nil {
		t.Fatalf("list pending audits: %v", err)
	}
	var out []ports.FleetAuditIntent
	for _, intent := range pending {
		if intent.Entry.Action == ports.TelemetryBatchRetentionAuditAction {
			out = append(out, intent)
		}
	}
	return out
}

func (f *batchRetentionFixture) remaining(t *testing.T, tenant shared.ID) []string {
	t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT event_id FROM telemetry_batch_events WHERE tenant_id=$1`, tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for i := range ids {
		ids[i] = strings.TrimPrefix(ids[i], "evt-")
	}
	sort.Strings(ids)
	return ids
}

// TestTelemetryBatchRetentionKeepsReferencedAndBoundaryEvents: one step examines at most its
// limit, deletes only unreferenced events received strictly before the cutoff, keeps an event any of
// the tenant's provenance transitions cites (whatever its agent or status), and ignores a citation in
// another tenant and every event of another tenant.
func TestTelemetryBatchRetentionKeepsReferencedAndBoundaryEvents(t *testing.T) {
	f := newBatchRetentionFixture(t)
	ctx := shared.WithTenant(context.Background(), f.tenant)
	at := func(offset time.Duration) time.Time { return f.cutoff.Add(offset) }
	ev := func(name string, tenant, agent shared.ID, seq uint64, received time.Time) retentionEvent {
		return retentionEvent{name: name, tenant: tenant, agent: agent, stream: f.stream, sequence: seq, receivedAt: received}
	}
	expired := ev("expired", f.tenant, f.agent, 1, at(-2*time.Hour))
	citedElsewhere := ev("cited-in-other-tenant", f.tenant, f.agent, 2, at(-90*time.Minute))
	cited := ev("cited", f.tenant, f.agent, 3, at(-time.Hour))
	citedByOtherAgent := ev("cited-by-other-agent", f.tenant, f.agent, 4, at(-30*time.Minute))
	atCutoff := ev("at-cutoff", f.tenant, f.agent, 5, at(0))
	fresh := ev("fresh", f.tenant, f.agent, 6, at(time.Hour))
	otherTenant := ev("other-tenant", f.otherTenant, f.agent, 1, at(-2*time.Hour))
	f.insert(t, expired, citedElsewhere, cited, citedByOtherAgent, atCutoff, fresh, otherTenant)

	f.reference(t, f.tenant, f.engagement, f.agent, "expired", cited.ref())
	f.reference(t, f.tenant, f.engagement, f.otherAgent, "pending", citedByOtherAgent.ref())
	f.reference(t, f.otherTenant, f.otherEngage, f.agent, "complete", citedElsewhere.ref())

	step := func(after ports.TelemetryBatchCursor, limit int) ports.TelemetryBatchExpiryResult {
		t.Helper()
		res, err := f.repo.ExpireBatchEvents(ctx, ports.TelemetryBatchExpiry{Cutoff: f.cutoff, After: after, Limit: limit, AuditAt: f.cutoff.Add(24 * time.Hour)})
		if err != nil {
			t.Fatalf("expire step: %v", err)
		}
		return res
	}

	first := step(ports.TelemetryBatchCursor{}, 2)
	if first.Examined != 2 || first.Deleted != 2 || first.Retained != 0 || first.Done {
		t.Fatalf("first step = %+v, want 2 examined, 2 deleted, not done", first)
	}
	wantNext := ports.TelemetryBatchCursor{ReceivedAt: citedElsewhere.receivedAt, AgentID: f.agent, StreamID: f.stream, Epoch: 1, Sequence: 2, EventID: citedElsewhere.eventID()}
	if !first.Next.Equal(wantNext) {
		t.Fatalf("first cursor = %+v, want %+v", first.Next, wantNext)
	}
	// The deleting step committed its audit obligation with the deletion, and it stays pending until
	// someone delivers it, so the counts survive a failed audit write or a stop after the commit.
	if first.Audit == nil || first.Audit.Entry.Metadata["deleted"] != "2" || first.Audit.Entry.Metadata["examined"] != "2" {
		t.Fatalf("first step audit = %+v, want an obligation for 2 deleted of 2 examined", first.Audit)
	}
	pending := f.pendingRetentionAudits(t, f.tenant)
	if len(pending) != 1 || !ports.SameFleetAuditIntent(pending[0], *first.Audit) {
		t.Fatalf("pending retention audits = %+v, want exactly the first step's obligation %+v", pending, *first.Audit)
	}
	if other := f.pendingRetentionAudits(t, f.otherTenant); len(other) != 0 {
		t.Fatalf("another tenant holds retention audits: %+v", other)
	}
	second := step(first.Next, 2)
	if second.Examined != 2 || second.Deleted != 0 || second.Retained != 2 || second.Done {
		t.Fatalf("second step = %+v, want 2 examined, 2 retained, not done", second)
	}
	if second.Audit != nil || len(f.pendingRetentionAudits(t, f.tenant)) != 1 {
		t.Fatalf("a step that deleted nothing committed an audit obligation: %+v", second.Audit)
	}
	third := step(second.Next, 2)
	if third.Examined != 0 || third.Deleted != 0 || !third.Done || !third.Next.Equal(second.Next) {
		t.Fatalf("third step = %+v, want an empty done step that keeps the cursor %+v", third, second.Next)
	}

	if got, want := f.remaining(t, f.tenant), []string{"at-cutoff", "cited", "cited-by-other-agent", "fresh"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tenant events left = %v, want %v", got, want)
	}
	if got := f.remaining(t, f.otherTenant); len(got) != 1 || got[0] != "other-tenant" {
		t.Fatalf("other tenant events left = %v, want [other-tenant]", got)
	}

	// A new pass from the start meets only the referenced events before the cutoff.
	again := step(ports.TelemetryBatchCursor{}, 10)
	if again.Examined != 2 || again.Deleted != 0 || again.Retained != 2 || !again.Done {
		t.Fatalf("second pass = %+v, want 2 examined, 2 retained, done", again)
	}

	// Delivery acknowledges the obligation; it then leaves the pending set.
	if err := f.repo.AcknowledgeFleetAudit(ctx, first.Audit.ID); err != nil {
		t.Fatalf("acknowledge retention audit: %v", err)
	}
	if left := f.pendingRetentionAudits(t, f.tenant); len(left) != 0 {
		t.Fatalf("acknowledged obligation still pending: %+v", left)
	}
}

// TestTelemetryBatchRetentionExactReplayAuditsEachCommittedBatch: two calls with the same tenant,
// cutoff, starting cursor, audit time and limit, against two expired unreferenced events, each delete
// one event. Each committed batch gets its own obligation, so the durable audit counts equal the rows
// actually deleted, before and after acknowledgement, and a further replay that deletes nothing commits
// no obligation.
func TestTelemetryBatchRetentionExactReplayAuditsEachCommittedBatch(t *testing.T) {
	f := newBatchRetentionFixture(t)
	ctx := shared.WithTenant(context.Background(), f.tenant)
	first := retentionEvent{name: "replay-a", tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: 1, receivedAt: f.cutoff.Add(-2 * time.Hour)}
	second := retentionEvent{name: "replay-b", tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: 2, receivedAt: f.cutoff.Add(-time.Hour)}
	f.insert(t, first, second)

	q := ports.TelemetryBatchExpiry{Cutoff: f.cutoff, Limit: 1, AuditAt: f.cutoff.Add(24 * time.Hour)}
	step := func() ports.TelemetryBatchExpiryResult {
		t.Helper()
		res, err := f.repo.ExpireBatchEvents(ctx, q)
		if err != nil {
			t.Fatalf("expire step: %v", err)
		}
		return res
	}
	// durableDeleted sums the deleted counts of every retention obligation the tenant holds, delivered
	// or not, read from the table so an acknowledgement does not hide one.
	durableDeleted := func() (int, int) {
		t.Helper()
		rows, err := f.pool.Query(context.Background(), `SELECT (metadata->>'deleted')::int FROM fleet_audit_intents
			WHERE tenant_id=$1 AND action=$2`, f.tenant.String(), ports.TelemetryBatchRetentionAuditAction)
		if err != nil {
			t.Fatal(err)
		}
		counts, err := pgx.CollectRows(rows, pgx.RowTo[int])
		if err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, c := range counts {
			total += c
		}
		return total, len(counts)
	}

	a := step()
	if a.Deleted != 1 || a.Audit == nil {
		t.Fatalf("first call = %+v, want one deletion with an obligation", a)
	}
	if err := f.repo.AcknowledgeFleetAudit(ctx, a.Audit.ID); err != nil {
		t.Fatalf("acknowledge the first obligation: %v", err)
	}
	b := step()
	if b.Deleted != 1 || b.Audit == nil {
		t.Fatalf("exact replay = %+v, want the second event deleted with an obligation", b)
	}
	if b.Audit.ID == a.Audit.ID {
		t.Fatalf("two committed batches share the obligation %q", a.Audit.ID)
	}
	if b.Next.Equal(a.Next) {
		t.Fatalf("two committed batches report the same end position %+v", a.Next)
	}
	if got := f.remaining(t, f.tenant); len(got) != 0 {
		t.Fatalf("events left = %v, want none", got)
	}
	if deleted, n := durableDeleted(); deleted != 2 || n != 2 {
		t.Fatalf("durable retention audits = %d obligations counting %d deletions, want 2 counting 2", n, deleted)
	}
	pending := f.pendingRetentionAudits(t, f.tenant)
	if len(pending) != 1 || !ports.SameFleetAuditIntent(pending[0], *b.Audit) {
		t.Fatalf("pending retention audits = %+v, want only the replay's obligation", pending)
	}

	if c := step(); c.Deleted != 0 || c.Audit != nil {
		t.Fatalf("replay with nothing left = %+v, want no deletion and no obligation", c)
	}
	if err := f.repo.AcknowledgeFleetAudit(ctx, b.Audit.ID); err != nil {
		t.Fatalf("acknowledge the replay's obligation: %v", err)
	}
	if deleted, n := durableDeleted(); deleted != 2 || n != 2 {
		t.Fatalf("after acknowledgement: %d obligations counting %d deletions, want 2 counting 2", n, deleted)
	}
}

// TestTelemetryBatchRetentionReplayEndingAtARetainedRowAuditsEachBatch: a referenced row C ends two
// different deleting batches. The first call examines A and C and deletes A. B then commits late with
// a received time between A and C, and an exact replay (same cutoff, starting cursor, limit and audit
// time) examines B and C and deletes B. Both calls report the same counts, starting cursor and end
// position. Each still gets its own obligation, so the durable audit counts equal the two deleted rows,
// with the first obligation acknowledged before the replay.
func TestTelemetryBatchRetentionReplayEndingAtARetainedRowAuditsEachBatch(t *testing.T) {
	f := newBatchRetentionFixture(t)
	ctx := shared.WithTenant(context.Background(), f.tenant)
	a := retentionEvent{name: "retained-end-a", tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: 1, receivedAt: f.cutoff.Add(-3 * time.Hour)}
	b := retentionEvent{name: "retained-end-b", tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: 2, receivedAt: f.cutoff.Add(-2 * time.Hour)}
	c := retentionEvent{name: "retained-end-c", tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: 3, receivedAt: f.cutoff.Add(-time.Hour)}
	f.insert(t, a, c)
	f.reference(t, f.tenant, f.engagement, f.agent, "pending", c.ref())

	q := ports.TelemetryBatchExpiry{Cutoff: f.cutoff, Limit: 2, AuditAt: f.cutoff.Add(24 * time.Hour)}
	first, err := f.repo.ExpireBatchEvents(ctx, q)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	if first.Examined != 2 || first.Deleted != 1 || first.Retained != 1 || first.Audit == nil {
		t.Fatalf("first call = %+v, want A deleted and C retained with an obligation", first)
	}
	if err := f.repo.AcknowledgeFleetAudit(ctx, first.Audit.ID); err != nil {
		t.Fatalf("acknowledge the first obligation: %v", err)
	}

	f.insert(t, b)
	second, err := f.repo.ExpireBatchEvents(ctx, q)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if second.Examined != 2 || second.Deleted != 1 || second.Retained != 1 || second.Audit == nil {
		t.Fatalf("replay = %+v, want B deleted and C retained with an obligation", second)
	}
	if !second.Next.Equal(first.Next) {
		t.Fatalf("end positions differ (%+v / %+v); the case needs both batches to end at C", first.Next, second.Next)
	}
	if first.FirstDeleted.EventID != a.eventID() || second.FirstDeleted.EventID != b.eventID() {
		t.Fatalf("deleted rows = %s / %s, want %s / %s", first.FirstDeleted.EventID, second.FirstDeleted.EventID, a.eventID(), b.eventID())
	}
	if second.Audit.ID == first.Audit.ID {
		t.Fatalf("two deleting batches ending at one retained row share the obligation %q", first.Audit.ID)
	}
	if got := f.remaining(t, f.tenant); len(got) != 1 || got[0] != c.name {
		t.Fatalf("events left = %v, want only %s", got, c.name)
	}
	if deleted, n := f.durableRetentionDeleted(t); deleted != 2 || n != 2 {
		t.Fatalf("durable retention audits = %d obligations counting %d deletions, want 2 counting 2", n, deleted)
	}
	if err := f.repo.AcknowledgeFleetAudit(ctx, second.Audit.ID); err != nil {
		t.Fatalf("acknowledge the replay's obligation: %v", err)
	}
	if deleted, n := f.durableRetentionDeleted(t); deleted != 2 || n != 2 {
		t.Fatalf("after acknowledgement: %d obligations counting %d deletions, want 2 counting 2", n, deleted)
	}
}

// durableRetentionDeleted sums the deleted counts of every retention obligation the tenant holds,
// delivered or not, read from the table so an acknowledgement does not hide one.
func (f *batchRetentionFixture) durableRetentionDeleted(t *testing.T) (int, int) {
	t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT (metadata->>'deleted')::int FROM fleet_audit_intents
		WHERE tenant_id=$1 AND action=$2`, f.tenant.String(), ports.TelemetryBatchRetentionAuditAction)
	if err != nil {
		t.Fatal(err)
	}
	counts, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, c := range counts {
		total += c
	}
	return total, len(counts)
}

func TestTelemetryBatchRetentionValidatesTheStep(t *testing.T) {
	f := newBatchRetentionFixture(t)
	auditAt := f.cutoff.Add(24 * time.Hour)
	for name, q := range map[string]ports.TelemetryBatchExpiry{
		"no cutoff":     {Limit: 1, AuditAt: auditAt},
		"no audit time": {Cutoff: f.cutoff, Limit: 1},
		"zero limit":    {Cutoff: f.cutoff, AuditAt: auditAt},
		"above limit":   {Cutoff: f.cutoff, Limit: ports.MaxTelemetryBatchExpiryLimit + 1, AuditAt: auditAt},
	} {
		if _, err := f.repo.ExpireBatchEvents(shared.WithTenant(context.Background(), f.tenant), q); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%s: err = %v, want validation", name, err)
		}
	}
	if _, err := f.repo.ExpireBatchEvents(context.Background(), ports.TelemetryBatchExpiry{Cutoff: f.cutoff, Limit: 1, AuditAt: auditAt}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no tenant: err = %v, want validation", err)
	}
}

func TestTelemetryBatchRetentionRejectsStaleSnapshots(t *testing.T) {
	f := newBatchRetentionFixture(t)
	ctx := shared.WithTenant(t.Context(), f.tenant)
	cfg := f.pool.Config()
	cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := mustNewTelemetryTransportRepository(t, pool)
	event := retentionEvent{name: "expired", tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: 1, receivedAt: f.cutoff.Add(-time.Hour)}
	f.insert(t, event)
	_, err = repo.ExpireBatchEvents(ctx, ports.TelemetryBatchExpiry{Cutoff: f.cutoff, Limit: 1, AuditAt: f.cutoff.Add(24 * time.Hour)})
	if err == nil || !strings.Contains(err.Error(), "requires read committed") || len(f.remaining(t, f.tenant)) != 1 {
		t.Fatalf("expiry must leave the event intact under repeatable read, got %v", err)
	}
	status, err := repo.ResolveTelemetryReferences(ctx, f.agent, f.asset, retentionRedactionDigest, []fleetagent.TelemetryReference{event.ref()})
	if err == nil || !strings.Contains(err.Error(), "requires read committed") || status == ports.TelemetryReferencesDurable {
		t.Fatalf("resolution under repeatable read = %s, %v", status, err)
	}
}

func TestTelemetryBatchRetentionOrdersAgainstAdmission(t *testing.T) {
	for _, first := range []string{"admission", "expiry"} {
		t.Run(first, func(t *testing.T) {
			f := newBatchRetentionFixture(t)
			ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), f.tenant), 15*time.Second)
			defer cancel()
			provenance := mustNewDetectionProvenanceRepository(t, f.pool)
			current, received := f.admission(t)
			ref := received.TelemetryRefs[0]
			if _, err := f.pool.Exec(ctx, `INSERT INTO telemetry_batch_events
				(tenant_id,agent_id,stream_id,asset_id,epoch,sequence,event_id,class,digest,redaction_policy_digest,schema_version,payload,observed_at,received_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,'process',$8,$9,1,'\x01',$10,$10)`,
				f.tenant, f.agent, ref.StreamID, f.asset, ref.Epoch, ref.Sequence, ref.EventID, ref.Digest,
				retentionRedactionDigest, f.cutoff.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}

			// Observe the actual wait chain. A statement finishing before its blocker commits is a failure.
			waiter := func(pid int, done <-chan struct{}) int {
				t.Helper()
				for {
					var blocked int
					if err := f.pool.QueryRow(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
						WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))`, pid).Scan(&blocked); err != nil {
						t.Fatal(err)
					}
					if blocked != 0 {
						return blocked
					}
					select {
					case <-done:
						return 0
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-time.After(10 * time.Millisecond):
					}
				}
			}

			expired, admitted := make(chan struct{}), make(chan struct{})
			var expiredEarly, admittedEarly bool
			var result ports.TelemetryBatchExpiryResult
			var expiryErr, admissionErr error
			err := NewTenantTransactionRunner(f.pool).Run(ctx, f.tenant, func(held context.Context) error {
				tx := held.Value(tenantTransactionKey{}).(tenantTransaction).tx
				if first == "admission" {
					if err := provenance.AdmitPending(held, current, received); err != nil {
						return err
					}
				} else {
					// Stop DELETE after it has taken its snapshot and found no references.
					if _, err := tx.Exec(ctx, `SELECT 1 FROM telemetry_batch_events WHERE tenant_id=$1 FOR UPDATE`, f.tenant); err != nil {
						return err
					}
				}
				go func() {
					defer close(expired)
					result, expiryErr = f.repo.ExpireBatchEvents(ctx, ports.TelemetryBatchExpiry{
						Cutoff: f.cutoff, Limit: 1, AuditAt: f.cutoff.Add(24 * time.Hour),
					})
				}()
				expiryPID := waiter(int(tx.Conn().PgConn().PID()), expired)
				expiredEarly = expiryPID == 0
				if first == "expiry" {
					go func() {
						defer close(admitted)
						admissionErr = provenance.AdmitPending(ctx, current, received)
					}()
					admittedEarly = waiter(expiryPID, admitted) == 0
				} else {
					// Resolution must reuse the shared lock even with an exclusive waiter queued.
					status, err := f.repo.ResolveTelemetryReferences(held, f.agent, f.asset, retentionRedactionDigest, received.TelemetryRefs)
					if err != nil || status != ports.TelemetryReferencesDurable {
						t.Fatalf("resolution during admission = %s, %v", status, err)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			<-expired
			if first == "expiry" {
				<-admitted
			}
			if expiryErr != nil || admissionErr != nil {
				t.Fatalf("expiry error = %v, admission error = %v", expiryErr, admissionErr)
			}
			history, err := provenance.ListTransitions(ctx, f.engagement, f.detection)
			if err != nil || len(history) != 1 || len(history[0].TelemetryRefs) != 1 {
				t.Fatalf("admitted history = %v, %v", history, err)
			}
			status, err := f.repo.ResolveTelemetryReferences(ctx, f.agent, f.asset, retentionRedactionDigest, history[0].TelemetryRefs)
			if err != nil {
				t.Fatal(err)
			}
			deleted, intents := f.durableRetentionDeleted(t)
			wantDeleted, wantStatus := 0, ports.TelemetryReferencesDurable
			if first == "expiry" {
				wantDeleted, wantStatus = 1, ports.TelemetryReferencesMissing
			}
			if expiredEarly || admittedEarly || result.Deleted != wantDeleted || result.Retained != 1-wantDeleted ||
				deleted != wantDeleted || intents != wantDeleted || status != wantStatus {
				t.Fatalf("expiry committed early=%t, admission committed early=%t, references=%d, retained=%d, deleted=%d, audited=%d in %d intents, resolution=%s",
					expiredEarly, admittedEarly, len(history[0].TelemetryRefs), result.Retained, result.Deleted, deleted, intents, status)
			}
		})
	}
}

func TestTelemetryBatchRetentionLocksOnlyReferencedTenant(t *testing.T) {
	f := newBatchRetentionFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	role := newDetectionProvenanceRLSRole(t, f.detectionProvenancePostgresFixture)
	if _, err := f.pool.Exec(ctx, `GRANT INSERT ON detection_provenance_transitions TO `+role); err != nil {
		t.Fatal(err)
	}
	// A legacy writer only issues INSERT. A second connection must still be able to read
	// references for this tenant and expire events independently for other tenants.
	err := withDetectionProvenanceRLSRole(ctx, f.pool, f.tenant, role, func(tx pgx.Tx) error {
		for i, refs := range []string{"null", "[]", `[{"stream_id":"stream","epoch":1,"sequence":1,"event_id":"event"}]`} {
			if _, err := tx.Exec(ctx, `INSERT INTO detection_provenance_transitions
				(tenant_id,engagement_id,detection_id,sequence,kind,status,telemetry_refs,entry_hash,occurred_at)
				VALUES ($1,$2,$3,1,'received','pending',$4,'hash',now())`,
				f.tenant, f.engagement, fmt.Sprintf("reference-%d", i), refs); err != nil {
				return err
			}
			var exclusive bool
			if err := f.pool.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`,
				telemetryBatchRetentionLock+f.tenant.String()).Scan(&exclusive); err != nil {
				return err
			}
			if exclusive != (i < 2) {
				t.Fatalf("exclusive retention lock acquired=%t for references %s", exclusive, refs)
			}
		}
		var shared, other bool
		if err := f.pool.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1,0)),
			pg_try_advisory_xact_lock(hashtextextended($2,0))`,
			telemetryBatchRetentionLock+f.tenant.String(), telemetryBatchRetentionLock+f.otherTenant.String()).Scan(&shared, &other); err != nil {
			return err
		}
		if !shared || !other {
			t.Fatalf("same tenant reader acquired=%t, other tenant expiry acquired=%t", shared, other)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestTelemetryBatchRetentionOrdersAgainstReferenceResolution: a step and a reference resolution of
// the same tenant exclude each other, so a resolution cannot report an event durable while a step
// deletes it.
func TestTelemetryBatchRetentionOrdersAgainstReferenceResolution(t *testing.T) {
	f := newBatchRetentionFixture(t)
	ctx := shared.WithTenant(context.Background(), f.tenant)
	event := retentionEvent{name: "resolved", tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: 1, receivedAt: f.cutoff.Add(time.Hour)}
	f.insert(t, event)

	hold := func(mode string) (release func()) {
		t.Helper()
		tx, err := f.pool.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(context.Background(), `SELECT `+mode+`(hashtextextended($1,0))`, telemetryBatchRetentionLock+f.tenant.String()); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("hold %s: %v", mode, err)
		}
		return func() { _ = tx.Rollback(context.Background()) }
	}
	resolve := func(timeout time.Duration) (ports.TelemetryReferenceStatus, error) {
		rctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return f.repo.ResolveTelemetryReferences(rctx, f.agent, f.asset, retentionRedactionDigest, []fleetagent.TelemetryReference{event.ref()})
	}
	expire := func(timeout time.Duration) error {
		ectx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		_, err := f.repo.ExpireBatchEvents(ectx, ports.TelemetryBatchExpiry{Cutoff: f.cutoff, Limit: 1, AuditAt: f.cutoff.Add(24 * time.Hour)})
		return err
	}

	release := hold("pg_advisory_xact_lock")
	if _, err := resolve(300 * time.Millisecond); err == nil {
		release()
		t.Fatal("a resolution ran while a retention step held the tenant lock")
	}
	release()
	if status, err := resolve(5 * time.Second); err != nil || status != ports.TelemetryReferencesDurable {
		t.Fatalf("resolution after the step = %q, %v; want durable", status, err)
	}

	release = hold("pg_advisory_xact_lock_shared")
	if err := expire(300 * time.Millisecond); err == nil {
		release()
		t.Fatal("a retention step ran while a resolution held the tenant lock")
	}
	release()
	if err := expire(5 * time.Second); err != nil {
		t.Fatalf("step after the resolution: %v", err)
	}
}

func TestTelemetryBatchEventFootprintCountsTheTable(t *testing.T) {
	f := newBatchRetentionFixture(t)
	f.insert(t, retentionEvent{name: "footprint", tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: 1, receivedAt: f.cutoff})
	if _, err := f.pool.Exec(context.Background(), `ANALYZE telemetry_batch_events`); err != nil {
		t.Fatal(err)
	}
	fp, err := f.repo.BatchEventFootprint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fp.Rows < 1 || fp.Bytes <= 0 || fp.BatchEventRows != fp.Rows || fp.BatchEventBytes != fp.Bytes {
		t.Fatalf("footprint = %+v, want at least one row, positive bytes, and the batch share equal to the totals", fp)
	}
}

// TestTelemetryFootprintCountsEachRelationOnce drives the default store Footprint with a populated
// batch table. The totals are the sum of telemetry_events and telemetry_batch_events, each read once
// from the catalog, and the batch share equals the batch relation alone.
func TestTelemetryFootprintCountsEachRelationOnce(t *testing.T) {
	f := newBatchRetentionFixture(t)
	ctx := context.Background()
	for seq := uint64(1); seq <= 3; seq++ {
		f.insert(t, retentionEvent{name: fmt.Sprintf("footprint-%d", seq), tenant: f.tenant, agent: f.agent, stream: f.stream, sequence: seq, receivedAt: f.cutoff})
	}
	if _, err := f.pool.Exec(ctx, `ANALYZE telemetry_events, telemetry_batch_events`); err != nil {
		t.Fatal(err)
	}
	var eventRows, eventBytes, batchRows, batchBytes int64
	if err := f.pool.QueryRow(ctx, `SELECT GREATEST(reltuples, 0)::bigint, pg_total_relation_size(oid)
		FROM pg_class WHERE oid = 'telemetry_events'::regclass`).Scan(&eventRows, &eventBytes); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT GREATEST(reltuples, 0)::bigint, pg_total_relation_size(oid)
		FROM pg_class WHERE oid = 'telemetry_batch_events'::regclass`).Scan(&batchRows, &batchBytes); err != nil {
		t.Fatal(err)
	}
	if batchRows < 3 || batchBytes <= 0 {
		t.Fatalf("batch relation = %d rows, %d bytes; want the three seeded rows counted", batchRows, batchBytes)
	}
	fp, err := NewTelemetryRepository(f.pool, time.Hour, 2*time.Hour).Footprint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := ports.TelemetryFootprint{
		Rows: eventRows + batchRows, Bytes: eventBytes + batchBytes,
		BatchEventRows: batchRows, BatchEventBytes: batchBytes,
	}
	if fp != want {
		t.Fatalf("footprint = %+v, want %+v (each relation counted once)", fp, want)
	}
}

// TestTelemetryBatchRetentionDefaultsReceivedAtToInsertTime: an insert that names no received_at,
// as a binary from before migration 0290 does, gets the server's time.
func TestTelemetryBatchRetentionDefaultsReceivedAtToInsertTime(t *testing.T) {
	f := newBatchRetentionFixture(t)
	if _, err := f.pool.Exec(context.Background(), `INSERT INTO telemetry_batch_events
		(tenant_id,agent_id,stream_id,asset_id,epoch,sequence,event_id,class,digest,schema_version,payload,observed_at)
		VALUES ($1,$2,$3,$4,1,1,'evt-default','process','digest',1,'\x01','2001-01-01T00:00:00Z')`,
		f.tenant.String(), f.agent.String(), f.stream.String(), f.asset.String()); err != nil {
		t.Fatal(err)
	}
	var seconds int64
	if err := f.pool.QueryRow(context.Background(), `SELECT EXTRACT(EPOCH FROM now() - received_at)::bigint
		FROM telemetry_batch_events WHERE tenant_id=$1 AND event_id='evt-default'`, f.tenant.String()).Scan(&seconds); err != nil {
		t.Fatal(err)
	}
	if lag := time.Duration(seconds) * time.Second; lag < 0 || lag > time.Minute {
		t.Fatalf("received_at is %s before now, want the insert time and not observed_at", lag)
	}
}

// TestTelemetryBatchExpiryReadsReferencesOncePerStep runs one complete expiry step under a role that
// RLS applies to, against a tenant whose transitions hold many references that match no examined
// event. The step must read the tenant's transitions once, not once per examined row, and must still
// keep the one examined event a transition references.
func TestTelemetryBatchExpiryReadsReferencesOncePerStep(t *testing.T) {
	f := newBatchRetentionFixture(t)
	ctx := context.Background()
	role := newDetectionProvenanceRLSRole(t, f.detectionProvenancePostgresFixture)
	if _, err := f.pool.Exec(ctx, `GRANT SELECT, DELETE ON telemetry_batch_events TO `+role); err != nil {
		t.Fatalf("grant the RLS role: %v", err)
	}

	const window, misses, perTransition = 200, 2000, 100
	expired := make([]retentionEvent, 0, window)
	fresh := make([]retentionEvent, 0, window)
	for i := 0; i < window; i++ {
		expired = append(expired, retentionEvent{
			name: fmt.Sprintf("once-expired-%d", i), tenant: f.tenant, agent: f.agent, stream: f.stream,
			sequence: uint64(i + 1), receivedAt: f.cutoff.Add(-time.Hour + time.Duration(i)*time.Millisecond),
		})
		fresh = append(fresh, retentionEvent{
			name: fmt.Sprintf("once-fresh-%d", i), tenant: f.tenant, agent: f.agent, stream: f.stream,
			sequence: uint64(window + i + 1), receivedAt: f.cutoff.Add(time.Hour + time.Duration(i)*time.Millisecond),
		})
	}
	f.insert(t, expired...)
	f.insert(t, fresh...)
	// Same-tenant references to events that do not exist: every comparison against the window misses.
	for i := 0; i < misses/perTransition; i++ {
		refs := make([]fleetagent.TelemetryReference, 0, perTransition)
		for j := 0; j < perTransition; j++ {
			n := i*perTransition + j
			refs = append(refs, fleetagent.TelemetryReference{
				StreamID: f.stream, Epoch: 2, Sequence: uint64(n + 1),
				EventID: shared.ID(fmt.Sprintf("evt-absent-%d", n)), Digest: "digest-absent",
			})
		}
		f.reference(t, f.tenant, f.engagement, f.agent, "pending", refs...)
	}
	cited := expired[window/2]
	f.reference(t, f.tenant, f.engagement, f.agent, "pending", cited.ref())
	for _, table := range []string{"telemetry_batch_events", "detection_provenance_transitions"} {
		if _, err := f.pool.Exec(ctx, `ANALYZE `+table); err != nil {
			t.Fatalf("analyze %s: %v", table, err)
		}
	}

	// The step really runs (EXPLAIN ANALYZE executes the delete) and is rolled back afterwards.
	errRollback := errors.New("roll back the measured step")
	var plan []byte
	err := withDetectionProvenanceRLSRole(ctx, f.pool, f.tenant, role, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT row_security_active('telemetry_batch_events')
			AND row_security_active('detection_provenance_transitions')`).Scan(&active); err != nil {
			return fmt.Errorf("read row_security_active: %w", err)
		}
		if !active {
			return errors.New("row security is not active for the measured role")
		}
		if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+expireTelemetryBatchEventsSQL,
			f.tenant.String(), f.cutoff, time.Time{}.UTC(), "", "", int64(0), int64(0), "", window,
		).Scan(&plan); err != nil {
			return fmt.Errorf("explain the expiry step: %w", err)
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("measure the expiry step: %v", err)
	}

	var explained []struct {
		Plan map[string]any `json:"Plan"`
	}
	if err := json.Unmarshal(plan, &explained); err != nil || len(explained) != 1 {
		t.Fatalf("decode plan: %v\n%s", err, plan)
	}
	var transitionScans, deletes []map[string]any
	var walk func(node map[string]any)
	walk = func(node map[string]any) {
		if node["Relation Name"] == "detection_provenance_transitions" {
			transitionScans = append(transitionScans, node)
		}
		if node["Node Type"] == "ModifyTable" && node["Operation"] == "Delete" {
			deletes = append(deletes, node)
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if next, ok := child.(map[string]any); ok {
				walk(next)
			}
		}
	}
	walk(explained[0].Plan)

	if len(transitionScans) == 0 {
		t.Fatalf("the step never reads detection_provenance_transitions: %s", plan)
	}
	for _, scan := range transitionScans {
		if loops, _ := scan["Actual Loops"].(float64); loops != 1 {
			t.Fatalf("the step read detection_provenance_transitions %v times in one %s node, want once per step: %s",
				scan["Actual Loops"], scan["Node Type"], plan)
		}
	}
	if len(deletes) != 1 {
		t.Fatalf("found %d delete nodes, want 1: %s", len(deletes), plan)
	}
	if rows, _ := deletes[0]["Actual Rows"].(float64); rows != window-1 {
		t.Fatalf("the step deleted %v of %d expired events, want all but the referenced %s: %s",
			deletes[0]["Actual Rows"], window, cited.name, plan)
	}
}
