package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// All intervals use the writer's monotonic origin, in nanoseconds.
type retentionTrial struct {
	Seed, Repeat                int
	Sweep                       bool
	Service, Transaction, Audit [2]time.Duration
	Batches                     [640][2]time.Duration
}

type measuredRetention struct {
	*TelemetryRepository
	*AuditLog
	start time.Time
	trial *retentionTrial
}

func (m *measuredRetention) RetentionSweep(ctx context.Context, now time.Time) (ports.SweepReport, error) {
	m.trial.Transaction[0] = time.Since(m.start)
	report, err := m.TelemetryRepository.RetentionSweep(ctx, now)
	m.trial.Transaction[1] = time.Since(m.start)
	return report, err
}

func (m *measuredRetention) Record(ctx context.Context, entry ports.AuditEntry) error {
	m.trial.Audit[0] = time.Since(m.start)
	err := m.AuditLog.Record(ctx, entry)
	m.trial.Audit[1] = time.Since(m.start)
	return err
}

func TestTelemetryRetentionMeasurement(t *testing.T) {
	if os.Getenv("SYNAPSE_MEASURE_RETENTION") != "1" {
		t.Skip("opt-in measurement on a disposable PostgreSQL cluster")
	}
	if os.Getenv("SYNAPSE_TEST_DB_DSN") == "" {
		t.Fatal("measurement requires SYNAPSE_TEST_DB_DSN")
	}
	for rep := 1; rep <= 3; rep++ {
		for _, n := range []int{24000, 240000} {
			// Alternate the order so the control does not always run first.
			for _, sweep := range []bool{rep%2 == 0, rep%2 != 0} {
				trial := retentionTrial{Seed: n, Repeat: rep, Sweep: sweep}
				t.Run(fmt.Sprintf("seed=%d/repeat=%d/sweep=%t", n, rep, sweep), trial.run)
			}
		}
	}
}

func (r *retentionTrial) run(t *testing.T) {
	f := newIdentityFixture(t) // Fresh migrated database and restricted runtime role per trial.
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), "local"), 2*time.Minute)
	defer cancel()
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	q := r.Seed / 10
	if _, err := f.admin.Exec(ctx, `INSERT INTO tenants(id,name) VALUES ('local','local')`); err != nil {
		t.Fatal(err)
	}
	err := WithContextTenant(ctx, f.runtime, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO telemetry_events
			(tenant_id,host_id,asset_id,agent_id,class,seq,idx,sample_rate,event,observed_at,tier)
			SELECT 'local','source-'||(j%32),'asset-'||(j%32),'agent-'||(j%32),'process',
			       j+1,(g-1)%10,1,jsonb_build_object('kind','inventory','ordinal',g,'source','local'),
			       CASE WHEN g <= 2*$1::int THEN $2::timestamptz + (g-$1)*interval '1 ms'
			            ELSE $3::timestamptz + (g-4*$1)*interval '1 ms' END,
			       CASE WHEN g > $1 AND g <= 2*$1 THEN 'warm' ELSE 'hot' END
			FROM (SELECT g,(g-1)/10 AS j FROM generate_series(1,$1::int*10) g) s ORDER BY g`,
			q, now.Add(-2*time.Hour), now.Add(-time.Hour))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// A separate pool keeps the prepared insert session out of the service.
	writer, err := Connect(ctx, f.runtime.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	batch := func(host string, seq int) error {
		return WithContextTenant(ctx, writer, func(tx pgx.Tx) error {
			for idx := range 8 {
				tag, err := tx.Exec(ctx, `INSERT INTO telemetry_events
					(tenant_id,host_id,asset_id,agent_id,class,seq,idx,sample_rate,event,observed_at,tier)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'hot')
					ON CONFLICT (tenant_id,host_id,class,seq,idx) DO NOTHING`,
					"local", host, "asset-new", "agent-new", "process", seq, idx, 1, `{"kind":"inventory","source":"local"}`, now)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 1 {
					return fmt.Errorf("missing insert %s/%d/%d", host, seq, idx)
				}
			}
			return nil
		})
	}
	for i := 1; i <= 16; i++ {
		if err := batch("warmup", i); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{"VACUUM (ANALYZE) telemetry_events", "CHECKPOINT"} {
		if _, err := f.admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	r.check(t, ctx, f, now, false)
	m := &measuredRetention{TelemetryRepository: NewTelemetryRepository(f.runtime, time.Hour, 2*time.Hour), AuditLog: f.audit, trial: r}
	svc, err := telemetry.NewService(m, m, aupTestClock{now: now}, 8)
	if err != nil {
		t.Fatal(err)
	}

	m.start = time.Now().Add(1200 * time.Millisecond)
	done := make(chan error, 1)
	go func() {
		time.Sleep(time.Until(m.start))
		for i := range r.Batches {
			r.Batches[i][0] = time.Since(m.start)
			err := batch("fresh", i+1)
			r.Batches[i][1] = time.Since(m.start)
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	var report ports.SweepReport
	if r.Sweep {
		time.Sleep(time.Until(m.start.Add(3 * time.Millisecond)))
		r.Service[0] = time.Since(m.start)
		report, err = svc.Sweep(ctx)
		r.Service[1] = time.Since(m.start)
	}
	writerErr := <-done
	data, marshalErr := json.Marshal(r)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	t.Logf("retention_trial=%s", data)
	if writerErr != nil || err != nil {
		t.Fatalf("writer: %v, sweep: %v", writerErr, err)
	}
	if r.Sweep && report != (ports.SweepReport{At: now, Expired: int64(q), WarmDownsampled: int64(q)}) {
		t.Fatalf("unexpected sweep report %+v", report)
	}
	r.check(t, ctx, f, now, true)
	if r.Sweep {
		overlap := 0
		for _, b := range r.Batches {
			if b[0] < r.Service[1] && b[1] > r.Service[0] {
				overlap++
			}
		}
		if overlap == 0 {
			t.Fatal("no writer transaction overlapped the service call")
		}
		t.Logf("service=%s transaction=%s audit=%s overlap=%d", r.Service[1]-r.Service[0],
			r.Transaction[1]-r.Transaction[0], r.Audit[1]-r.Audit[0], overlap)
	}
}

// Enumerate the expected keys by original ordinal, independently of the sweep predicates.
func (r *retentionTrial) check(t *testing.T, ctx context.Context, f *identityFixture, now time.Time, after bool) {
	t.Helper()
	rows, err := f.admin.Query(ctx, `SELECT tenant_id,host_id,class,seq,idx,tier,observed_at FROM telemetry_events
		ORDER BY host_id='fresh',host_id='warmup',seq,idx`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	expect := func(host string, seq, idx int, tier string, at time.Time) {
		t.Helper()
		if !rows.Next() {
			t.Fatalf("missing %s/%d/%d: %v", host, seq, idx, rows.Err())
		}
		var tenant, h, class, got string
		var s, i int
		var observed time.Time
		if err := rows.Scan(&tenant, &h, &class, &s, &i, &got, &observed); err != nil {
			t.Fatal(err)
		}
		if tenant != "local" || h != host || class != "process" || s != seq || i != idx || got != tier || !observed.Equal(at) {
			t.Fatalf("row %d: got %s/%s/%s/%d/%d %s %v, want local/%s/process/%d/%d %s %v", count, tenant, h, class, s, i, got, observed, host, seq, idx, tier, at)
		}
		count++
	}
	q := r.Seed / 10
	swept := after && r.Sweep
	for g := 1; g <= r.Seed; g++ {
		j, idx := (g-1)/10, (g-1)%10
		tier := "hot"
		at := now.Add(-time.Hour + time.Duration(g-4*q)*time.Millisecond)
		if g <= 2*q {
			at = now.Add(-2*time.Hour + time.Duration(g-q)*time.Millisecond)
		}
		switch {
		case g <= q:
			if swept {
				continue
			}
		case g <= 2*q:
			tier = "warm"
		case g <= 4*q && swept:
			if idx%2 == 1 {
				continue
			}
			tier = "warm"
		}
		expect(fmt.Sprintf("source-%d", j%32), j+1, idx, tier, at)
	}
	for i := range 16 * 8 {
		expect("warmup", i/8+1, i%8, "hot", now)
	}
	if after {
		for i := range len(r.Batches) * 8 {
			expect("fresh", i/8+1, i%8, "hot", now)
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatalf("unexpected rows after %d: %v", count, rows.Err())
	}
	entries, err := f.audit.List(ctx, 2)
	if err != nil || len(entries) > 1 || (len(entries) == 1) != swept {
		t.Fatalf("audits=%d, err=%v", len(entries), err)
	}
	if swept {
		e := entries[0]
		if e.Action != "telemetry.retention_sweep" || e.Actor != "system:telemetry-retention" || !e.At.Equal(now) ||
			e.Metadata["expired"] != fmt.Sprint(q) || e.Metadata["warm_downsampled"] != fmt.Sprint(q) {
			t.Fatal("audit does not match the committed sweep")
		}
	}
	t.Logf("after=%t rows=%d audits=%d", after, count, len(entries))
}
