package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// beginCounter counts the transactions a pool opens and the statements it pipelines. pgx starts
// every transaction by sending a BEGIN statement through the query path, so a QueryTracer sees each
// one; a BatchTracer sees every pipelined batch with its queued statements.
type beginCounter struct{ begins, queued atomic.Int64 }

func (c *beginCounter) TraceBatchStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	c.queued.Add(int64(data.Batch.Len()))
	return ctx
}

func (c *beginCounter) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}

func (c *beginCounter) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

func (c *beginCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(data.SQL)), "begin") {
		c.begins.Add(1)
	}
	return ctx
}

func (c *beginCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// TestResolveEngagementOwnerUsesOneTransactionAtAnyRank seeds a fixed directory of tenants and
// moves the owner through early, middle and late positions. Under a NOBYPASSRLS runtime role the
// owner is found at every position in exactly one transaction, and an unknown id is not found.
func TestResolveEngagementOwnerUsesOneTransactionAtAnyRank(t *testing.T) {
	dsn := testDSN(t)
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	admin, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(admin.Close)

	const directory = 1002
	prefix := "owner-probe-" + randHex(t) + "-"
	if _, err := admin.Exec(ctx, `INSERT INTO tenants (id, name)
		SELECT $1 || lpad(n::text, 4, '0'), $1 || lpad(n::text, 4, '0') FROM generate_series(1, $2) AS n`, prefix, directory); err != nil {
		t.Fatalf("seed tenant directory: %v", err)
	}
	engagementID := shared.ID("eng-" + prefix + "owner")
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = admin.Exec(bg, `DELETE FROM engagements WHERE id=$1`, engagementID.String())
		_, _ = admin.Exec(bg, `DELETE FROM tenants WHERE id LIKE $1`, prefix+"%")
	})

	role := "owner_probe_" + randHex(t)
	for _, stmt := range []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD 'owner-probe-password' NOSUPERUSER NOBYPASSRLS",
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT ON tenants, engagements TO " + role,
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("runtime role setup %q: %v", stmt, err)
		}
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = admin.Exec(bg, "DROP OWNED BY "+role)
		_, _ = admin.Exec(bg, "DROP ROLE IF EXISTS "+role)
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = "owner-probe-password"
	counter := &beginCounter{}
	cfg.ConnConfig.Tracer = counter
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect runtime role: %v", err)
	}
	t.Cleanup(runtime.Close)
	repo := NewEngagementRepository(runtime)

	for _, position := range []int{2, 502, 1002} {
		t.Run(fmt.Sprintf("owner at position %d", position), func(t *testing.T) {
			owner := shared.ID(fmt.Sprintf("%s%04d", prefix, position))
			if _, err := admin.Exec(ctx, `DELETE FROM engagements WHERE id=$1`, engagementID.String()); err != nil {
				t.Fatal(err)
			}
			e, err := engagement.New(engagementID, owner, "owner probe", "client", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			if err := NewEngagementRepository(admin).Create(ctx, e); err != nil {
				t.Fatalf("seed engagement: %v", err)
			}
			var rank int64
			if err := admin.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE id <> '' AND id COLLATE "C" <= $1 COLLATE "C"`, owner.String()).Scan(&rank); err != nil {
				t.Fatal(err)
			}
			counter.begins.Store(0)
			counter.queued.Store(0)
			got, err := repo.ResolveEngagementOwner(ctx, engagementID)
			if err != nil || got != owner {
				t.Fatalf("owner = %q, err = %v, want %q", got, err, owner)
			}
			if n := counter.begins.Load(); n != 1 {
				t.Fatalf("owner lookup opened %d transactions, want 1", n)
			}
			// Each probed tenant queues two statements. Doubling batches from the first size probe
			// fewer than 2*rank+first tenants, so an early owner does not pay for a full batch.
			if probed, limit := counter.queued.Load()/2, 2*rank+engagementOwnerFirstProbeBatch; probed >= limit {
				t.Fatalf("owner at directory rank %d probed %d tenants, want fewer than %d", rank, probed, limit)
			}
		})
	}

	t.Run("unknown engagement is not found in one transaction", func(t *testing.T) {
		counter.begins.Store(0)
		got, err := repo.ResolveEngagementOwner(ctx, shared.ID("eng-"+prefix+"missing"))
		if !errors.Is(err, shared.ErrNotFound) || got != "" {
			t.Fatalf("owner = %q, err = %v, want ErrNotFound", got, err)
		}
		if n := counter.begins.Load(); n != 1 {
			t.Fatalf("missing lookup opened %d transactions, want 1", n)
		}
	})

	t.Run("empty id is rejected before any transaction", func(t *testing.T) {
		counter.begins.Store(0)
		if _, err := repo.ResolveEngagementOwner(ctx, ""); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("err = %v, want ErrValidation", err)
		}
		if n := counter.begins.Load(); n != 0 {
			t.Fatalf("empty id opened %d transactions, want 0", n)
		}
	})
}
