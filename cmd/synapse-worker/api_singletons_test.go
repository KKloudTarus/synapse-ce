package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationsender"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
)

// TestControlComposesTheAPISingletons: under SYNAPSE_SINGLETON_OWNER=control the control worker builds
// the identity cleanup, the fleet audit reconciliation and, unless the agent block already did, the
// approval sweeper.
func TestControlComposesTheAPISingletons(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := postgres.MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	cfg := config.Load()
	cfg.SingletonOwner = config.SingletonOwnerControl
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sender := notificationsender.New(notificationsender.SMTPConfig{}, time.Second)
	for _, approvalComposed := range []bool{false, true} {
		moved, err := newAPISingletons(cfg, pool, postgres.NewEngagementRepository(pool), postgres.NewJobQueue(pool, idgen.RandomID{}), sender, postgres.NewAuditLog(pool), idgen.SystemClock{}, idgen.RandomID{}, approvalComposed, log)
		if err != nil {
			t.Fatal(err)
		}
		if moved.identityCleanup == nil || moved.fleetAudit == nil || (moved.approvalSweep == nil) != approvalComposed {
			t.Fatalf("approvalComposed=%v: %+v", approvalComposed, moved)
		}
	}
}
