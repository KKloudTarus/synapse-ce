package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestPostgresScanResultSaveIfUnchanged(t *testing.T) {
	ctx, pool := setupTestDB(t)
	store := NewScanResultStore(pool)
	const engagementID = shared.ID("conditional-result")
	const tenantID = shared.ID("conditional-tenant")
	ensureTestTenantAndEngagement(t, ctx, pool, tenantID, engagementID, "", "")
	ctx = shared.WithTenant(ctx, tenantID)
	imports := NewImportedSBOMStore(pool)
	record := importedsbom.Record{
		ID: "active", TenantID: tenantID, EngagementID: engagementID, Filename: "catalog.json", Format: "cyclonedx",
		SpecVersion: "1.4", TargetRef: "catalog", ComponentCount: 1, SHA256: "digest", RawJSON: []byte(`{}`), CreatedAt: time.Now(),
	}
	admitted := record.Metadata()
	// JSONB renders objects in this canonical spacing, so a read-back compares byte for byte.
	older, newer, resumed := []byte(`{"target": "older"}`), []byte(`{"target": "newer"}`), []byte(`{"target": "resumed"}`)

	if wrote, err := store.SaveResultIfUnchanged(ctx, admitted, nil, false, older); err != nil || wrote {
		t.Fatalf("missing active import: wrote=%v err=%v", wrote, err)
	}
	if err := imports.SaveActive(ctx, record); err != nil {
		t.Fatal(err)
	}
	if wrote, err := store.SaveResultIfUnchanged(shared.WithTenant(ctx, "other"), admitted, nil, false, older); !errors.Is(err, shared.ErrValidation) || wrote {
		t.Fatalf("cross-tenant write: wrote=%v err=%v", wrote, err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, admitted, nil, false, older); err != nil || !wrote {
		t.Fatalf("insert into an empty cache: wrote=%v err=%v", wrote, err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, admitted, nil, false, resumed); err != nil || wrote {
		t.Fatalf("absent precondition over an existing row: wrote=%v err=%v", wrote, err)
	}
	// A newer scan writes after the resumed delivery read the older result.
	if err := store.SaveResult(ctx, engagementID, newer); err != nil {
		t.Fatal(err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, admitted, older, true, resumed); err != nil || wrote {
		t.Fatalf("stale precondition: wrote=%v err=%v", wrote, err)
	}
	cached, err := store.LatestResult(ctx, engagementID)
	if err != nil || string(cached) != string(newer) {
		t.Fatalf("cache after a stale conditional write = %s, err=%v", cached, err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, admitted, cached, true, resumed); err != nil || !wrote {
		t.Fatalf("matching precondition: wrote=%v err=%v", wrote, err)
	}
	if cached, err := store.LatestResult(ctx, engagementID); err != nil || string(cached) != string(resumed) {
		t.Fatalf("cache after a matching conditional write = %s, err=%v", cached, err)
	}

	// Hold the publication transaction open while an independent connection
	// exercises the actual upsert, including a change of the import's primary key.
	runner := NewTenantTransactionRunner(pool)
	replacement := record
	replacement.ID = "replacement"
	err = runner.Run(ctx, tenantID, func(publishCtx context.Context) error {
		if wrote, err := store.SaveResultIfUnchanged(publishCtx, admitted, resumed, true, older); err != nil || !wrote {
			t.Fatalf("guarded publication: wrote=%v err=%v", wrote, err)
		}
		for _, change := range []string{"id", "digest"} {
			t.Run(change, func(t *testing.T) {
				next := replacement
				if change == "digest" {
					next.ID, next.SHA256 = record.ID, "different"
				}
				err := runner.RunIndependent(publishCtx, tenantID, func(other context.Context) error {
					tx, _, err := contextTenantTx(other, tenantID)
					if err != nil {
						return err
					}
					if _, err := tx.Exec(other, "SET LOCAL lock_timeout = '150ms'"); err != nil {
						return err
					}
					return imports.SaveActive(other, next)
				})
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
					t.Fatalf("replacement while publication was open = %v, want lock timeout", err)
				}
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := imports.SaveActive(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, admitted, older, true, resumed); err != nil || wrote {
		t.Fatalf("previous identity after replacement: wrote=%v err=%v", wrote, err)
	}
	wrongDigest := replacement.Metadata()
	wrongDigest.SHA256 = "stale"
	if wrote, err := store.SaveResultIfUnchanged(ctx, wrongDigest, older, true, resumed); err != nil || wrote {
		t.Fatalf("wrong digest: wrote=%v err=%v", wrote, err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, replacement.Metadata(), older, true, newer); err != nil || !wrote {
		t.Fatalf("new active identity: wrote=%v err=%v", wrote, err)
	}
}
