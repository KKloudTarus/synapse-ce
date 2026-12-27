package postgres

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A snapshot can repair stale alias ownership without a provider record for
// the released advisory. Recovery must reconcile that revision too.
func TestPublishedSnapshotRecoversAliasRepairs(t *testing.T) {
	for _, split := range []bool{true, false} {
		name := "retirement"
		if split {
			name = "split"
		}
		t.Run(name, func(t *testing.T) {
			f := newAdvisorySnapshotPostgresFixture(t)
			ctx := shared.WithTenant(f.ctx, f.tenantID)
			owner, alias := f.advisoryID(), "GHSA-"+f.suffix
			write := func(source, id string, aliases ...string) {
				t.Helper()
				writer, err := NewMaterializingAdvisoryWriter(ctx, f.pool, source, source, "osv", nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := writer.Upsert(ctx, npmAdvisory(id, aliases, source, "1.0.0")); err != nil {
					t.Fatal(err)
				}
			}
			joining := "joining-" + f.suffix
			write(joining, owner, alias)
			target, child := alias, owner
			if split {
				write("joined-"+f.suffix, alias)
				target, child = owner, alias
			}
			if _, err := f.pool.Exec(ctx, `UPDATE advisory_observations SET is_current=FALSE WHERE source_id=$1`, joining); err != nil {
				t.Fatal(err)
			}
			record := f.record(target, "snapshot")
			record.SyncRunID = f.runID.String()
			fresh, err := f.materializer.PublishSourceSnapshot(ctx, ports.SourceSnapshotPublication{SyncRunID: f.runID, NextCheckpoint: []byte("{}")}, []advisory.ObservationRecord{record})
			if err != nil {
				t.Fatal(err)
			}
			f.published = true
			reader := NewAdvisoryMaterializer(f.pool)
			if _, found, err := reader.PublishedSourceSnapshot(shared.WithTenant(ctx, shared.ID("other-"+f.suffix)), f.runID); err != nil || found {
				t.Fatalf("other tenant found=%t err=%v", found, err)
			}
			receipt, found, err := reader.PublishedSourceSnapshot(ctx, f.runID)
			if err != nil || !found || len(fresh) != 1 || len(receipt.Results) != 1 {
				t.Fatalf("fresh=%v receipt=%v found=%t err=%v", fresh, receipt, found, err)
			}
			want, got := fresh[0], receipt.Results[0]
			if got.Canonical.Advisory.ID != target || got.Revision != want.Revision || got.CreatedRevision != want.CreatedRevision {
				t.Fatalf("root changed from %+v to %+v", want, got)
			}
			expected, replayed := want.Superseded, got.Superseded
			if split {
				expected, replayed = want.Split, got.Split
			}
			if len(expected) != 1 || len(replayed) != 1 || len(got.Split)+len(got.Superseded) != 1 || replayed[0].Canonical.Advisory.ID != child || !replayed[0].CreatedRevision || replayed[0].Revision != expected[0].Revision || replayed[0].ContentHash != expected[0].ContentHash {
				t.Fatalf("expected %s %+v, replayed %+v", name, expected, got)
			}
		})
	}
}
