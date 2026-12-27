package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// A single round returns every snapshot observation plus the other source
// that joins them. The component must be shared, not rebuilt for each ID.
func TestSnapshotConnectionsShareComponent(t *testing.T) {
	var prepared []snapshotPrepared
	var ids []string
	var observations []advisory.Observation
	for i := 0; i < 64; i++ {
		id := fmt.Sprintf("GHSA-%04d", i)
		ids = append(ids, id)
		o := advisory.Observation{SourceID: "snapshot", RecordID: id, Advisory: advisory.Advisory{ID: id}}
		prepared = append(prepared, snapshotPrepared{record: advisory.ObservationRecord{Observation: o}, canonicalIDs: []string{id}})
		observations = append(observations, o)
	}
	bridge := advisory.Observation{SourceID: "other", RecordID: ids[0], Advisory: advisory.Advisory{ID: ids[0], Aliases: ids[1:]}}
	observations = append(observations, bridge)
	rows := &snapshotConnectionRows{observations: observations}
	connected, _, err := loadSnapshotConnections(context.Background(), rows, prepared, ids)
	if err != nil {
		t.Fatal(err)
	}
	for i, group := range connected {
		if len(group) != len(observations) || &group[0] != &connected[0][0] {
			t.Fatalf("member %d has a separate or incomplete component", i)
		}
	}
	// Another source naming an ID cannot stand in for the just-written member.
	rows.observations = observations[1:]
	if _, _, err := loadSnapshotConnections(context.Background(), rows, prepared, ids); err == nil {
		t.Fatal("missing snapshot member accepted")
	}
}

type snapshotConnectionRows struct {
	pgx.Tx
	observations []advisory.Observation
}

func (q *snapshotConnectionRows) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return &snapshotObservationRows{observations: q.observations}, nil
}

type snapshotObservationRows struct {
	pgx.Rows
	observations []advisory.Observation
}

func (r *snapshotObservationRows) Next() bool { return len(r.observations) > 0 }
func (r *snapshotObservationRows) Scan(dest ...any) error {
	raw, err := json.Marshal(r.observations[0])
	r.observations = r.observations[1:]
	*dest[0].(*[]byte) = raw
	return err
}
func (*snapshotObservationRows) Close()                        {}
func (*snapshotObservationRows) Err() error                    { return nil }
func (*snapshotObservationRows) CommandTag() pgconn.CommandTag { return pgconn.CommandTag{} }
