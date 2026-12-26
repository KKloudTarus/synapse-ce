package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

func TestRetryAdvisoryDeadlocks(t *testing.T) {
	deadlock := &pgconn.PgError{Code: "40P01"}
	for _, tc := range []struct {
		name         string
		err          error
		untilSuccess int
		wantAttempts int
	}{
		{"retry then succeed", fmt.Errorf("wrapped: %w", deadlock), 2, 3},
		{"retry limit", deadlock, 4, 3},
		{"commit is not retried", advisoryCommitError{deadlock}, 1, 1},
		{"other error is not retried", &pgconn.PgError{Code: "40001"}, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			_, err := retryAdvisoryDeadlocks(context.Background(), func() (advisory.MaterializationResult, error) {
				attempts++
				if attempts > tc.untilSuccess {
					return advisory.MaterializationResult{}, nil
				}
				return advisory.MaterializationResult{}, tc.err
			})
			if attempts != tc.wantAttempts || (err == nil) != (tc.name == "retry then succeed") {
				t.Fatalf("attempts = %d, error = %v", attempts, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	attempts := 0
	_, err := retryAdvisoryDeadlocks(ctx, func() (advisory.MaterializationResult, error) {
		attempts++
		cancel()
		return advisory.MaterializationResult{}, deadlock
	})
	if attempts != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("attempts = %d, error = %v; want canceled", attempts, err)
	}
}

func TestDisplacementLocksCurrentObservation(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	sourceID := "displacement-lock-" + suffix
	alias := "shared-lock-" + suffix
	winnerID, loserID := "GHSA-A-"+suffix, "GHSA-B-"+suffix
	winnerCVE, loserCVE := "CVE-2099-35401", "CVE-2099-35402"
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM advisories WHERE id IN ($1,$2)`, winnerCVE, loserCVE); err != nil {
			t.Error(err)
		}
	})
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, sourceID, "feed", "osv", nil)
	if err != nil {
		t.Fatal(err)
	}
	loser := npmAdvisory(loserID, []string{loserCVE, alias}, "pkg-"+suffix, "1.0.0")
	if err := writer.Upsert(ctx, loser); err != nil {
		t.Fatal(err)
	}
	winner := advisory.ObservationRecord{Observation: advisory.Observation{
		SourceType: "osv", SourceID: sourceID, RecordID: winnerID, Status: advisory.StatusActive,
		Advisory: npmAdvisory(winnerID, []string{winnerCVE, alias}, "pkg-"+suffix, "1.0.0"),
	}}
	normalized, ids, err := normalizeObservationBatch([]advisory.ObservationRecord{winner})
	if err != nil {
		t.Fatal(err)
	}
	mat := NewAdvisoryMaterializer(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := mat.upsertObservation(ctx, tx, normalized[0]); err != nil {
		t.Fatal(err)
	}
	observations, err := mat.loadConnectedObservations(ctx, tx, ids, true)
	if err != nil || len(observations) != 2 {
		t.Fatalf("connected observations = %d, err %v", len(observations), err)
	}
	for _, statement := range []string{
		`UPDATE advisory_observations SET is_current=FALSE WHERE source_id=$1 AND record_id=$2 AND is_current`,
		`DELETE FROM advisory_observations WHERE source_id=$1 AND record_id=$2 AND is_current`,
	} {
		contender, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := contender.Exec(ctx, `SET LOCAL lock_timeout = '200ms'`); err != nil {
			_ = contender.Rollback(ctx)
			t.Fatal(err)
		}
		_, err = contender.Exec(ctx, statement, sourceID, loserID)
		_ = contender.Rollback(ctx)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("concurrent mutation error = %v, want lock timeout", err)
		}
	}
	result, err := mat.materializeConnectedResult(ctx, tx, normalized, ids, false)
	if err != nil || result.Displaced == nil || result.Displaced.RecordID != loserID {
		t.Fatalf("materialize = %+v, err %v, want displaced loser", result, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	loser.Aliases = []string{loserCVE}
	if err := writer.Upsert(ctx, loser); err != nil {
		t.Fatalf("correct loser after displacement: %v", err)
	}
	var current bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM advisory_observations WHERE source_id=$1 AND record_id=$2 AND is_current)`, sourceID, loserID).Scan(&current); err != nil || !current {
		t.Fatalf("corrected observation current = %t, err %v", current, err)
	}
}
