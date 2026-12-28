package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var (
	_ ports.AdvisoryWithheldRecorder = (*AdvisoryMaterializer)(nil)
	_ ports.AdvisoryWithheldStore    = (*AdvisoryRepository)(nil)
)

// RecordWithheldAdvisory keeps a record the materializer refused, replacing any earlier entry for the same
// (source, record), or only what the same document contributed to it if the source has several for one advisory. The advisory is normalized the way the materializer normalizes an observation, so its
// (ecosystem, package) keys match the advisory_affects keys a scan looks up. It is global reference data.
func (r *AdvisoryMaterializer) RecordWithheldAdvisory(ctx context.Context, withheld ports.WithheldAdvisory) error {
	normalized, err := normalizeWithheldAdvisory(withheld)
	if err != nil {
		return err
	}
	tx, err := r.beginWithheldAdvisoryWrite(ctx, normalized.SyncRunID)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := recordWithheldAdvisoryTx(ctx, tx, normalized, false); err != nil {
		return err
	}
	if id := shared.ID(strings.TrimSpace(normalized.SyncRunID)); !id.IsZero() {
		if err := lockActiveSourcesForCommit(ctx, tx, []shared.ID{id}, false); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit withheld advisory %s: %w", normalized.RecordID, err)
	}
	return nil
}

func recordWithheldAdvisoryTx(ctx context.Context, tx pgx.Tx, normalized ports.WithheldAdvisory, displaced bool) error {
	if displaced || normalized.Advisory.Document != "" || len(normalized.Advisory.Documents) > 0 {
		stored, found, err := loadWithheldAdvisory(ctx, tx, normalized.SourceID, normalized.RecordID)
		if err != nil {
			return err
		}
		// A newer refusal can arrive between the alias conflict and this write.
		if found && stored.Advisory.CheckReplacement(normalized.Advisory) != nil {
			return nil
		}
		// What is withheld was refused after the displaced observation had been accepted.
		if displaced && found && len(normalized.Advisory.Documents) == 0 {
			return nil
		}
		normalized = stored.JoinDocuments(normalized)
	}
	return replaceWithheldAdvisory(ctx, tx, normalized)
}

// loadWithheldAdvisory reads the entry of a record that the transaction is about to join and replace. It holds a lock on
// the record until the end of the transaction, because a row lock cannot cover an entry that does not exist yet. Both
// statements go in one round trip.
func loadWithheldAdvisory(ctx context.Context, tx pgx.Tx, sourceID, recordID string) (ports.WithheldAdvisory, bool, error) {
	stored := ports.WithheldAdvisory{SourceID: sourceID, RecordID: recordID}
	var payload []byte
	var batch pgx.Batch
	batch.Queue(`SELECT pg_advisory_xact_lock(hashtextextended('withheld/' || $1::text || '/' || $2::text, 0))`, sourceID, recordID)
	batch.Queue(`SELECT reason, identities, data FROM advisory_withheld_records WHERE source_id=$1 AND record_id=$2`, sourceID, recordID).
		QueryRow(func(row pgx.Row) error { return row.Scan(&stored.Reason, &stored.Identities, &payload) })
	err := tx.SendBatch(ctx, &batch).Close()
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.WithheldAdvisory{}, false, nil
	}
	if err != nil {
		return ports.WithheldAdvisory{}, false, fmt.Errorf("load withheld advisory %s: %w", recordID, err)
	}
	if err := json.Unmarshal(payload, &stored.Advisory); err != nil {
		return ports.WithheldAdvisory{}, false, fmt.Errorf("decode withheld advisory %s: %w", recordID, err)
	}
	return stored, true, nil
}

func replaceWithheldAdvisory(ctx context.Context, tx pgx.Tx, normalized ports.WithheldAdvisory) error {
	payload, err := json.Marshal(normalized.Advisory)
	if err != nil {
		return fmt.Errorf("marshal withheld advisory %s: %w", normalized.RecordID, err)
	}
	ecosystems, packages := withheldPackageKeys(normalized.Advisory)
	if _, err := tx.Exec(ctx, `DELETE FROM advisory_withheld_records WHERE source_id=$1 AND record_id=$2`, normalized.SourceID, normalized.RecordID); err != nil {
		return fmt.Errorf("replace withheld advisory %s: %w", normalized.RecordID, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO advisory_withheld_records(source_id, record_id, reason, identities, data) VALUES($1,$2,$3,$4,$5)`,
		normalized.SourceID, normalized.RecordID, normalized.Reason, normalized.Identities, payload); err != nil {
		return fmt.Errorf("insert withheld advisory %s: %w", normalized.RecordID, err)
	}
	if len(ecosystems) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO advisory_withheld_packages(source_id, record_id, ecosystem, package)
			SELECT $1, $2, k.ecosystem, k.package FROM unnest($3::text[], $4::text[]) AS k(ecosystem, package)`,
			normalized.SourceID, normalized.RecordID, ecosystems, packages); err != nil {
			return fmt.Errorf("index withheld advisory %s: %w", normalized.RecordID, err)
		}
	}
	return nil
}

// clearWithheldDocuments ends the withheld state of what the transaction materialized. An accepted document leaves the
// entry of its record in place while another document of the same advisory is still withheld.
func clearWithheldDocuments(ctx context.Context, tx pgx.Tx, records []advisory.ObservationRecord) error {
	whole := make([]advisory.ObservationRecord, 0, len(records))
	for _, record := range records {
		if record.Observation.Advisory.Document == "" {
			whole = append(whole, record)
			continue
		}
		stored, found, err := loadWithheldAdvisory(ctx, tx, record.Observation.SourceID, record.Observation.RecordID)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		// Check under the existing withheld lock. A stale omission rolls back
		// the entire transaction, including the tentative canonical revision.
		if stored.Advisory.BlocksOmission(record.Observation.Advisory, true) {
			return advisory.ErrStaleDocument
		}
		rest, left := stored.WithoutDocument(record.Observation.Advisory.Document)
		if !left {
			whole = append(whole, record)
			continue
		}
		if err := replaceWithheldAdvisory(ctx, tx, rest); err != nil {
			return err
		}
	}
	return clearWithheldRecords(ctx, tx, whole)
}

// clearWithheldRecords deletes the withheld entry of every record the transaction materialized, so the
// latest outcome of a record decides whether a scan discloses it. One statement per materialization; the
// primary key serves the lookup, and an empty table costs one index probe per record.
func clearWithheldRecords(ctx context.Context, tx pgx.Tx, records []advisory.ObservationRecord) error {
	if len(records) == 0 {
		return nil
	}
	sources := make([]string, 0, len(records))
	ids := make([]string, 0, len(records))
	for _, record := range records {
		sources = append(sources, record.Observation.SourceID)
		ids = append(ids, record.Observation.RecordID)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM advisory_withheld_records w
		USING unnest($1::text[], $2::text[]) AS k(source_id, record_id)
		WHERE w.source_id=k.source_id AND w.record_id=k.record_id`, sources, ids); err != nil {
		return fmt.Errorf("clear withheld advisory records: %w", err)
	}
	return nil
}

// WithheldAdvisories returns every withheld record that names one of the keys, once per record, ordered by
// (source, record) so the result does not depend on the order records were imported. One query per scan,
// served by the (ecosystem, package) index on advisory_withheld_packages.
func (r *AdvisoryRepository) WithheldAdvisories(ctx context.Context, keys []ports.AdvisoryPackageKey) ([]ports.WithheldAdvisory, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	ecosystems := make([]string, 0, len(keys))
	packages := make([]string, 0, len(keys))
	for _, key := range keys {
		ecosystems = append(ecosystems, key.Ecosystem)
		packages = append(packages, key.Package)
	}
	rows, err := r.pool.Query(ctx, `SELECT w.source_id, w.record_id, w.reason, w.identities, w.data
		FROM advisory_withheld_records w
		WHERE (w.source_id, w.record_id) IN (
			SELECT p.source_id, p.record_id
			FROM advisory_withheld_packages p
			JOIN unnest($1::text[], $2::text[]) AS k(ecosystem, package) ON p.ecosystem=k.ecosystem AND p.package=k.package
		)
		ORDER BY w.source_id COLLATE "C", w.record_id COLLATE "C"`, ecosystems, packages)
	if err != nil {
		return nil, fmt.Errorf("list withheld advisories: %w", err)
	}
	defer rows.Close()
	var out []ports.WithheldAdvisory
	for rows.Next() {
		var item ports.WithheldAdvisory
		var payload []byte
		if err := rows.Scan(&item.SourceID, &item.RecordID, &item.Reason, &item.Identities, &payload); err != nil {
			return nil, fmt.Errorf("scan withheld advisory: %w", err)
		}
		if err := json.Unmarshal(payload, &item.Advisory); err != nil {
			return nil, fmt.Errorf("decode withheld advisory %s: %w", item.RecordID, err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list withheld advisories: %w", err)
	}
	return out, nil
}

// A quarantine write runs in a separate transaction after materialization failed.
// Lock the originating run again before replacing any package warnings.
func (r *AdvisoryMaterializer) beginWithheldAdvisoryWrite(ctx context.Context, syncRunID string) (pgx.Tx, error) {
	runID := shared.ID(strings.TrimSpace(syncRunID))
	tenantID, hasTenant := shared.TenantFrom(ctx)
	if !runID.IsZero() && !hasTenant {
		return nil, fmt.Errorf("%w: sync run provenance requires tenant context", shared.ErrValidation)
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, fmt.Errorf("begin withheld advisory write: %w", err)
	}
	if !runID.IsZero() {
		if err := lockActiveAdvisoryRuns(ctx, tx, tenantID, []shared.ID{runID}); err != nil {
			_ = tx.Rollback(ctx)
			return nil, err
		}
	}
	return tx, nil
}

// normalizeWithheldAdvisory trims the source identity, normalizes the advisory as an observation, and
// gives the identities a stable order.
func normalizeWithheldAdvisory(withheld ports.WithheldAdvisory) (ports.WithheldAdvisory, error) {
	withheld.SourceID = strings.TrimSpace(withheld.SourceID)
	withheld.RecordID = strings.TrimSpace(withheld.RecordID)
	withheld.Reason = strings.TrimSpace(withheld.Reason)
	if withheld.SourceID == "" || withheld.RecordID == "" {
		return ports.WithheldAdvisory{}, fmt.Errorf("%w: withheld advisory needs a source and record id", shared.ErrValidation)
	}
	if withheld.Reason == "" {
		withheld.Reason = "unclassified"
	}
	record, err := advisory.ObservationRecord{Observation: advisory.Observation{
		SourceID: withheld.SourceID,
		RecordID: withheld.RecordID,
		Advisory: withheld.Advisory,
		Status:   advisory.StatusActive,
	}}.Normalize()
	if err != nil {
		return ports.WithheldAdvisory{}, fmt.Errorf("%w: withheld advisory %s: %w", shared.ErrValidation, withheld.RecordID, err)
	}
	withheld.Advisory = record.Observation.Advisory
	seen := map[string]struct{}{}
	identities := make([]string, 0, len(withheld.Identities))
	for _, id := range withheld.Identities {
		id = strings.ToUpper(strings.TrimSpace(id))
		if _, dup := seen[id]; id == "" || dup {
			continue
		}
		seen[id] = struct{}{}
		identities = append(identities, id)
	}
	sort.Strings(identities)
	withheld.Identities = identities
	return withheld, nil
}

// withheldPackageKeys lists the distinct (ecosystem, package) keys a normalized advisory names, in the
// order advisory_affects would index them.
func withheldPackageKeys(a advisory.Advisory) (ecosystems, packages []string) {
	seen := map[string]struct{}{}
	for _, affected := range a.Affected {
		if affected.Ecosystem == "" || affected.Package == "" {
			continue
		}
		key := affected.Ecosystem + "\x00" + affected.Package
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		ecosystems = append(ecosystems, affected.Ecosystem)
		packages = append(packages, affected.Package)
	}
	return ecosystems, packages
}
