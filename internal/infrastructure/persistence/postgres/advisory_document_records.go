package postgres

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.AdvisoryDocumentStore = (*AdvisoryMaterializer)(nil)

func (m *AdvisoryMaterializer) AdvisoryDocumentRecords(ctx context.Context, sourceID string) (advisory.DocumentRecords, error) {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" {
		return nil, fmt.Errorf("%w: source id is required", shared.ErrValidation)
	}
	records := make(advisory.DocumentRecords)
	// One statement reads both sets, so they reflect the same database snapshot. It decides in the database whether a
	// document still contributes something, as advisory.DocumentRecords.Add does. The advisories of a source can have
	// more than a gigabyte, and an import of one file needs this list too.
	rows, err := m.pool.Query(ctx, `
		WITH stored AS (
			SELECT record_id, normalized_payload->'Advisory' AS advisory, false AS withheld FROM advisory_observations
			WHERE source_id=$1 AND is_current AND NOT absence_retirement
			UNION ALL
			SELECT record_id, data, true FROM advisory_withheld_records WHERE source_id=$1
		), described AS (
			SELECT record_id, advisory, withheld, CASE WHEN jsonb_typeof(advisory->'Documents')='array' THEN advisory->'Documents' END AS documents
			FROM stored OFFSET 0
		)
		SELECT part->>'Document', record_id, coalesce(part->>'Released', ''), coalesce(part->>'SignedBefore',''), coalesce(part->'SignatureVerified'='true', false),
			NOT (withheld OR EXISTS (
				SELECT 1 FROM jsonb_each(contribution) field
				WHERE field.key NOT IN ('ID', 'Documents', 'WithheldConflicts')
				AND field.value NOT IN ('null', '""', '0', 'false', '[]', '{}')))
		FROM described
		CROSS JOIN LATERAL jsonb_array_elements(documents) part
		CROSS JOIN LATERAL (SELECT CASE
			WHEN jsonb_typeof(part->'Advisory')='object' THEN part->'Advisory'
			WHEN part ? 'Advisory' THEN NULL
			WHEN jsonb_array_length(documents)=1 THEN advisory END AS contribution OFFSET 0) contributed
		WHERE part->>'Document' <> '' AND (withheld OR contribution IS NOT NULL)`, sourceID)
	if err != nil {
		return nil, fmt.Errorf("list advisory document records: %w", err)
	}
	var document, recordID, released, signedBefore string
	var verified, retracted bool
	if _, err := pgx.ForEachRow(rows, []any{&document, &recordID, &released, &signedBefore, &verified, &retracted}, func() error {
		record := advisory.DocumentRecord{ID: recordID, Verified: verified}
		if at, err := time.Parse(time.RFC3339Nano, released); err == nil { // otherwise the date is unknown
			record.Released = at.UTC()
		}
		if signedBefore != "" {
			if at, err := time.Parse(time.RFC3339Nano, signedBefore); err == nil {
				record.SignedBefore = at.UTC()
			}
		}
		// Mirror DocumentRecords.Add for a bare listing with a prior signed date.
		record.Retracted = retracted && record.SignedBefore.IsZero()
		if record.Retracted && (!verified || record.Released.IsZero()) {
			return nil
		}
		records[document] = append(records[document], record)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read advisory document records: %w", err)
	}
	return records.Sorted(), nil
}

func (w *MaterializingAdvisoryWriter) DocumentRecords(ctx context.Context) (advisory.DocumentRecords, error) {
	return w.materializer.AdvisoryDocumentRecords(ctx, w.sourceID)
}
