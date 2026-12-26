package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// findingCols is the SELECT/RETURNING projection scanned by scanFinding.
const findingCols = `id, engagement_id, title, description, severity, cvss_vector, cwe, status, evidence_score, ` +
	`COALESCE(dedup_key, ''), kev, risk_score, created_at, updated_at, sources, confidence, class, scope, ` +
	`reachability, impact, priority, kind, assignee, version, proposed_by, class_reachability, rule_key, ` +
	`COALESCE(advisory_id, ''), COALESCE(occurrence_id, ''), COALESCE(component_fingerprint, ''), ` +
	`COALESCE(fixed_version, ''), COALESCE(detection_state, ''), COALESCE(risk_assessment_id, ''), evaluated_at, data_flow, ` +
	`COALESCE(direct_bumps, ''), COALESCE(public_exploit, false), COALESCE(epss_percentile, 0), assignee_user_id, pager_episode, source_location`

// FindingRepository persists findings to PostgreSQL, deduped per engagement.
type FindingRepository struct{ pool *pgxpool.Pool }

// NewFindingRepository returns a repository backed by the given pool.
func NewFindingRepository(pool *pgxpool.Pool) *FindingRepository {
	return &FindingRepository{pool: pool}
}

// ClaimFindingProjection atomically reserves the SAST or legacy runtime DAST projection mode for a judgment.
func (r *FindingRepository) ClaimFindingProjection(ctx context.Context, tenantID, engagementID, judgmentID shared.ID, mode ports.FindingProjectionMode) error {
	if tenantID == "" || engagementID == "" || judgmentID == "" || mode != ports.FindingProjectionSAST && mode != ports.FindingProjectionDAST {
		return fmt.Errorf("%w: invalid finding projection claim", shared.ErrValidation)
	}
	return WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		var claimed ports.FindingProjectionMode
		err := tx.QueryRow(ctx, `
			INSERT INTO finding_projection_claims (tenant_id, engagement_id, judgment_id, mode)
			SELECT $1, $2, $3, $4
			WHERE EXISTS (
				SELECT 1 FROM engagements
				WHERE id = $2 AND COALESCE(NULLIF(tenant_id, ''), 'default') = $1
			)
			ON CONFLICT (tenant_id, engagement_id, judgment_id)
			DO UPDATE SET mode = finding_projection_claims.mode
			RETURNING mode`, tenantID.String(), engagementID.String(), judgmentID.String(), string(mode)).Scan(&claimed)
		if errors.Is(err, pgx.ErrNoRows) {
			return shared.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("claim finding projection: %w", err)
		}
		if claimed != mode {
			return fmt.Errorf("%w: judgment already projected as %s", shared.ErrConflict, claimed)
		}
		return nil
	})
}

var _ ports.FindingRepository = (*FindingRepository)(nil)
var _ ports.VulnerabilityFindingOccurrenceLinker = (*FindingRepository)(nil)
var _ ports.FindingDedupReader = (*FindingRepository)(nil)
var _ ports.VulnerabilityPrimaryFindingMapper = (*FindingRepository)(nil)

func (r *FindingRepository) CheckVulnerabilityPrimaryFinding(ctx context.Context, tenantID, engagementID shared.ID, inventoryScope, advisoryID string) error {
	contextTenant, ok := shared.TenantFrom(ctx)
	if !ok || tenantID.IsZero() || shared.TenantOrDefault(contextTenant) != shared.TenantOrDefault(tenantID) || engagementID.IsZero() || strings.TrimSpace(inventoryScope) == "" || strings.TrimSpace(advisoryID) == "" {
		return fmt.Errorf("%w: vulnerability primary finding identity is invalid", shared.ErrValidation)
	}
	var conflict bool
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vulnerability_finding_backfill_conflicts
			WHERE tenant_id=current_setting('app.current_tenant') AND engagement_id=$1 AND inventory_scope=$2 AND advisory_id=$3)`,
			engagementID.String(), inventoryScope, advisoryID).Scan(&conflict)
	})
	if err != nil {
		return fmt.Errorf("check vulnerability primary finding: %w", err)
	}
	if conflict {
		return fmt.Errorf("%w: historical vulnerability workflows require explicit conflict resolution", shared.ErrConflict)
	}
	return nil
}

func (r *FindingRepository) MapVulnerabilityPrimaryFinding(ctx context.Context, tenantID, engagementID shared.ID, inventoryScope, advisoryID string, findingID shared.ID, at time.Time) error {
	if err := r.CheckVulnerabilityPrimaryFinding(ctx, tenantID, engagementID, inventoryScope, advisoryID); err != nil {
		return err
	}
	if findingID.IsZero() || at.IsZero() {
		return fmt.Errorf("%w: vulnerability primary finding mapping is invalid", shared.ErrValidation)
	}
	return WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		var mappedID string
		err := tx.QueryRow(ctx, `INSERT INTO vulnerability_primary_findings(tenant_id,engagement_id,inventory_scope,advisory_id,finding_id,created_at,updated_at)
			VALUES(current_setting('app.current_tenant'),$1,$2,$3,$4,$5,$5)
			ON CONFLICT (tenant_id,engagement_id,inventory_scope,advisory_id)
			DO UPDATE SET updated_at=vulnerability_primary_findings.updated_at
			RETURNING finding_id`, engagementID.String(), inventoryScope, advisoryID, findingID.String(), at.UTC()).Scan(&mappedID)
		if err != nil {
			return fmt.Errorf("map vulnerability primary finding: %w", err)
		}
		if shared.ID(mappedID) != findingID {
			return fmt.Errorf("%w: vulnerability primary finding is already mapped", shared.ErrConflict)
		}
		return nil
	})
}

func (r *FindingRepository) LinkVulnerabilityFindingOccurrence(ctx context.Context, tenantID, engagementID, findingID, occurrenceID shared.ID, at time.Time) error {
	contextTenant, ok := shared.TenantFrom(ctx)
	if !ok || shared.TenantOrDefault(contextTenant) != shared.TenantOrDefault(tenantID) || engagementID.IsZero() || findingID.IsZero() || occurrenceID.IsZero() || at.IsZero() {
		return fmt.Errorf("%w: vulnerability finding occurrence link is invalid", shared.ErrValidation)
	}
	return WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO vulnerability_finding_occurrences(tenant_id,engagement_id,finding_id,occurrence_id,created_at)
			VALUES(current_setting('app.current_tenant'),$1,$2,$3,$4) ON CONFLICT DO NOTHING`, engagementID.String(), findingID.String(), occurrenceID.String(), at.UTC())
		if err != nil {
			return fmt.Errorf("link vulnerability occurrence to finding: %w", err)
		}
		return nil
	})
}

// Upsert inserts or updates findings, deduped on (engagement_id, dedup_key). On
// conflict it updates machine-owned data, preserves id, status (triage), assignee,
// and created_at, and bumps version only when machine-owned data changes.
func (r *FindingRepository) Upsert(ctx context.Context, findings []finding.Finding) error {
	if err := validateFindingBatch(findings); err != nil {
		return err
	}
	if len(findings) == 0 {
		return nil
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return fmt.Errorf("%w: tenant context is required", shared.ErrValidation)
	}
	return WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		for _, f := range findings {
			dataFlow, err := findingDataFlowJSON(f.DataFlow)
			if err != nil {
				return fmt.Errorf("encode finding data flow: %w", err)
			}
			location, err := findingSourceLocationJSON(f.SourceLocation)
			if err != nil {
				return fmt.Errorf("encode finding source location: %w", err)
			}
			if _, err := tx.Exec(ctx,
				`INSERT INTO findings (id, tenant_id, engagement_id, title, description, severity, cvss_vector, cwe, status, evidence_score, dedup_key, kev, risk_score, created_at, updated_at, sources, confidence, class, scope, reachability, impact, priority, kind, assignee, version, proposed_by, class_reachability, rule_key, advisory_id, occurrence_id, component_fingerprint, fixed_version, detection_state, risk_assessment_id, evaluated_at, data_flow, direct_bumps, public_exploit, epss_percentile, source_location)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40)
			 ON CONFLICT (engagement_id, dedup_key) WHERE dedup_key IS NOT NULL
			 DO UPDATE SET title = EXCLUDED.title, description = EXCLUDED.description,
				               severity = EXCLUDED.severity, cvss_vector = EXCLUDED.cvss_vector, kev = EXCLUDED.kev, risk_score = EXCLUDED.risk_score,
				               sources = EXCLUDED.sources, confidence = EXCLUDED.confidence, class = EXCLUDED.class,
				               scope = EXCLUDED.scope, reachability = EXCLUDED.reachability, impact = EXCLUDED.impact,
				               kind = EXCLUDED.kind, class_reachability = EXCLUDED.class_reachability,
				               rule_key = EXCLUDED.rule_key, advisory_id = EXCLUDED.advisory_id, occurrence_id = EXCLUDED.occurrence_id,
				               component_fingerprint = EXCLUDED.component_fingerprint, fixed_version = EXCLUDED.fixed_version,
				               detection_state = EXCLUDED.detection_state, risk_assessment_id = EXCLUDED.risk_assessment_id,
			               evaluated_at = EXCLUDED.evaluated_at, data_flow = EXCLUDED.data_flow,
			               source_location = COALESCE(EXCLUDED.source_location, findings.source_location),
			               direct_bumps = CASE WHEN EXCLUDED.direct_bumps <> '' THEN EXCLUDED.direct_bumps ELSE findings.direct_bumps END,
			               public_exploit = findings.public_exploit OR EXCLUDED.public_exploit,
			               epss_percentile = GREATEST(findings.epss_percentile, EXCLUDED.epss_percentile),
			               version = findings.version + 1, updated_at = EXCLUDED.updated_at
			 WHERE findings.title IS DISTINCT FROM EXCLUDED.title
			    OR findings.description IS DISTINCT FROM EXCLUDED.description
			    OR findings.severity IS DISTINCT FROM EXCLUDED.severity
			    OR findings.cvss_vector IS DISTINCT FROM EXCLUDED.cvss_vector
			    OR findings.kev IS DISTINCT FROM EXCLUDED.kev
			    OR findings.risk_score IS DISTINCT FROM EXCLUDED.risk_score
			    OR findings.sources IS DISTINCT FROM EXCLUDED.sources
			    OR findings.confidence IS DISTINCT FROM EXCLUDED.confidence
				    OR findings.class IS DISTINCT FROM EXCLUDED.class
				    OR findings.scope IS DISTINCT FROM EXCLUDED.scope
				    OR findings.reachability IS DISTINCT FROM EXCLUDED.reachability
				    OR findings.impact IS DISTINCT FROM EXCLUDED.impact
				    OR findings.kind IS DISTINCT FROM EXCLUDED.kind
			    OR findings.class_reachability IS DISTINCT FROM EXCLUDED.class_reachability
				OR findings.rule_key IS DISTINCT FROM EXCLUDED.rule_key
				OR findings.advisory_id IS DISTINCT FROM EXCLUDED.advisory_id
				OR findings.occurrence_id IS DISTINCT FROM EXCLUDED.occurrence_id
				OR findings.component_fingerprint IS DISTINCT FROM EXCLUDED.component_fingerprint
				OR findings.fixed_version IS DISTINCT FROM EXCLUDED.fixed_version
				    OR findings.detection_state IS DISTINCT FROM EXCLUDED.detection_state
				    OR findings.risk_assessment_id IS DISTINCT FROM EXCLUDED.risk_assessment_id
				    OR findings.evaluated_at IS DISTINCT FROM EXCLUDED.evaluated_at
				    OR findings.data_flow IS DISTINCT FROM EXCLUDED.data_flow
			    OR (EXCLUDED.source_location IS NOT NULL AND findings.source_location IS DISTINCT FROM EXCLUDED.source_location)
				    OR (EXCLUDED.direct_bumps <> '' AND findings.direct_bumps IS DISTINCT FROM EXCLUDED.direct_bumps)
				    OR (EXCLUDED.public_exploit AND NOT findings.public_exploit)
				    OR EXCLUDED.epss_percentile > findings.epss_percentile`,
				f.ID.String(), tenantID.String(), f.EngagementID.String(), f.Title, f.Description, string(f.Severity),
				f.CVSSVector, f.CWE, string(f.Status), f.EvidenceScore, f.DedupKey,
				f.KEV, f.RiskScore, f.Audit.CreatedAt, f.Audit.UpdatedAt, strings.Join(f.Sources, ","), f.Confidence, classOrDefault(f.Class),
				scopeOrDefault(f.Scope), reachOrDefault(f.Reachability), f.Impact, priorityOrDefault(f.Priority), kindOrDefault(string(f.Kind)),
				f.Assignee, versionOrDefault(f.Version), f.ProposedBy, f.ClassReachability, f.RuleKey,
				f.AdvisoryID, nullableFindingID(f.OccurrenceID), f.ComponentFingerprint, f.FixedVersion, f.DetectionState,
				nullableFindingID(f.RiskAssessmentID), f.EvaluatedAt, dataFlow, strings.Join(f.DirectBumps, "\n"), f.PublicExploit, f.EPSSPercentile, location); err != nil {
				return fmt.Errorf("upsert finding: %w", err)
			}
			if batch, ok := ports.OwnershipSourceFrom(ctx); ok {
				if err := ownershipBindFinding(ctx, tx, tenantID, f, batch); err != nil {
					return fmt.Errorf("bind finding ownership source: %w", err)
				}
			}
		}
		return nil
	})
}

// UpdateStatus sets the triage status with optimistic concurrency: the row is
// updated only if version matches expectedVersion, then version is bumped. On a
// miss it distinguishes ErrConflict (exists, version moved) from ErrNotFound.
func (r *FindingRepository) UpdateStatus(ctx context.Context, engagementID, findingID shared.ID, status finding.Status, expectedVersion int) (out finding.Finding, err error) {
	err = WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		out, err = scanFinding(tx.QueryRow(ctx, `UPDATE findings SET pager_episode=pager_episode + CASE WHEN status IN ('remediated','false_positive') AND $1 NOT IN ('remediated','false_positive') THEN 1 ELSE 0 END, status=$1, version=version+1, updated_at=now() WHERE id=$2 AND engagement_id=$3 AND version=$4 RETURNING `+findingCols, string(status), findingID.String(), engagementID.String(), expectedVersion))
		if errors.Is(err, pgx.ErrNoRows) {
			return classifyFindingUpdateMiss(ctx, tx, engagementID, findingID)
		}
		if err != nil {
			return fmt.Errorf("update finding status: %w", err)
		}
		return nil
	})
	return out, err
}

// SetAssignee sets the assignee with the same optimistic-concurrency guard.
func (r *FindingRepository) SetAssignee(ctx context.Context, engagementID, findingID shared.ID, assignee string, expectedVersion int) (out finding.Finding, err error) {
	err = WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		out, err = scanFinding(tx.QueryRow(ctx, `UPDATE findings SET assignee=$1, version=version+1, updated_at=now() WHERE id=$2 AND engagement_id=$3 AND version=$4 RETURNING `+findingCols, assignee, findingID.String(), engagementID.String(), expectedVersion))
		if errors.Is(err, pgx.ErrNoRows) {
			return classifyFindingUpdateMiss(ctx, tx, engagementID, findingID)
		}
		if err != nil {
			return fmt.Errorf("set finding assignee: %w", err)
		}
		return nil
	})
	return out, err
}

// SetEvidenceScore sets a finding's evidence score with the same optimistic-concurrency
// guard as UpdateStatus (the adversarial-verdict path): the row is
// updated only if version matches, then version is bumped. Note the Upsert ON CONFLICT set
// deliberately omits evidence_score, so this is the only path that moves it for an
// already-stored finding.
func (r *FindingRepository) SetEvidenceScore(ctx context.Context, engagementID, findingID shared.ID, score, expectedVersion int) (out finding.Finding, err error) {
	err = WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		out, err = scanFinding(tx.QueryRow(ctx, `UPDATE findings SET evidence_score=$1, version=version+1, updated_at=now() WHERE id=$2 AND engagement_id=$3 AND version=$4 RETURNING `+findingCols, score, findingID.String(), engagementID.String(), expectedVersion))
		if errors.Is(err, pgx.ErrNoRows) {
			return classifyFindingUpdateMiss(ctx, tx, engagementID, findingID)
		}
		if err != nil {
			return fmt.Errorf("set finding evidence score: %w", err)
		}
		return nil
	})
	return out, err
}

// classifyUpdateMiss maps a no-row optimistic UPDATE to ErrConflict (the finding
// exists but its version moved – lost-update guard) or ErrNotFound.
func classifyFindingUpdateMiss(ctx context.Context, tx pgx.Tx, engagementID, findingID shared.ID) error {
	var exists bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND engagement_id=$2)`,
		findingID.String(), engagementID.String()).Scan(&exists); err != nil {
		return fmt.Errorf("classify update miss: %w", err)
	}
	if exists {
		return fmt.Errorf("finding %s changed since you loaded it: %w", findingID, shared.ErrConflict)
	}
	return fmt.Errorf("finding %s: %w", findingID, shared.ErrNotFound)
}

// ListByEngagement returns the engagement's findings, highest risk first
// (CISA KEV, then EPSS x CVSS, then severity).
// SummarizeVulnerabilitiesByEngagements aggregates open SCA vulnerability findings per engagement in
// one GROUP BY, for list views that would otherwise load every finding of every context.
func (r *FindingRepository) SummarizeVulnerabilitiesByEngagements(ctx context.Context, engagementIDs []shared.ID) (map[shared.ID]ports.VulnerabilitySummary, error) {
	return r.summarizeByEngagements(ctx, engagementIDs, true)
}

// SummarizeOpenFindingsByEngagements aggregates open findings of every kind per engagement.
func (r *FindingRepository) SummarizeOpenFindingsByEngagements(ctx context.Context, engagementIDs []shared.ID) (map[shared.ID]ports.VulnerabilitySummary, error) {
	return r.summarizeByEngagements(ctx, engagementIDs, false)
}

// summarizeByEngagements is one GROUP BY over the rows' findings: O(findings of those engagements)
// once, whatever the number of engagements. Findings triaged false positive or remediated are not
// open and licence records are not security findings, so neither counts.
func (r *FindingRepository) summarizeByEngagements(ctx context.Context, engagementIDs []shared.ID, scaOnly bool) (map[shared.ID]ports.VulnerabilitySummary, error) {
	out := make(map[shared.ID]ports.VulnerabilitySummary, len(engagementIDs))
	if len(engagementIDs) == 0 {
		return out, nil
	}
	ids := make([]string, len(engagementIDs))
	for i, id := range engagementIDs {
		ids[i] = id.String()
		out[id] = ports.VulnerabilitySummary{}
	}
	kindFilter := ""
	if scaOnly {
		kindFilter = ` AND (kind = '' OR kind = 'sca' OR kind IS NULL)`
	}
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
		SELECT engagement_id, severity, count(*),
		       count(*) FILTER (WHERE COALESCE(fixed_version,'') <> ''),
		       count(*) FILTER (WHERE kev)
		FROM findings
		WHERE engagement_id = ANY($1)
		  AND status NOT IN ('false_positive', 'remediated')
		  AND (dedup_key IS NULL OR dedup_key NOT LIKE 'license:%')`+kindFilter+`
		GROUP BY engagement_id, severity`, ids)
		if err != nil {
			return fmt.Errorf("summarize findings: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var eng, severity string
			var total, fixable, kev int
			if err := rows.Scan(&eng, &severity, &total, &fixable, &kev); err != nil {
				return fmt.Errorf("scan finding summary: %w", err)
			}
			sum := out[shared.ID(eng)]
			// The GROUP BY already carries the per-(engagement, severity) totals; add them arithmetically
			// rather than replaying Add once per finding, so a tenant with many findings does not pay
			// O(findings) CPU to rebuild an aggregate the database already computed.
			sum.AddCounts(shared.Severity(severity), total, fixable, kev)
			out[shared.ID(eng)] = sum
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// findingListSource is the shared FROM, predicate and report ordering for
// ListByEngagement and ListPublishableForReport: priority ASC, KEV DESC, risk
// DESC, severity CASE DESC, then title, coalesced dedup key and ID ASC, C
// collation. Each query selects its own column list over the same FROM. The
// projected sort columns carry the same names as the table columns, and the
// severity CASE and coalesced dedup key expressions read the table, so a
// narrow projection sorts in the same order.
const findingListSource = `
		 FROM findings f WHERE f.engagement_id=$1
			 AND (f.kind <> 'cloud_posture' OR EXISTS (
			   SELECT 1 FROM cspm_observations o
			   WHERE o.tenant_id=f.tenant_id AND o.engagement_id=f.engagement_id
			     AND o.observation_kind='finding' AND o.object_id=f.id AND o.active
			 ))
		 ORDER BY priority ASC, kev DESC, risk_score DESC,
		          CASE severity
		            WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
		            WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END DESC,
		          title COLLATE "C" ASC, COALESCE(dedup_key,'') COLLATE "C" ASC, id COLLATE "C" ASC`

func (r *FindingRepository) ListByEngagement(ctx context.Context, engagementID shared.ID) (out []finding.Finding, err error) {
	err = WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+findingCols+findingListSource,
			engagementID.String())
		if err != nil {
			return fmt.Errorf("list findings: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return fmt.Errorf("scan finding: %w", err)
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// ListPublishableByEngagement returns only the engagement's findings that clear the
// evidence gate. It reuses ListByEngagement and the single domain rule
// finding.Publishable, so the publishability policy lives in exactly one place (the
// domain) rather than being re-encoded in SQL.
func (r *FindingRepository) ListPublishableByEngagement(ctx context.Context, engagementID shared.ID) ([]finding.Finding, error) {
	all, err := r.ListByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	return finding.Publishable(all), nil
}

// findingReportCols is the narrow projection for report generation: exactly the
// values the report renderers consume (narrative.go, service.go sections,
// compliance rollup, maroto.go), with the same COALESCE defaults as findingCols
// where the scan shares the field. source_location is kept so a corrupt stored
// value is refused exactly as on the full read, even though no renderer reads it.
// dedup_key ties a DAST finding to the judgment whose sealed proof is reviewed.
const findingReportCols = `id, title, description, severity, cvss_vector, cwe, status, evidence_score, ` +
	`kev, risk_score, sources, class, priority, kind, proposed_by, class_reachability, rule_key, ` +
	`data_flow, COALESCE(direct_bumps, ''), COALESCE(public_exploit, false), COALESCE(epss_percentile, 0), source_location, COALESCE(dedup_key, '')`

var _ ports.ReportFindingReader = (*FindingRepository)(nil)

// scanReportFinding scans a findingReportCols row into a Finding. It reuses
// scanFinding's strict data_flow and source_location decode and validation
// through the same shared helpers, so a corrupt row fails before the
// publishability filter, exactly as it would on the full read.
func scanReportFinding(row rowScanner) (finding.Finding, error) {
	var (
		f                                finding.Finding
		id, sev, status, sources, kind   string
		dataFlowJSON, sourceLocationJSON []byte
		directBumps                      string
	)
	if err := row.Scan(&id, &f.Title, &f.Description, &sev, &f.CVSSVector, &f.CWE,
		&status, &f.EvidenceScore, &f.KEV, &f.RiskScore, &sources, &f.Class, &f.Priority, &kind,
		&f.ProposedBy, &f.ClassReachability, &f.RuleKey, &dataFlowJSON, &directBumps, &f.PublicExploit, &f.EPSSPercentile,
		&sourceLocationJSON, &f.DedupKey); err != nil {
		return finding.Finding{}, err
	}
	f.ID = shared.ID(id)
	f.Severity = shared.Severity(sev)
	f.Status = finding.Status(status)
	f.Kind = finding.Kind(kindOrDefault(kind))
	f.Sources = splitSources(sources)
	f.DirectBumps = splitLines(directBumps)
	trace, err := decodeFindingDataFlow(dataFlowJSON)
	if err != nil {
		return finding.Finding{}, err
	}
	f.DataFlow = trace
	location, err := decodeFindingSourceLocation(sourceLocationJSON, trace)
	if err != nil {
		return finding.Finding{}, err
	}
	f.SourceLocation = location
	return f, nil
}

// decodeFindingSourceLocation derives the finding's source location from a
// scanned row, shared by scanFinding and scanReportFinding so both reads
// project it with the same precedence and refuse corrupt values identically.
// A data flow wins: the sink is the location. Otherwise the stored
// source_location JSON is decoded and validated; empty means no location.
func decodeFindingSourceLocation(sourceLocationJSON []byte, trace *finding.DataFlowTrace) (*finding.SourceLocation, error) {
	if trace != nil {
		sink := trace.Sink
		return &sink, nil
	}
	if len(sourceLocationJSON) == 0 {
		return nil, nil
	}
	var location finding.SourceLocation
	if err := json.Unmarshal(sourceLocationJSON, &location); err != nil {
		return nil, fmt.Errorf("decode finding source location: %w", err)
	}
	if err := location.Validate(); err != nil {
		return nil, fmt.Errorf("validate finding source location: %w", err)
	}
	return &location, nil
}

// decodeFindingDataFlow decodes and validates a stored data_flow JSON value,
// shared by scanFinding and scanReportFinding so corrupt rows fail identically
// on both reads.
func decodeFindingDataFlow(dataFlowJSON []byte) (*finding.DataFlowTrace, error) {
	if len(dataFlowJSON) == 0 {
		return nil, nil
	}
	var trace finding.DataFlowTrace
	decoder := json.NewDecoder(bytes.NewReader(dataFlowJSON))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&trace); err != nil {
		return nil, fmt.Errorf("decode finding data flow: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("decode finding data flow: trailing JSON")
	}
	if err := trace.Validate(); err != nil {
		return nil, fmt.Errorf("validate finding data flow: %w", err)
	}
	return &trace, nil
}

// ListPublishableForReport is the narrower report read: the same tenant-scoped
// predicate and ordering as ListByEngagement, the same finding.Publishable gate
// applied once in Go, but only the columns the report renderers consume. Any
// error surfaces to the caller without retry.
func (r *FindingRepository) ListPublishableForReport(ctx context.Context, engagementID shared.ID) (out []finding.Finding, err error) {
	err = WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+findingReportCols+findingListSource,
			engagementID.String())
		if err != nil {
			return fmt.Errorf("list report findings: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanReportFinding(rows)
			if err != nil {
				return fmt.Errorf("scan report finding: %w", err)
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return finding.Publishable(out), nil
}

// GetByEngagementAndID loads a single finding by engagement and finding ID.
// Returns shared.ErrNotFound if no such finding exists in the engagement.
func (r *FindingRepository) GetByEngagementAndID(ctx context.Context, engagementID, findingID shared.ID) (finding.Finding, error) {
	var f finding.Finding
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx,
			`SELECT `+findingCols+` FROM findings WHERE engagement_id=$1 AND id=$2`,
			engagementID.String(), findingID.String(),
		)
		var scanErr error
		f, scanErr = scanFinding(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return finding.Finding{}, fmt.Errorf("finding %s in engagement %s: %w", findingID, engagementID, shared.ErrNotFound)
	}
	if err != nil {
		return finding.Finding{}, fmt.Errorf("get finding: %w", err)
	}
	return f, nil
}

// GetByEngagementAndDedupKey resolves the row selected by the repository's
// unique engagement/dedup constraint. Unlike a computed finding ID, this is
// stable across the historical component-to-target workflow migration.
func (r *FindingRepository) GetByEngagementAndDedupKey(ctx context.Context, engagementID shared.ID, dedupKey string) (finding.Finding, error) {
	if engagementID.IsZero() || strings.TrimSpace(dedupKey) == "" {
		return finding.Finding{}, fmt.Errorf("%w: finding dedup lookup is invalid", shared.ErrValidation)
	}
	var f finding.Finding
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx,
			`SELECT `+findingCols+` FROM findings WHERE engagement_id=$1 AND dedup_key=$2`,
			engagementID.String(), dedupKey,
		)
		var scanErr error
		f, scanErr = scanFinding(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return finding.Finding{}, fmt.Errorf("finding dedup key in engagement %s: %w", engagementID, shared.ErrNotFound)
	}
	if err != nil {
		return finding.Finding{}, fmt.Errorf("get finding by dedup key: %w", err)
	}
	return f, nil
}

// scanFinding scans a findingCols row (pgx.Row or pgx.Rows) into a Finding.
func scanFinding(row rowScanner) (finding.Finding, error) {
	var (
		f                                                                                              finding.Finding
		id, eid, sev, status, dedup, sources, kind                                                     string
		advisoryID, occurrenceID, componentFingerprint, fixedVersion, detectionState, riskAssessmentID string
		directBumps                                                                                    string
		dataFlowJSON, sourceLocationJSON                                                               []byte
		canonicalAssignee                                                                              *string
	)
	if err := row.Scan(&id, &eid, &f.Title, &f.Description, &sev, &f.CVSSVector, &f.CWE,
		&status, &f.EvidenceScore, &dedup, &f.KEV, &f.RiskScore, &f.Audit.CreatedAt, &f.Audit.UpdatedAt,
		&sources, &f.Confidence, &f.Class, &f.Scope, &f.Reachability, &f.Impact, &f.Priority, &kind,
		&f.Assignee, &f.Version, &f.ProposedBy, &f.ClassReachability, &f.RuleKey,
		&advisoryID, &occurrenceID, &componentFingerprint, &fixedVersion, &detectionState, &riskAssessmentID, &f.EvaluatedAt, &dataFlowJSON, &directBumps, &f.PublicExploit, &f.EPSSPercentile, &canonicalAssignee, &f.PagerEpisode, &sourceLocationJSON); err != nil {
		return finding.Finding{}, err
	}
	if canonicalAssignee != nil {
		f.AssigneeUserID = shared.ID(*canonicalAssignee)
	}
	f.DirectBumps = splitLines(directBumps)
	f.ID = shared.ID(id)
	f.EngagementID = shared.ID(eid)
	f.Severity = shared.Severity(sev)
	f.Status = finding.Status(status)
	f.Kind = finding.Kind(kindOrDefault(kind))
	f.DedupKey = dedup
	f.Sources = splitSources(sources)
	f.AdvisoryID = advisoryID
	f.OccurrenceID = shared.ID(occurrenceID)
	f.ComponentFingerprint = componentFingerprint
	f.FixedVersion = fixedVersion
	f.DetectionState = detectionState
	f.RiskAssessmentID = shared.ID(riskAssessmentID)
	if len(dataFlowJSON) > 0 {
		trace, err := decodeFindingDataFlow(dataFlowJSON)
		if err != nil {
			return finding.Finding{}, err
		}
		f.DataFlow = trace
	}
	location, err := decodeFindingSourceLocation(sourceLocationJSON, f.DataFlow)
	if err != nil {
		return finding.Finding{}, err
	}
	f.SourceLocation = location
	return f, nil
}

func findingSourceLocationJSON(location *finding.SourceLocation) (any, error) {
	if location == nil {
		return nil, nil
	}
	if err := location.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(location)
}

func findingDataFlowJSON(trace *finding.DataFlowTrace) (any, error) {
	if trace == nil {
		return nil, nil
	}
	if err := trace.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(trace)
}

func nullableFindingID(value shared.ID) any {
	if value.IsZero() {
		return nil
	}
	return value.String()
}

// kindOrDefault defaults a legacy/empty kind to sca (older rows predate Kind).
func kindOrDefault(k string) string {
	if k == "" {
		return string(finding.KindSCA)
	}
	return k
}

// classOrDefault defaults a legacy/empty class to third_party.
func classOrDefault(c string) string {
	if c == "" {
		return finding.ClassThirdParty
	}
	return c
}

func scopeOrDefault(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func reachOrDefault(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func priorityOrDefault(p int) int {
	if p <= 0 {
		return 3
	}
	return p
}

func versionOrDefault(v int) int {
	if v <= 0 {
		return 1
	}
	return v
}

// splitSources turns the stored CSV back into a slice (empty -> nil).
func splitSources(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// splitLines turns a stored newline-joined list (direct_bumps) back into a slice (empty -> nil). A ref
// never contains a newline, so this round-trips exactly, including refs that contain commas.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// validateFindingBatch asserts domain persistence invariants for a batch before
// writing. An atomic failure prevents partial writes.
func validateFindingBatch(findings []finding.Finding) error {
	for _, f := range findings {
		if err := f.ValidatePersistence(); err != nil {
			return fmt.Errorf("finding %s (kind %s): %w", f.DedupKey, f.Kind, err)
		}
		if f.DataFlow != nil {
			if err := f.DataFlow.Validate(); err != nil {
				return fmt.Errorf("finding %s data flow: %w", f.DedupKey, err)
			}
		}
	}
	return nil
}
