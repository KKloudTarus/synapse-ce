package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/issues"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports/projectlist"
)

var _ projectlist.BranchIssues = (*ProjectAnalysisStore)(nil)
var _ projectlist.Summaries = (*ProjectAnalysisStore)(nil)

// Also covers a scan completed by an older binary during a rolling upgrade.
func indexStoredBranch(ctx context.Context, tx pgx.Tx, tenant shared.ID, id string) ([]string, error) {
	var payload, result []byte
	var project, branch string
	err := tx.QueryRow(ctx, `UPDATE project_analyses SET branch_indexed=true
		WHERE tenant_id=$1 AND id=$2 AND NOT branch_indexed RETURNING payload, result, project_id, branch`, tenant, id).Scan(&payload, &result, &project, &branch)
	if errors.Is(err, pgx.ErrNoRows) {
		var keys []string
		err = tx.QueryRow(ctx, `SELECT branch_rule_keys FROM project_analyses WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&keys)
		return keys, err
	}
	if err != nil {
		return nil, err
	}
	var a projectanalysis.Analysis
	if err := json.Unmarshal(payload, &a); err != nil {
		return nil, err
	}
	// A tenant rename can leave the original name in an immutable payload.
	a.TenantID, a.ProjectID, a.ID, a.SourceRef = tenant.String(), project, id, branch
	return indexBranchIssues(ctx, tx, a, result, nil)
}

func indexBranchIssues(ctx context.Context, tx pgx.Tx, a projectanalysis.Analysis, result []byte, known map[string]string) ([]string, error) {
	if a.Branch() == "" || len(result) == 0 || len(a.InternalIssues) == 0 || a.ChangedLinesOnly() {
		return nil, nil
	}
	kept, _, err := issues.BranchFindings(a, result)
	if err != nil {
		return nil, err
	}
	isNew := map[string]bool{}
	if a.NewCode.PreviousID == "" {
		introduced := projectanalysis.Introduced(nil, a.CI, a.FileChanges)
		for _, item := range kept {
			isNew[finding.Identity(item)] = introduced(item.SourceLocation, item.DedupKey)
		}
	} else {
		previous, err := scanProjectAnalysis(tx.QueryRow(ctx, `SELECT payload FROM project_analyses
			WHERE tenant_id=$1 AND project_id=$2 AND id=$3`, a.TenantID, a.ProjectID, a.NewCode.PreviousID))
		if err == nil {
			isNew = a.NewIssueKeys(&previous)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("get new-code baseline analysis: %w", err)
		}
		// If retention removed the baseline, the read path falls back to the live first_seen analysis.
	}
	// Store kind-derived defaults. The current catalog still decides type and language at read time.
	items, err := issues.Project(ctx, kept, nil)
	if err != nil {
		return nil, err
	}
	itemIDs := make(map[string]string, len(items))
	seenRules := make(map[string]struct{})
	var missing, ruleKeys []string
	for _, item := range items {
		if item.RuleKey != "" {
			if _, ok := seenRules[item.RuleKey]; !ok {
				seenRules[item.RuleKey] = struct{}{}
				ruleKeys = append(ruleKeys, item.RuleKey)
			}
		}
		if id := known[item.Key]; id != "" {
			itemIDs[item.Key] = id
		} else {
			missing = append(missing, item.Key)
		}
	}
	slices.Sort(ruleKeys)
	if len(missing) > 0 {
		stored, err := lookupIssueIDs(ctx, tx, shared.ID(a.TenantID), shared.ID(a.ProjectID), missing)
		if err != nil {
			return nil, err
		}
		for key, id := range stored {
			itemIDs[key] = id
		}
	}
	// A row without a stored issue can gain one later on another branch, and the
	// deterministic id lets the read path find it without rewriting old analyses.
	for _, item := range items {
		if itemIDs[item.Key] == "" {
			itemIDs[item.Key] = issue.DeterministicID(shared.ID(a.TenantID), shared.ID(a.ProjectID), item.Key).String()
		}
	}
	// COPY FROM cannot target a table with row-level security.
	for batch := range slices.Chunk(items, 1000) {
		flags := make([]bool, len(batch))
		ids := make([]string, len(batch))
		for i, item := range batch {
			flags[i] = isNew[item.Key]
			ids[i] = itemIDs[item.Key]
		}
		if _, err := tx.Exec(ctx, `INSERT INTO project_branch_issues
			(tenant_id, project_id, analysis_id, issue_key, rule_key, issue_type, severity, candidate, is_new, issue_id)
			SELECT $1, $2, $3, item->>'Key', item->>'RuleKey', item->>'Type', item->>'Severity', item, ($5::boolean[])[n], ($6::text[])[n]
			FROM jsonb_array_elements($4::jsonb) WITH ORDINALITY AS items(item,n)`,
			a.TenantID, a.ProjectID, a.ID, batch, flags, ids); err != nil {
			return nil, fmt.Errorf("index branch issues: %w", err)
		}
	}
	if len(ruleKeys) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE project_analyses SET branch_rule_keys=$4
			WHERE tenant_id=$1 AND project_id=$2 AND id=$3`,
			a.TenantID, a.ProjectID, a.ID, ruleKeys); err != nil {
			return nil, fmt.Errorf("record branch rule keys: %w", err)
		}
	}
	return ruleKeys, nil
}

// lookupIssueIDs resolves the stored ids of existing projection rows. It is only
// needed for analyses written without a projection.
func lookupIssueIDs(ctx context.Context, tx pgx.Tx, tenantID, projectID shared.ID, keys []string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT issue_key, id FROM project_issues
		WHERE tenant_id=$1 AND project_id=$2 AND issue_key = ANY($3)`,
		tenantID.String(), projectID.String(), keys)
	if err != nil {
		return nil, fmt.Errorf("lookup project issue ids: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var id shared.ID
		if err := rows.Scan(&key, &id); err != nil {
			return nil, err
		}
		out[key] = id.String()
	}
	return out, rows.Err()
}

// Resolve each rule once, even if thousands of findings share it. Catalog changes
// affect old analyses too, so the index only stores the kind-derived fallback.
func branchRules(ctx context.Context, ruleKeys []string, catalog ports.RuleCatalog) (map[string][2]string, error) {
	rules := map[string][2]string{}
	if catalog == nil || len(ruleKeys) == 0 {
		return rules, nil
	}
	for _, key := range ruleKeys {
		if key == "" {
			continue
		}
		typ, language, err := issues.RuleMetadata(ctx, catalog, key)
		if err != nil {
			return nil, err
		}
		rules[key] = [2]string{string(typ), language}
	}
	return rules, nil
}

// Match the domain's Unicode folding against the catalog once per rule.
func branchWhere(tenant, project shared.ID, filter issue.ListFilter, id string, rules map[string][2]string, extra ...any) (string, []any) {
	language := strings.TrimSpace(filter.Language)
	filter.Language = ""
	where, args := issueWhere(tenant, project, filter, false, append([]any{id, rules}, extra...)...)
	if language != "" {
		var matches []string
		for _, metadata := range rules {
			if strings.EqualFold(metadata[1], language) && !slices.Contains(matches, metadata[1]) {
				matches = append(matches, metadata[1])
			}
		}
		args = append(args, matches)
		where += fmt.Sprintf(" AND language = ANY($%d::text[])", len(args))
	}
	return where, args
}

// A later scan can move an issue or change its severity on another branch.
// Only identity, lifecycle and first-seen metadata follow the live row.
const branchIssuesSQL = `WITH branch AS (
	SELECT b.tenant_id, b.project_id, b.issue_key, b.rule_key, b.candidate,
		COALESCE(NULLIF($4::jsonb->b.rule_key->>0,''), b.issue_type) AS issue_type,
		COALESCE($4::jsonb->b.rule_key->>1,'') AS language,
		b.severity, b.candidate->>'Title' AS title,
		b.candidate->>'Description' AS description, b.candidate->>'Location' AS location,
		b.candidate->>'File' AS file, b.issue_id AS page_id,
		CASE WHEN $5 THEN i.first_seen_analysis_id=b.analysis_id ELSE b.is_new END AS is_new,
		i.id, i.status, i.version, i.first_seen_analysis_id, i.first_seen_at,
		i.created_at, i.updated_at, i.last_reviewed_by, i.last_reviewed_at
	FROM project_branch_issues b
	-- Probe the stored issue ID per candidate even when project history dwarfs the branch.
	LEFT JOIN LATERAL (
		SELECT * FROM project_issues
		WHERE id=b.issue_id LIMIT 1
	) i ON i.tenant_id=b.tenant_id AND i.project_id=b.project_id AND i.issue_key=b.issue_key
	WHERE b.tenant_id=$1 AND b.project_id=$2 AND b.analysis_id=$3
) `

// branchOnlySQL filters and pages project_branch_issues without joining project_issues
// when neither the filter nor new-code fallback depends on live triage columns and
// every candidate has a stored projection.
const branchOnlySQL = `WITH branch AS (
	SELECT b.tenant_id, b.project_id, b.issue_key, b.rule_key, b.candidate,
		COALESCE(NULLIF($4::jsonb->b.rule_key->>0,''), b.issue_type) AS issue_type,
		COALESCE($4::jsonb->b.rule_key->>1,'') AS language,
		b.severity, b.candidate->>'Title' AS title,
		b.candidate->>'Description' AS description, b.candidate->>'Location' AS location,
		b.candidate->>'File' AS file, b.issue_id AS page_id, b.is_new
	FROM project_branch_issues b
	WHERE b.tenant_id=$1 AND b.project_id=$2 AND b.analysis_id=$3
) `

type branchTriage struct {
	id                  shared.ID
	status              issue.Status
	version             int
	firstSeenAnalysisID string
	firstSeenAt         time.Time
	audit               shared.Audit
	lastReviewedBy      string
	lastReviewedAt      *time.Time
}

func projectBranchItem(tenantID, projectID shared.ID, a projectanalysis.Analysis, candidate []byte, issueType, language string, isNew bool, live branchTriage) (issue.Issue, error) {
	var c issue.Candidate
	if err := json.Unmarshal(candidate, &c); err != nil {
		return issue.Issue{}, fmt.Errorf("decode branch issue candidate: %w", err)
	}
	c.Type, c.Language = rule.Type(issueType), language
	item, err := issue.Project(tenantID, projectID, a.ID, a.CreatedAt, c)
	if err != nil {
		return issue.Issue{}, fmt.Errorf("project branch issue: %w", err)
	}
	item.ID, item.Status, item.Version, item.IsNew = live.id, live.status, live.version, isNew
	item.LastReviewedBy, item.LastReviewedAt = live.lastReviewedBy, live.lastReviewedAt
	item.FirstSeenAnalysisID, item.FirstSeenAt = live.firstSeenAnalysisID, live.firstSeenAt
	item.Audit = live.audit
	return item, nil
}

func (r *ProjectAnalysisStore) ListBranchIssues(ctx context.Context, tenantID, projectID shared.ID, branch string, filter issue.ListFilter, catalog ports.RuleCatalog) (issue.Page, error) {
	if tenantID.IsZero() {
		return issue.Page{}, fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	for attempt := 0; ; attempt++ {
		page := issue.List(nil, filter)
		err := withTenantOptions(ctx, r.pool, tenantID.String(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
			var a projectanalysis.Analysis
			var indexed, pruned bool
			var ruleKeys []string
			err := tx.QueryRow(ctx, `SELECT list_summary, branch_indexed, branch_rule_keys,
			COALESCE(list_summary->'new_code'->>'previous_id','') <> '' AND NOT EXISTS (
				SELECT 1 FROM project_analyses p WHERE p.tenant_id=$1 AND p.project_id=$2
				AND p.id=a.list_summary->'new_code'->>'previous_id')
			FROM project_analyses a WHERE tenant_id=$1 AND project_id=$2 AND branch=$3
			AND result IS NOT NULL`+wholeSummary+`
			ORDER BY created_at DESC, id COLLATE "C" DESC LIMIT 1`, tenantID, projectID, branch).Scan(&a, &indexed, &ruleKeys, &pruned)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if !filter.BeforeLastSeenAt.IsZero() && !filter.BeforeLastSeenAt.Equal(a.CreatedAt) {
				return fmt.Errorf("%w: cursor does not belong to the latest analysis of this branch", shared.ErrValidation)
			}
			if !indexed {
				ruleKeys, err = indexStoredBranch(ctx, tx, tenantID, a.ID)
				if err != nil {
					return err
				}
			}
			a.TenantID, a.ProjectID = tenantID.String(), projectID.String()
			rules, err := branchRules(ctx, ruleKeys, catalog)
			if err != nil {
				return err
			}
			where, args := branchWhere(tenantID, projectID, filter, a.ID, rules, pruned)
			// Count missing projections before filters. Each tracked status bucket
			// contributes once to the summary, regardless of the page cursor.
			rows, err := tx.Query(ctx, branchIssuesSQL+`
			SELECT id IS NULL, issue_type, status, severity, rule_key, language, count(*)
			FROM branch WHERE id IS NULL OR (`+where+`)
			GROUP BY (id IS NULL), GROUPING SETS ((issue_type),(status),(severity),(rule_key),(language))`, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var missing bool
				var typ, status, severity, key, language *string
				var n int
				if err := rows.Scan(&missing, &typ, &status, &severity, &key, &language, &n); err != nil {
					return err
				}
				switch {
				case missing:
					if typ != nil {
						page.Untracked += n
					}
				case typ != nil:
					page.Facets.Types[*typ] = n
				case status != nil:
					page.Facets.Statuses[*status] = n
					page.Summary.Total += n
					if issue.Status(*status).Resolved() {
						page.Summary.Resolved += n
					} else {
						page.Summary.Open += n
					}
				case severity != nil:
					page.Facets.Severities[*severity] = n
				case key != nil:
					page.Facets.RuleKeys[*key] = n
				case language != nil && *language != "":
					page.Facets.Languages[*language] = n
				}
			}
			if err := rows.Err(); err != nil {
				return err
			}
			if page.Summary.Total == 0 {
				return nil
			}

			limit := filter.Limit
			if limit <= 0 {
				limit = 25
			}
			if filter.Status == nil && !pruned && page.Untracked == 0 {
				return readBranchPageDirect(ctx, tx, tenantID, projectID, a, filter, rules, limit, &page)
			}
			if !filter.BeforeLastSeenAt.IsZero() {
				args = append(args, filter.BeforeID)
				where += fmt.Sprintf(` AND page_id COLLATE "C" < $%d`, len(args))
			}
			args = append(args, limit+1)
			rows, err = tx.Query(ctx, branchIssuesSQL+`
			SELECT candidate, issue_type, language, is_new, id, status, version, first_seen_analysis_id,
				first_seen_at, created_at, updated_at, last_reviewed_by, last_reviewed_at
			FROM branch WHERE id IS NOT NULL AND `+where+` ORDER BY page_id COLLATE "C" DESC LIMIT $`+fmt.Sprint(len(args)), args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				if len(page.Items) == limit {
					page.Next = &issue.Cursor{BeforeLastSeenAt: a.CreatedAt, BeforeID: page.Items[limit-1].ID}
					break
				}
				var (
					candidate []byte
					issueType string
					language  string
					isNew     bool
					status    string
					live      branchTriage
				)
				if err := rows.Scan(&candidate, &issueType, &language, &isNew, &live.id, &status, &live.version,
					&live.firstSeenAnalysisID, &live.firstSeenAt, &live.audit.CreatedAt, &live.audit.UpdatedAt,
					&live.lastReviewedBy, &live.lastReviewedAt); err != nil {
					return err
				}
				live.status = issue.Status(status)
				item, err := projectBranchItem(tenantID, projectID, a, candidate, issueType, language, isNew, live)
				if err != nil {
					return err
				}
				page.Items = append(page.Items, item)
			}
			return rows.Err()
		})
		var pgErr *pgconn.PgError
		_, nested := ctx.Value(tenantTransactionKey{}).(tenantTransaction)
		if err != nil && !nested && !errors.Is(err, ErrTenantCommit) && errors.As(err, &pgErr) && pgErr.Code == "40001" && attempt < 2 && ctx.Err() == nil {
			continue
		}
		if err != nil {
			if errors.Is(err, shared.ErrValidation) {
				return issue.Page{}, err
			}
			return issue.Page{}, fmt.Errorf("list branch issues: %w", err)
		}
		return page, nil
	}
}

// readBranchPageDirect walks only the page index on project_branch_issues for the
// shown rows and then fetches live triage for just those keys via the unique index.
func readBranchPageDirect(ctx context.Context, tx pgx.Tx, tenantID, projectID shared.ID, a projectanalysis.Analysis, filter issue.ListFilter, rules map[string][2]string, limit int, page *issue.Page) error {
	where, args := branchWhere(tenantID, projectID, filter, a.ID, rules)
	if !filter.BeforeLastSeenAt.IsZero() {
		args = append(args, filter.BeforeID)
		where += fmt.Sprintf(` AND page_id COLLATE "C" < $%d`, len(args))
	}
	args = append(args, limit+1)
	rows, err := tx.Query(ctx, branchOnlySQL+`
		SELECT issue_key, candidate, issue_type, language, is_new
		FROM branch WHERE `+where+` ORDER BY page_id COLLATE "C" DESC LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return err
	}
	type picked struct {
		key       string
		candidate []byte
		issueType string
		language  string
		isNew     bool
	}
	chosen := make([]picked, 0, limit)
	keys := make([]string, 0, limit)
	hasMore := false
	for rows.Next() {
		if len(chosen) == limit {
			hasMore = true
			break
		}
		var p picked
		if err := rows.Scan(&p.key, &p.candidate, &p.issueType, &p.language, &p.isNew); err != nil {
			rows.Close()
			return err
		}
		chosen = append(chosen, p)
		keys = append(keys, p.key)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(chosen) == 0 {
		return nil
	}

	triageRows, err := tx.Query(ctx, `SELECT issue_key, id, status, version, first_seen_analysis_id,
		first_seen_at, created_at, updated_at, last_reviewed_by, last_reviewed_at
		FROM project_issues WHERE tenant_id=$1 AND project_id=$2 AND issue_key = ANY($3)`,
		tenantID.String(), projectID.String(), keys)
	if err != nil {
		return err
	}
	defer triageRows.Close()
	triageByKey := make(map[string]branchTriage, len(keys))
	for triageRows.Next() {
		var key, status string
		var live branchTriage
		if err := triageRows.Scan(&key, &live.id, &status, &live.version,
			&live.firstSeenAnalysisID, &live.firstSeenAt, &live.audit.CreatedAt, &live.audit.UpdatedAt,
			&live.lastReviewedBy, &live.lastReviewedAt); err != nil {
			return err
		}
		live.status = issue.Status(status)
		triageByKey[key] = live
	}
	if err := triageRows.Err(); err != nil {
		return err
	}
	for _, p := range chosen {
		live, ok := triageByKey[p.key]
		if !ok {
			continue
		}
		item, err := projectBranchItem(tenantID, projectID, a, p.candidate, p.issueType, p.language, p.isNew, live)
		if err != nil {
			return err
		}
		page.Items = append(page.Items, item)
	}
	if hasMore && len(page.Items) > 0 {
		page.Next = &issue.Cursor{BeforeLastSeenAt: a.CreatedAt, BeforeID: page.Items[len(page.Items)-1].ID}
	}
	return nil
}
