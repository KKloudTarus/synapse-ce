// Package issues contains Project code-quality issue projection use cases.
package issues

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// BranchFindings recovers the publishable issues and their recorded severity from an analysis.
func BranchFindings(analysis projectanalysis.Analysis, result []byte) ([]finding.Finding, []string, error) {
	var scan struct {
		Findings    []finding.Finding `json:"findings"`
		CodeQuality *struct {
			Findings []finding.Finding `json:"findings"`
		} `json:"code_quality"`
	}
	if err := json.Unmarshal(result, &scan); err != nil {
		return nil, nil, fmt.Errorf("decode project analysis result: %w", err)
	}
	detection := scan.Findings
	if scan.CodeQuality != nil {
		detection = append(detection, scan.CodeQuality.Findings...)
	}

	// The stored result holds what the scanners reported. The analysis holds the issues left after
	// hotspots were split off and the quality profile of that time was applied, with their severity.
	recorded := make(map[string]projectanalysis.Issue, len(analysis.InternalIssues))
	keys := make([]string, 0, len(analysis.InternalIssues))
	for _, item := range analysis.InternalIssues {
		recorded[item.Key] = item
		keys = append(keys, item.Key)
	}
	kept := make([]finding.Finding, 0, len(recorded))
	for _, item := range finding.Publishable(detection) {
		if stored, ok := recorded[finding.Identity(item)]; ok {
			item.Severity = stored.Severity
			kept = append(kept, item)
		}
	}
	return kept, keys, nil
}

// Project turns the publishable, non-hotspot findings of one analysis into stable,
// deduplicated issue candidates. The catalog rule (when present) is the authority for
// the issue Type and Language; findings with unknown rule metadata fall back to a
// deterministic Type derived from the finding Kind and are never dropped. A catalog
// infrastructure failure (other than not-found) is returned so an incomplete
// projection can never make a Project analysis look complete.
func Project(ctx context.Context, findings []finding.Finding, catalog RuleCatalog) ([]issue.Candidate, error) {
	byKey := make(map[string]issue.Candidate)
	for _, item := range findings {
		candidate, ok, err := projectOne(ctx, item, catalog)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if _, exists := byKey[candidate.Key]; !exists {
			byKey[candidate.Key] = candidate
		}
	}
	out := make([]issue.Candidate, 0, len(byKey))
	for _, c := range byKey {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// RuleCatalog is the subset of the rule catalog the projector needs.
type RuleCatalog interface {
	Get(ctx context.Context, key rule.Key) (rule.Rule, error)
}

func projectOne(ctx context.Context, item finding.Finding, catalog RuleCatalog) (issue.Candidate, bool, error) {
	key := finding.Identity(item)
	if key == "" {
		return issue.Candidate{}, false, nil
	}
	issueType, language, err := RuleMetadata(ctx, catalog, strings.TrimSpace(item.RuleKey))
	if err != nil {
		return issue.Candidate{}, false, err
	}
	if issueType == "" {
		issueType = deriveType(item.Kind)
	}
	file, location := "", ""
	sourceLocation := item.SourceLocation
	if sourceLocation != nil && sourceLocation.Validate() == nil {
		file = sourceLocation.File
		location = fmt.Sprintf("%s:%d", sourceLocation.File, sourceLocation.StartLine)
	} else if f, line, ok := qualitygate.FileLineOf(item.DedupKey); ok {
		file = f
		location = fmt.Sprintf("%s:%d", f, line)
		sourceLocation = &finding.SourceLocation{File: f, StartLine: line, EndLine: line}
	}
	return issue.Candidate{
		Key:             key,
		FindingIdentity: key,
		RuleKey:         strings.TrimSpace(item.RuleKey),
		Type:            issueType,
		Title:           item.Title,
		Description:     item.Description,
		Severity:        item.Severity,
		Kind:            item.Kind,
		CWE:             item.CWE,
		Language:        language,
		File:            file,
		Location:        location,
		SourceLocation:  sourceLocation,
	}, true, nil
}

// RuleMetadata returns the current catalog overrides, leaving an unknown type to the finding kind.
func RuleMetadata(ctx context.Context, catalog RuleCatalog, rk string) (rule.Type, string, error) {
	if rk == "" || catalog == nil {
		return "", "", nil
	}
	r, err := catalog.Get(ctx, rule.Key(rk))
	if errors.Is(err, shared.ErrNotFound) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("resolve issue rule %q: %w", rk, err)
	}
	if !r.Type.Valid() || r.Type == rule.TypeSecurityHotspot {
		r.Type = ""
	}
	return r.Type, strings.TrimSpace(r.Language), nil
}

// deriveType maps a finding Kind to an issue Type when no catalog rule is available.
func deriveType(kind finding.Kind) rule.Type {
	switch kind {
	case finding.KindQuality:
		return rule.TypeCodeSmell
	case finding.KindReliability:
		return rule.TypeBug
	case finding.KindSAST, finding.KindSecret, finding.KindMisconfig,
		finding.KindDAST, finding.KindExploitation, finding.KindSCA:
		return rule.TypeVulnerability
	default:
		return rule.TypeCodeSmell
	}
}
