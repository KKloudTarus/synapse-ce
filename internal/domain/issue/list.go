package issue

import (
	"sort"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// List applies the filter to a complete set of issues and returns one page, newest first. Facets and
// summary cover the filtered set before paging, so moving to the next page never shrinks the counts.
func List(all []Issue, filter ListFilter) Page {
	items := make([]Issue, 0, len(all))
	for _, item := range all {
		if filter.matches(item) {
			items = append(items, item)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].LastSeenAt.Equal(items[j].LastSeenAt) {
			return items[i].ID > items[j].ID
		}
		return items[i].LastSeenAt.After(items[j].LastSeenAt)
	})
	page := Page{Facets: facetsOf(items), Summary: summaryOf(items)}
	if !filter.BeforeLastSeenAt.IsZero() {
		items = afterCursor(items, filter.BeforeLastSeenAt, filter.BeforeID)
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 25
	}
	page.Items = items
	if len(items) > limit {
		page.Items = items[:limit]
		last := page.Items[len(page.Items)-1]
		page.Next = &Cursor{BeforeLastSeenAt: last.LastSeenAt, BeforeID: last.ID}
	}
	return page
}

func (filter ListFilter) matches(item Issue) bool {
	if filter.Status != nil && item.Status != *filter.Status {
		return false
	}
	if filter.Type != nil && item.Type != *filter.Type {
		return false
	}
	if filter.Severity != nil && item.Severity != *filter.Severity {
		return false
	}
	if rk := strings.TrimSpace(filter.RuleKey); rk != "" && item.RuleKey != rk {
		return false
	}
	if lang := strings.TrimSpace(filter.Language); lang != "" && !strings.EqualFold(item.Language, lang) {
		return false
	}
	if p := strings.TrimSpace(filter.PathPrefix); p != "" && !strings.HasPrefix(item.File, p) {
		return false
	}
	if (filter.NewCodeOnly || filter.Lens == LensNewCode) && !item.IsNew {
		return false
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Search)); q != "" {
		hay := strings.ToLower(strings.Join([]string{item.Key, item.RuleKey, item.Title, item.Description, item.Location}, "\x00"))
		if !strings.Contains(hay, q) {
			return false
		}
	}
	return true
}

func afterCursor(items []Issue, beforeAt time.Time, beforeID shared.ID) []Issue {
	for i, item := range items {
		if item.LastSeenAt.Before(beforeAt) || (item.LastSeenAt.Equal(beforeAt) && item.ID < beforeID) {
			return items[i:]
		}
	}
	return nil
}

func facetsOf(items []Issue) Facets {
	out := Facets{Types: map[string]int{}, Statuses: map[string]int{}, Severities: map[string]int{}, RuleKeys: map[string]int{}, Languages: map[string]int{}}
	for _, item := range items {
		out.Types[string(item.Type)]++
		out.Statuses[string(item.Status)]++
		out.Severities[string(item.Severity)]++
		out.RuleKeys[item.RuleKey]++
		if item.Language != "" {
			out.Languages[item.Language]++
		}
	}
	return out
}

func summaryOf(items []Issue) Summary {
	out := Summary{Total: len(items)}
	for _, item := range items {
		if item.Status.Resolved() {
			out.Resolved++
		} else {
			out.Open++
		}
	}
	return out
}
