package rulecatalog

import (
	"fmt"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/rulemeta"
)

// reviewedOWASP2021FallbackByCWE is a Synapse-owned classification for shipped
// security rules whose CWE is not present in OWASP Top 10:2021's published
// mapped-CWE lists. These values are review decisions, not claims that OWASP
// publishes the same CWE crosswalk. Keeping them separate from
// owasp2021PublishedByCWE makes that provenance explicit and reviewable, and a
// test rejects any entry for a CWE the published lists already place.
var reviewedOWASP2021FallbackByCWE = map[string]string{
	// CWE-732 sits beside CWE-276 (Incorrect Default Permissions), which A01 lists.
	"CWE-732": "A01:2021",
	"CWE-939": "A01:2021",
	// Interpreter and query-construction weaknesses OWASP does not list, kept with
	// injection as the catalog classified them before this table existed.
	"CWE-111":  "A03:2021",
	"CWE-134":  "A03:2021",
	"CWE-749":  "A03:2021",
	"CWE-943":  "A03:2021",
	"CWE-1333": "A03:2021",
	// Leftover debug code and missing protection mechanisms, kept with
	// misconfiguration as the catalog classified them before this table existed.
	"CWE-489":  "A05:2021",
	"CWE-693":  "A05:2021",
	"CWE-119":  "A04:2021",
	"CWE-120":  "A04:2021",
	"CWE-242":  "A04:2021",
	"CWE-362":  "A04:2021",
	"CWE-367":  "A04:2021",
	"CWE-400":  "A04:2021",
	"CWE-404":  "A04:2021",
	"CWE-664":  "A04:2021",
	"CWE-697":  "A04:2021",
	"CWE-704":  "A04:2021",
	"CWE-758":  "A04:2021",
	"CWE-787":  "A04:2021",
	"CWE-823":  "A04:2021",
	"CWE-825":  "A04:2021",
	"CWE-908":  "A04:2021",
	"CWE-1007": "A04:2021",
	"CWE-1022": "A04:2021",
}

// A few catalog rules express a security-sensitive condition without a CWE.
// These are explicit rule-level review decisions for the same reason as the
// fallback table above.
var owasp2021ByRuleKey = map[rule.Key]string{
	"c:memset-cleared-by-compiler":     "A02:2021",
	"c:multiplication-overflow-malloc": "A04:2021",
	"c:vla-stack-allocation":           "A04:2021",
	"cloudformation-s3-no-versioning":  "A08:2021",
	"js-jquery-ajax-sync":              "A04:2021",
	"python-assert-for-validation":     "A04:2021",
	"python-bind-all-interfaces":       "A05:2021",
	"text:invisible-unicode":           "A08:2021",
}

// auditRuleMetadata completes OWASP coverage for security-quality rules that
// carry no OWASP tag. It uses an explicit rule-level decision when one exists,
// then the categories OWASP itself publishes for the rule's CWEs, and only when
// neither applies, the Synapse-reviewed fallback for CWEs OWASP does not list.
// It never copies another rule's tags: one wrong tag would otherwise spread to
// every untagged rule sharing the CWE. New unmapped security rules fail closed
// so additions cannot silently ship without an audit decision.
func auditRuleMetadata(entries []rule.Rule) ([]rule.Rule, error) {
	audited := make([]rule.Rule, len(entries))
	var unmapped []string
	for i, entry := range entries {
		current := entry.Clone()
		current.Name = rulemeta.DisplayName(string(current.Key), current.Name)
		if hasQuality(current, rule.QualitySecurity) && len(current.OWASP) == 0 {
			categories := make(map[string]struct{})
			if category, ok := owasp2021ByRuleKey[current.Key]; ok {
				categories[category] = struct{}{}
			}
			for _, cwe := range current.CWE {
				for _, category := range owasp2021PublishedByCWE[normalizeCWE(cwe)] {
					categories[category] = struct{}{}
				}
			}
			if len(categories) == 0 {
				for _, cwe := range current.CWE {
					if category, ok := reviewedOWASP2021FallbackByCWE[normalizeCWE(cwe)]; ok {
						categories[category] = struct{}{}
					}
				}
			}
			current.OWASP = sortedSet(categories)
			if len(current.OWASP) == 0 {
				unmapped = append(unmapped, string(current.Key))
			}
		}
		audited[i] = current
	}
	if len(unmapped) > 0 {
		sort.Strings(unmapped)
		return nil, fmt.Errorf("security rules without an OWASP mapping: %s", strings.Join(unmapped, ", "))
	}
	return audited, nil
}

// publishedOWASP2021 returns the categories OWASP Top 10:2021 publishes for cwe,
// or fallback when the published lists do not contain it. Rule builders that
// assign a category per family use it so a listed CWE never carries a category
// its published list contradicts.
func publishedOWASP2021(cwe string, fallback ...string) []string {
	if categories := owasp2021PublishedByCWE[normalizeCWE(cwe)]; len(categories) > 0 {
		return append([]string(nil), categories...)
	}
	return append([]string{}, fallback...)
}

func normalizeCWE(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}

func sortedSet(values map[string]struct{}) []string {
	if len(values) == 0 {
		return nil
	}
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func hasQuality(entry rule.Rule, want rule.Quality) bool {
	for _, quality := range entry.Qualities {
		if quality == want {
			return true
		}
	}
	return false
}
