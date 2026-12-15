package rulecatalog

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
)

// owasp2021PendingAlignment lists rules whose OWASP 2021 tags are known to contradict the
// published lists and are being corrected in a separate change. The test fails once an entry
// is aligned, so the exception cannot outlive the fix.
var owasp2021PendingAlignment = map[rule.Key]string{
	"openapi-no-global-security":       "CWE-306 is published under A07; corrected with owasp_authentication_test.go",
	"openapi-operation-security-empty": "CWE-306 is published under A07; corrected with owasp_authentication_test.go",
}

type owasp2021PinnedSource struct {
	Framework string `json:"framework"`
	Edition   string `json:"edition"`
	Source    struct {
		Repository string `json:"repository"`
		Revision   string `json:"revision"`
		Path       string `json:"path"`
		Section    string `json:"section"`
		Retrieved  string `json:"retrieved"`
	} `json:"source"`
	Categories []struct {
		ID      string   `json:"id"`
		File    string   `json:"file"`
		BlobSHA string   `json:"blob_sha"`
		SHA256  string   `json:"sha256"`
		CWEs    []string `json:"cwes"`
	} `json:"categories"`
}

func loadOWASP2021PinnedSource(t *testing.T) owasp2021PinnedSource {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "owasp2021_mapped_cwes.json"))
	if err != nil {
		t.Fatalf("read pinned OWASP 2021 source: %v", err)
	}
	var pinned owasp2021PinnedSource
	if err := json.Unmarshal(raw, &pinned); err != nil {
		t.Fatalf("decode pinned OWASP 2021 source: %v", err)
	}
	return pinned
}

func TestOWASP2021PublishedTableMatchesPinnedSource(t *testing.T) {
	pinned := loadOWASP2021PinnedSource(t)

	if pinned.Framework != "OWASP Top 10" || pinned.Edition != "2021" {
		t.Fatalf("pinned source is %q %q, want OWASP Top 10 2021", pinned.Framework, pinned.Edition)
	}
	if pinned.Source.Repository != "OWASP/Top10" || pinned.Source.Path != "2021/docs/en" ||
		pinned.Source.Section != "List of Mapped CWEs" || pinned.Source.Retrieved == "" {
		t.Fatalf("pinned source provenance incomplete: %+v", pinned.Source)
	}
	hex40 := regexp.MustCompile(`^[0-9a-f]{40}$`)
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	if !hex40.MatchString(pinned.Source.Revision) {
		t.Fatalf("source revision %q is not a full commit SHA", pinned.Source.Revision)
	}

	// Category sizes as published on each page's "List of Mapped CWEs" section.
	wantSizes := map[string]int{
		"A01:2021": 34, "A02:2021": 30, "A03:2021": 33, "A04:2021": 40, "A05:2021": 20,
		"A06:2021": 3, "A07:2021": 22, "A08:2021": 10, "A09:2021": 4, "A10:2021": 1,
	}
	if len(pinned.Categories) != len(wantSizes) {
		t.Fatalf("pinned source has %d categories, want %d", len(pinned.Categories), len(wantSizes))
	}
	cwePattern := regexp.MustCompile(`^CWE-[1-9][0-9]*$`)
	fromSource := make(map[string][]string)
	for _, category := range pinned.Categories {
		want, ok := wantSizes[category.ID]
		if !ok {
			t.Fatalf("unexpected category %q", category.ID)
		}
		if category.File == "" || !hex40.MatchString(category.BlobSHA) || !hex64.MatchString(category.SHA256) {
			t.Fatalf("%s: file, blob_sha or sha256 missing or malformed", category.ID)
		}
		if len(category.CWEs) != want {
			t.Fatalf("%s lists %d CWEs, the published page lists %d", category.ID, len(category.CWEs), want)
		}
		seen := make(map[string]bool, len(category.CWEs))
		for _, cwe := range category.CWEs {
			if !cwePattern.MatchString(cwe) || seen[cwe] {
				t.Fatalf("%s: malformed or duplicate CWE %q", category.ID, cwe)
			}
			seen[cwe] = true
			fromSource[cwe] = append(fromSource[cwe], category.ID)
		}
	}
	for cwe := range fromSource {
		sort.Strings(fromSource[cwe])
	}

	for cwe, want := range fromSource {
		if got := owasp2021PublishedByCWE[cwe]; !slices.Equal(got, want) {
			t.Errorf("owasp2021PublishedByCWE[%s] = %v, pinned source says %v", cwe, got, want)
		}
	}
	for cwe, got := range owasp2021PublishedByCWE {
		if _, ok := fromSource[cwe]; !ok {
			t.Errorf("owasp2021PublishedByCWE[%s] = %v, but no published list contains %s", cwe, got, cwe)
		}
	}
}

// TestCatalogOWASP2021TagsMatchPublishedLists pins every shipped rule, generated language packs
// included: a rule that carries OWASP 2021 tags and has at least one CWE in the published lists
// must carry exactly the published categories of those CWEs.
func TestCatalogOWASP2021TagsMatchPublishedLists(t *testing.T) {
	catalog, err := Default()
	if err != nil {
		t.Fatalf("Default() error: %v", err)
	}
	rules, err := catalog.List(context.Background())
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}

	checked := 0
	pendingSeen := make(map[rule.Key]bool)
	var mismatches []string
	for _, entry := range rules {
		var tags []string
		for _, tag := range entry.OWASP {
			if strings.HasSuffix(tag, ":2021") {
				tags = append(tags, tag)
			}
		}
		published := make(map[string]struct{})
		for _, cwe := range entry.CWE {
			for _, category := range owasp2021PublishedByCWE[normalizeCWE(cwe)] {
				published[category] = struct{}{}
			}
		}
		if len(tags) == 0 || len(published) == 0 {
			continue
		}
		checked++
		got := sortedSet(toSet(tags))
		want := sortedSet(published)
		aligned := slices.Equal(got, want)
		if _, pending := owasp2021PendingAlignment[entry.Key]; pending {
			pendingSeen[entry.Key] = true
			if aligned {
				t.Errorf("%s is aligned now; remove it from owasp2021PendingAlignment", entry.Key)
			}
			continue
		}
		if !aligned {
			mismatches = append(mismatches, string(entry.Key)+" "+strings.Join(entry.CWE, ",")+
				": tags "+strings.Join(got, ",")+", published "+strings.Join(want, ","))
		}
	}
	for key := range owasp2021PendingAlignment {
		if !pendingSeen[key] {
			t.Errorf("owasp2021PendingAlignment entry %s matches no tagged rule with a published CWE", key)
		}
	}
	if len(mismatches) > 0 {
		sort.Strings(mismatches)
		t.Errorf("%d rules contradict the published OWASP 2021 lists:\n%s",
			len(mismatches), strings.Join(mismatches, "\n"))
	}
	// Guards against the loop silently checking nothing, e.g. if CWE values change shape.
	if checked < 1000 {
		t.Fatalf("checked %d rules against the published lists, want at least 1000", checked)
	}
}

func TestReviewedOWASP2021FallbackExcludesPublishedCWEs(t *testing.T) {
	for cwe, category := range reviewedOWASP2021FallbackByCWE {
		if published := owasp2021PublishedByCWE[cwe]; len(published) > 0 {
			t.Errorf("fallback maps %s to %s, but OWASP publishes %s under %v", cwe, category, cwe, published)
		}
	}
}

func TestOWASP2021RuleKeyDecisionsAgreeWithPublishedLists(t *testing.T) {
	catalog, err := Default()
	if err != nil {
		t.Fatalf("Default() error: %v", err)
	}
	for key, category := range owasp2021ByRuleKey {
		entry, err := catalog.Get(context.Background(), key)
		if err != nil {
			t.Errorf("owasp2021ByRuleKey names %s, which is not in the catalog: %v", key, err)
			continue
		}
		for _, cwe := range entry.CWE {
			published := owasp2021PublishedByCWE[normalizeCWE(cwe)]
			if len(published) > 0 && !slices.Contains(published, category) {
				t.Errorf("owasp2021ByRuleKey maps %s to %s, but its %s is published under %v",
					key, category, cwe, published)
			}
		}
	}
}

func TestPublishedOWASP2021(t *testing.T) {
	tests := []struct {
		name     string
		cwe      string
		fallback []string
		want     []string
	}{
		{name: "listed CWE ignores fallback", cwe: "CWE-321", fallback: []string{"A07:2021"}, want: []string{"A02:2021"}},
		{name: "listed in two categories", cwe: "cwe-259 ", want: []string{"A02:2021", "A07:2021"}},
		{name: "unlisted CWE uses fallback", cwe: "CWE-134", fallback: []string{"A03:2021"}, want: []string{"A03:2021"}},
		{name: "unlisted without fallback", cwe: "CWE-134", want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := publishedOWASP2021(tt.cwe, tt.fallback...)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("publishedOWASP2021(%q) = %v, want %v", tt.cwe, got, tt.want)
			}
		})
	}

	got := publishedOWASP2021("CWE-259")
	got[0] = "mutated"
	if owasp2021PublishedByCWE["CWE-259"][0] != "A02:2021" {
		t.Fatal("publishedOWASP2021 returned the table's backing slice")
	}
}

func toSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}
