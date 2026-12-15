package compliance

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// owaspFixture is testdata/owasp2021_reference.json: the complete "List of Mapped CWEs" of every OWASP Top 10
// 2021 category at a pinned OWASP/Top10 revision, plus the fixed comparison panel. It is transcribed from the
// publisher independently of cweControls, so the comparison below checks the production table against the
// source rather than against itself. The fixture's "reproduce" field records how to rebuild it.
type owaspFixture struct {
	Framework string `json:"framework"`
	Edition   string `json:"edition"`
	Source    struct {
		Repository string `json:"repository"`
		Revision   string `json:"revision"`
		Path       string `json:"path"`
		Retrieved  string `json:"retrieved"`
	} `json:"source"`
	Categories []struct {
		ID      string   `json:"id"`
		Title   string   `json:"title"`
		File    string   `json:"file"`
		BlobSHA string   `json:"blob_sha"`
		CWEs    []string `json:"cwes"`
	} `json:"categories"`
	Panel struct {
		CWEs []string `json:"cwes"`
	} `json:"panel"`
}

func loadOWASPFixture(t *testing.T) owaspFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/owasp2021_reference.json")
	if err != nil {
		t.Fatalf("read OWASP reference fixture: %v", err)
	}
	var f owaspFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("decode OWASP reference fixture: %v", err)
	}
	return f
}

// published returns category id -> set of CWE ids, as the publisher lists them.
func (f owaspFixture) published() map[string]map[string]bool {
	out := make(map[string]map[string]bool, len(f.Categories))
	for _, c := range f.Categories {
		set := make(map[string]bool, len(c.CWEs))
		for _, cwe := range c.CWEs {
			set[cwe] = true
		}
		out[c.ID] = set
	}
	return out
}

func (f owaspFixture) categoryIDs() []string {
	ids := make([]string, 0, len(f.Categories))
	for _, c := range f.Categories {
		ids = append(ids, c.ID)
	}
	sort.Strings(ids)
	return ids
}

// owaspTally counts the outcome of every (CWE, category) decision of a comparison.
type owaspTally struct {
	truePos, trueNeg int
	mismatches       []string
}

// compareOWASP checks every (CWE, category) pair of panel against published using lookup, which returns the
// OWASP category ids the production code assigns to a CWE.
func compareOWASP(published map[string]map[string]bool, categories, panel []string, lookup func(string) map[string]bool) owaspTally {
	var tally owaspTally
	for _, cwe := range panel {
		got := lookup(cwe)
		for _, cat := range categories {
			want := published[cat][cwe]
			switch {
			case want && got[cat]:
				tally.truePos++
			case !want && !got[cat]:
				tally.trueNeg++
			case want:
				tally.mismatches = append(tally.mismatches, fmt.Sprintf("%s: missing %s", cwe, cat))
			default:
				tally.mismatches = append(tally.mismatches, fmt.Sprintf("%s: extra %s", cwe, cat))
			}
		}
	}
	return tally
}

func owaspIDs(cs []Control) map[string]bool {
	out := map[string]bool{}
	for _, c := range cs {
		if c.Framework == "OWASP-2021" {
			out[c.ID] = true
		}
	}
	return out
}

// TestOWASP2021ReferencePanel compares all 240 (CWE, category) decisions of the fixed panel against the
// published lists, through both lookup paths a reader uses. The panel yields 21 memberships and 219
// negatives at the pinned revision; CWE-295 is in A07:2021 and in no other category.
func TestOWASP2021ReferencePanel(t *testing.T) {
	f := loadOWASPFixture(t)
	ref := OWASPReference()
	if f.Framework != ref.Framework || f.Edition != ref.Edition || f.Source.Revision != ref.Revision || f.Source.Retrieved != ref.Retrieved {
		t.Fatalf("fixture source %s %s @ %s (%s) does not match OWASPReference %+v", f.Framework, f.Edition, f.Source.Revision, f.Source.Retrieved, ref)
	}
	categories := f.categoryIDs()
	wantCategories := []string{"A01:2021", "A02:2021", "A03:2021", "A04:2021", "A05:2021", "A06:2021", "A07:2021", "A08:2021", "A09:2021", "A10:2021"}
	if !reflect.DeepEqual(categories, wantCategories) {
		t.Fatalf("fixture categories = %v, want the ten OWASP 2021 categories", categories)
	}
	if len(f.Panel.CWEs) != 24 {
		t.Fatalf("panel has %d CWEs, want 24", len(f.Panel.CWEs))
	}
	published := f.published()

	paths := map[string]func(string) map[string]bool{
		"ControlsFor":                   func(cwe string) map[string]bool { return owaspIDs(ControlsFor(cwe)) },
		"ControlsForFinding(no rule)":   func(cwe string) map[string]bool { return owaspIDs(ControlsForFinding(cwe, "")) },
		"ControlsForFinding(with rule)": func(cwe string) map[string]bool { return owaspIDs(ControlsForFinding(cwe, "kubernetes-privileged")) },
		"ControlsFor(lower-case, bare)": func(cwe string) map[string]bool { return owaspIDs(ControlsFor(strings.ToLower(cwe))) },
		"ControlsForFinding(number only)": func(cwe string) map[string]bool {
			return owaspIDs(ControlsForFinding(strings.TrimPrefix(cwe, "CWE-"), ""))
		},
	}
	for name, lookup := range paths {
		tally := compareOWASP(published, categories, f.Panel.CWEs, lookup)
		if len(tally.mismatches) != 0 {
			t.Errorf("%s disagrees with the published OWASP 2021 lists: %v", name, tally.mismatches)
		}
		if tally.truePos != 21 || tally.trueNeg != 219 || tally.truePos+tally.trueNeg+len(tally.mismatches) != 240 {
			t.Errorf("%s: %d memberships, %d negatives, %d mismatches; want 21, 219, 0 across 240 decisions", name, tally.truePos, tally.trueNeg, len(tally.mismatches))
		}
	}

	for _, got := range [][]Control{ControlsFor("CWE-295"), ControlsForFinding("CWE-295", ""), ControlsForFinding("CWE-295", "kubernetes-privileged")} {
		ids := owaspIDs(got)
		if !ids["A07:2021"] || ids["A02:2021"] || len(ids) != 1 {
			t.Errorf("CWE-295 must map to OWASP A07:2021 only, got %+v", got)
		}
	}
}

// TestOWASP2021ReferenceDetectsAlteredDecision proves the comparison is not vacuous: changing one expected
// decision in a copy of the reference makes it fail.
func TestOWASP2021ReferenceDetectsAlteredDecision(t *testing.T) {
	f := loadOWASPFixture(t)
	categories := f.categoryIDs()
	lookup := func(cwe string) map[string]bool { return owaspIDs(ControlsFor(cwe)) }

	for _, tc := range []struct {
		name   string
		mutate func(map[string]map[string]bool)
		want   []string
	}{
		{
			name:   "CWE-295 moved back to A02",
			mutate: func(p map[string]map[string]bool) { delete(p["A07:2021"], "CWE-295"); p["A02:2021"]["CWE-295"] = true },
			want:   []string{"CWE-295: extra A07:2021", "CWE-295: missing A02:2021"},
		},
		{
			name:   "a membership dropped",
			mutate: func(p map[string]map[string]bool) { delete(p["A03:2021"], "CWE-90") },
			want:   []string{"CWE-90: extra A03:2021"},
		},
		{
			name:   "a negative turned into a membership",
			mutate: func(p map[string]map[string]bool) { p["A01:2021"]["CWE-732"] = true },
			want:   []string{"CWE-732: missing A01:2021"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			published := f.published() // a fresh copy per case
			tc.mutate(published)
			got := compareOWASP(published, categories, f.Panel.CWEs, lookup).mismatches
			sort.Strings(got)
			want := append([]string(nil), tc.want...)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("mismatches = %v, want %v", got, want)
			}
		})
	}
}

// TestOWASPRowsMatchPublishedLists checks every OWASP control in cweControls, inside or outside the panel:
// each assigned category must list the CWE, every category that lists a mapped CWE must be assigned, and the
// title must be the published one. A row added later is held to the same source.
func TestOWASPRowsMatchPublishedLists(t *testing.T) {
	f := loadOWASPFixture(t)
	published := f.published()
	titles := map[string]string{}
	for _, c := range f.Categories {
		titles[c.ID] = c.Title
	}
	for cwe, controls := range cweControls {
		assigned := map[string]bool{}
		for _, c := range controls {
			if c.Framework != "OWASP-2021" {
				continue
			}
			assigned[c.ID] = true
			if !published[c.ID][cwe] {
				t.Errorf("%s is assigned %s, which does not list it at OWASP/Top10 %s", cwe, c.ID, f.Source.Revision)
			}
			if titles[c.ID] != c.Title {
				t.Errorf("%s title %q, want the published %q", c.ID, c.Title, titles[c.ID])
			}
		}
		if len(assigned) == 0 {
			continue // a row without OWASP claims none; unmapped CWEs are covered by the panel test
		}
		for cat, cwes := range published {
			if cwes[cwe] && !assigned[cat] {
				t.Errorf("%s is listed under %s but not assigned it", cwe, cat)
			}
		}
	}
}

// TestOWASPPanelIsTheBaselineCWESet keeps the panel tied to what Synapse joins on: a CWE added to the
// baseline must get a reference decision here before it ships. SAB-CRYPTO-1 is a Synapse control defined
// independently of OWASP, so moving CWE-295 between OWASP categories must not change its membership.
func TestOWASPPanelIsTheBaselineCWESet(t *testing.T) {
	f := loadOWASPFixture(t)
	var baseline []string
	var crypto []string
	for _, c := range BaselineSpec().Controls {
		baseline = append(baseline, c.CWEs...)
		if c.ID == "SAB-CRYPTO-1" {
			crypto = c.CWEs
		}
	}
	panel := append([]string(nil), f.Panel.CWEs...)
	sort.Strings(baseline)
	sort.Strings(panel)
	if !reflect.DeepEqual(baseline, panel) {
		t.Errorf("baseline CWEs %v differ from the reference panel %v", baseline, panel)
	}
	if want := []string{"CWE-327", "CWE-295", "CWE-326", "CWE-338", "CWE-916"}; !reflect.DeepEqual(crypto, want) {
		t.Errorf("SAB-CRYPTO-1 CWEs = %v, want %v unchanged", crypto, want)
	}
}

// TestNonOWASPAssociationsUnchanged pins the PCI and ISO controls of every panel CWE. Adding or correcting an
// OWASP membership must leave the other frameworks exactly as they were: the rows added for the panel carry
// OWASP only, and CWE-295 keeps ISO A.8.28 without gaining PCI 6.2.4.
func TestNonOWASPAssociationsUnchanged(t *testing.T) {
	want := map[string][]string{
		"CWE-89":  {"ISO-27001-2022 A.8.28", "PCI-DSS-4.0 6.2.4"},
		"CWE-79":  {"ISO-27001-2022 A.8.28", "PCI-DSS-4.0 6.2.4"},
		"CWE-78":  {"ISO-27001-2022 A.8.28", "PCI-DSS-4.0 6.2.4"},
		"CWE-94":  {"ISO-27001-2022 A.8.28", "PCI-DSS-4.0 6.2.4"},
		"CWE-22":  {"ISO-27001-2022 A.8.28", "PCI-DSS-4.0 6.2.4"},
		"CWE-327": {"ISO-27001-2022 A.8.28", "PCI-DSS-4.0 6.2.4"},
		"CWE-798": {"ISO-27001-2022 A.8.28", "PCI-DSS-4.0 6.2.4"},
		"CWE-918": {"ISO-27001-2022 A.8.28"},
		"CWE-295": {"ISO-27001-2022 A.8.28"},
		"CWE-502": {"ISO-27001-2022 A.8.28"},
	}
	f := loadOWASPFixture(t)
	for _, cwe := range f.Panel.CWEs {
		var got []string
		for _, c := range ControlsFor(cwe) {
			if c.Framework != "OWASP-2021" {
				got = append(got, c.Framework+" "+c.ID)
			}
		}
		if !reflect.DeepEqual(got, want[cwe]) {
			t.Errorf("%s non-OWASP controls = %v, want %v", cwe, got, want[cwe])
		}
	}
}

// TestOWASPLookupSpellingsAndUnsupported: every equivalent spelling of a panel CWE returns the identical
// control list on both paths, and a CWE no OWASP 2021 list names (or an empty or malformed one) gets no
// OWASP category.
func TestOWASPLookupSpellingsAndUnsupported(t *testing.T) {
	f := loadOWASPFixture(t)
	for _, cwe := range f.Panel.CWEs {
		n := strings.TrimPrefix(cwe, "CWE-")
		if _, err := strconv.Atoi(n); err != nil {
			t.Fatalf("panel entry %q is not CWE-<n>", cwe)
		}
		canonical := ControlsFor(cwe)
		for _, variant := range []string{"cwe-" + n, " " + cwe + " ", n, "CWE-0" + n, "Cwe-" + n} {
			if got := ControlsFor(variant); !reflect.DeepEqual(got, canonical) {
				t.Errorf("ControlsFor(%q) = %+v, want %+v", variant, got, canonical)
			}
			if got := ControlsForFinding(variant, ""); !reflect.DeepEqual(got, canonical) {
				t.Errorf("ControlsForFinding(%q) = %+v, want %+v", variant, got, canonical)
			}
		}
	}
	for _, cwe := range []string{"CWE-943", "CWE-1336", "CWE-732", "", "   ", "CWE-", "CWE-abc", "A07:2021"} {
		if ids := owaspIDs(ControlsForFinding(cwe, "")); len(ids) != 0 {
			t.Errorf("%q must carry no OWASP category, got %v", cwe, ids)
		}
	}
}
