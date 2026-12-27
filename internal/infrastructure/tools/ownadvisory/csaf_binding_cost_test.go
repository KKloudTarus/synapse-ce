package ownadvisory

import (
	"strconv"
	"strings"
	"testing"
)

// Several composite ids can name the same package on the same platform.
// Count the ids separately, but do not copy the package name for every listing.
func TestCSAFRepeatedRangeEndpointsShareBinding(t *testing.T) {
	const count = 32
	purls := map[string]string{"pkg": "pkg:rpm/redhat/" + strings.Repeat("a", 256) + "@1-1.el9?arch=x86_64"}
	cpes := map[string]string{"os": "cpe:/o:redhat:enterprise_linux:9"}
	rels := map[string]csafRel{}
	var ids []string
	for i := range count {
		id := strconv.Itoa(i)
		rels[id] = csafRel{pkgRef: "pkg", platformRef: "os"}
		ids = append(ids, id)
	}
	measure := func(first, last []string) float64 {
		var v csafVulnDoc
		v.ProductStatus.FirstAffected = first
		v.ProductStatus.LastAffected = last
		var coverage CSAFCoverage
		n := testing.AllocsPerRun(5, func() {
			coverage = CSAFCoverage{}
			if got := v.affected(newCSAFProducts(cpes, purls, nil, rels), false, &coverage); len(got) != 0 {
				t.Fatalf("endpoints produced %d affected packages", len(got))
			}
		})
		coverage.publish()
		if len(coverage.Unresolved) != 1 || coverage.Unresolved[0].Reason != CSAFReasonRangeEnd || coverage.BindingCount() != len(first) {
			t.Fatalf("coverage for %d products: %+v", len(first), coverage.Unresolved)
		}
		return n
	}
	one := measure(ids[:1], nil)
	many := measure(ids, nil)
	twice := measure(ids, ids)
	// Uppercase package names require a copy if vendor detection lowercases
	// the URL. That work should happen once per package, not per id.
	purls["pkg"] = strings.ReplaceAll(purls["pkg"], strings.Repeat("a", 256), strings.Repeat("A", 256))
	upper := measure(ids, ids)
	if upper > twice+8 {
		t.Errorf("uppercase name: %.0f allocations, lowercase: %.0f", upper, twice)
	}
	t.Logf("allocations for one, distinct and replayed ids: %.0f, %.0f, %.0f", one, many, twice)
	// Allow the coverage heap to store each distinct id, and map growth.
	if many > one+3*count || twice > many+8 {
		t.Fatalf("allocations for one, distinct and replayed ids: %.0f, %.0f, %.0f", one, many, twice)
	}
}

// A product definition belongs to the document. Its length should not affect
// the per-entry allocation cost of repeating the same reference.
func TestCSAFRepeatedProductDecodesOnce(t *testing.T) {
	measure := func(count, length int) float64 {
		entries := strings.TrimSuffix(strings.Repeat(`{"cve":"CVE-2099-0001","product_status":{"known_affected":["P"]}},`, count), ",")
		data := []byte(`{"product_tree":{"full_product_names":[{"product_id":"P","product_identification_helper":{"cpe":"cpe:2.3:a:x:` +
			strings.Repeat("a", length) + `:1.0:*:*:*:*:python:*:*"}}]},"vulnerabilities":[` + entries + `]}`)
		return testing.AllocsPerRun(3, func() {
			got, err := ParseCSAF(data)
			if err != nil || len(got) != 1 || len(got[0].Affected) != 1 || len(got[0].Affected[0].Package) != length {
				t.Fatalf("unexpected repeated product: %v, err=%v", got, err)
			}
		})
	}
	short := measure(32, 8) - measure(1, 8)
	long := measure(32, 8192) - measure(1, 8192)
	if long > short+32 {
		t.Fatalf("extra allocations for 31 references: %.0f short, %.0f long", short, long)
	}
}
