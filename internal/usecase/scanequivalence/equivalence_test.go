package scanequivalence

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func loadFixture(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/full_scope_result.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func encode(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func list(doc map[string]any, key string) []any { return doc[key].([]any) }

func object(v any) map[string]any { return v.(map[string]any) }

func TestCompareMatchesIdenticalAndBenignVariants(t *testing.T) {
	cases := map[string]func(map[string]any){
		"identical": func(map[string]any) {},
		"records reordered": func(d map[string]any) {
			f := list(d, "findings")
			f[0], f[2] = f[2], f[0]
			e := list(d, "engine_outcomes")
			e[0], e[1] = e[1], e[0]
			l := list(d, "languages")
			l[0], l[1] = l[1], l[0]
		},
		"volatile run fields changed": func(d map[string]any) {
			d["scan_id"] = "scan-2026-12-21-b"
			ev := object(list(d, "debug_events")[0])
			ev["started_at"] = "2026-12-21T11:00:00Z"
			ev["finished_at"] = "2026-12-21T11:00:01Z"
			ev["duration_ms"] = 987
			for _, f := range list(d, "findings") {
				object(f)["EvaluatedAt"] = "2026-12-21T11:30:00Z"
				object(f)["ID"] = "finding-from-another-run"
				object(f)["EngagementID"] = "engagement-from-another-run"
				audit := object(object(f)["Audit"])
				audit["CreatedAt"] = "2026-12-21T11:30:00Z"
				audit["UpdatedAt"] = "2026-12-21T11:30:01Z"
			}
			sbomAudit := object(object(d["sbom"])["Audit"])
			sbomAudit["CreatedAt"] = "2026-12-21T11:30:02Z"
			sbomAudit["UpdatedAt"] = "2026-12-21T11:30:02Z"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			base := loadFixture(t)
			cand := loadFixture(t)
			mutate(cand)
			res, err := Compare(encode(t, base), encode(t, cand), DefaultPolicy())
			if err != nil {
				t.Fatal(err)
			}
			if !res.Equivalent || len(res.Differences) != 0 {
				t.Fatalf("want equivalent, got %+v", res.Differences)
			}
			if res.BaselineDigest != res.CandidateDigest {
				t.Fatalf("equivalent results have different digests: %s %s", res.BaselineDigest, res.CandidateDigest)
			}
		})
	}
}

func TestCompareRejectsChangedWork(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(map[string]any)
		dimension string
		path      string
		kind      string
	}{
		{"dropped record", func(d map[string]any) { d["findings"] = list(d, "findings")[:2] }, DimensionRecords, "findings", KindDropped},
		{"changed location", func(d map[string]any) {
			object(object(list(d, "findings")[1])["SourceLocation"])["StartLine"] = 8
		}, DimensionRecords, "findings", KindAdded},
		{"changed coverage", func(d map[string]any) {
			c := object(list(d, "analysis_coverage")[0])
			c["complete"] = false
			c["truncated"] = true
		}, DimensionCoverage, "analysis_coverage", KindAdded},
		{"omitted analysis dimension", func(d map[string]any) { delete(d, "analysis_coverage") }, DimensionCoverage, "analysis_coverage", KindDropped},
		{"additional skipped input", func(d map[string]any) {
			d["iac_unprocessed_inputs"] = append(list(d, "iac_unprocessed_inputs"), map[string]any{"kind": "kustomization", "path": "overlays/prod", "reason": "renderer_unavailable"})
		}, DimensionExclusions, "iac_unprocessed_inputs", KindAdded},
		{"altered status", func(d map[string]any) {
			o := object(list(d, "engine_outcomes")[1])
			o["execution"] = "skipped"
			o["coverage"] = "none"
		}, DimensionStatus, "engine_outcomes", KindAdded},
		{"gate decision", func(d map[string]any) { object(d["gate"])["background_exempt"] = 1 }, DimensionStatus, "gate.background_exempt", KindChanged},
		{"truncation", func(d map[string]any) {
			a := object(list(d, "result_accounting")[0])
			a["result_limit_reached"] = true
			a["results_omitted"] = 2
		}, DimensionTruncation, "result_accounting", KindAdded},
		{"new error", func(d map[string]any) { d["source_warnings"] = []any{"secrets engine timed out"} }, DimensionErrors, "source_warnings", KindAdded},
		{"input identity", func(d map[string]any) { d["vuln_db_snapshot"] = "osv.dev@2026-12-21" }, DimensionInputs, "vuln_db_snapshot", KindChanged},
		{"skipped files in debug counts", func(d map[string]any) {
			object(object(list(d, "debug_events")[0])["counts"])["files"] = 300
		}, DimensionStatus, "debug_events", KindAdded},
		{"data-flow steps reordered", func(d map[string]any) {
			steps := object(object(list(d, "findings")[0])["DataFlow"])["steps"].([]any)
			steps[0], steps[2] = steps[2], steps[0]
		}, DimensionRecords, "findings", KindAdded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := loadFixture(t)
			cand := loadFixture(t)
			tc.mutate(cand)
			res, err := Compare(encode(t, base), encode(t, cand), DefaultPolicy())
			if err != nil {
				t.Fatal(err)
			}
			if res.Equivalent {
				t.Fatal("a changed result compared as equivalent")
			}
			found := false
			for _, d := range res.Differences {
				if d.Dimension == tc.dimension && d.Path == tc.path && d.Kind == tc.kind {
					found = true
				}
				if d.ElementDigest == "" {
					t.Fatalf("difference without an element digest: %+v", d)
				}
			}
			if !found {
				t.Fatalf("want a %s %s difference at %s, got %+v", tc.dimension, tc.kind, tc.path, res.Differences)
			}
		})
	}
}

func TestCompareCountsMultiplicity(t *testing.T) {
	base := loadFixture(t)
	base["findings"] = append(list(base, "findings"), list(base, "findings")[2])
	cand := loadFixture(t)
	res, err := Compare(encode(t, base), encode(t, cand), DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if res.Equivalent || len(res.Differences) != 1 {
		t.Fatalf("want one difference, got %+v", res.Differences)
	}
	d := res.Differences[0]
	if d.Kind != KindDropped || d.BaselineCount != 2 || d.CandidateCount != 1 {
		t.Fatalf("want a dropped duplicate counted 2 against 1, got %+v", d)
	}
}

func TestCompareRejectsMalformedResults(t *testing.T) {
	good := encode(t, loadFixture(t))
	for name, raw := range map[string][]byte{
		"not json":      []byte("{"),
		"not an object": []byte("[1,2]"),
		"trailing data": append(append([]byte{}, good...), []byte(" {}")...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Compare(good, raw, DefaultPolicy()); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestCompareCapsReportedDifferences(t *testing.T) {
	base := loadFixture(t)
	cand := loadFixture(t)
	extra := make([]any, 0, MaxReportedDifferences+5)
	for i := 0; i < MaxReportedDifferences+5; i++ {
		extra = append(extra, map[string]any{"ID": "x", "n": i})
	}
	cand["findings"] = append(list(cand, "findings"), extra...)
	res, err := Compare(encode(t, base), encode(t, cand), DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if res.Equivalent || len(res.Differences) != MaxReportedDifferences || res.OmittedDifferences != 5 {
		t.Fatalf("want %d listed and 5 omitted, got %d and %d", MaxReportedDifferences, len(res.Differences), res.OmittedDifferences)
	}
}

func TestVolatilePathsDropOnlyTheirOwnPath(t *testing.T) {
	base := []byte(`{"findings":[{"ID":"f-1","EngagementID":"e-1","DedupKey":"sast:r:a.go:3"}],"vulnerabilities":[{"ID":"CVE-2021-1"}]}`)
	cases := map[string]struct {
		candidate  string
		equivalent bool
		path       string
	}{
		"finding run identity changed": {
			candidate:  `{"findings":[{"ID":"f-2","EngagementID":"e-2","DedupKey":"sast:r:a.go:3"}],"vulnerabilities":[{"ID":"CVE-2021-1"}]}`,
			equivalent: true,
		},
		"finding dedup key changed": {
			candidate: `{"findings":[{"ID":"f-2","EngagementID":"e-2","DedupKey":"sast:r:a.go:4"}],"vulnerabilities":[{"ID":"CVE-2021-1"}]}`,
			path:      "findings",
		},
		"vulnerability ID changed": {
			candidate: `{"findings":[{"ID":"f-1","EngagementID":"e-1","DedupKey":"sast:r:a.go:3"}],"vulnerabilities":[{"ID":"CVE-2021-2"}]}`,
			path:      "vulnerabilities",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := Compare(base, []byte(tc.candidate), DefaultPolicy())
			if err != nil {
				t.Fatal(err)
			}
			if res.Equivalent != tc.equivalent {
				t.Fatalf("equivalent = %v, want %v: %+v", res.Equivalent, tc.equivalent, res.Differences)
			}
			if !tc.equivalent && (len(res.Differences) == 0 || res.Differences[0].Path != tc.path) {
				t.Fatalf("differences = %+v, want one at %s", res.Differences, tc.path)
			}
		})
	}
}

// TestCompareKeepsDependencyPathOrder covers a vulnerability's dependency path, which runs from a
// top-level dependency down to the affected component: the same packages in another order name another
// chain, so the reordered path is different work, not benign reordering.
func TestCompareKeepsDependencyPathOrder(t *testing.T) {
	base := []byte(`{"vulnerabilities":[{"ID":"CVE-2021-23337","Path":["pkg:npm/app@1.0.0","pkg:npm/express@4.17.1","pkg:npm/lodash@4.17.20"]}]}`)
	cand := []byte(`{"vulnerabilities":[{"ID":"CVE-2021-23337","Path":["pkg:npm/app@1.0.0","pkg:npm/lodash@4.17.20","pkg:npm/express@4.17.1"]}]}`)
	res, err := Compare(base, cand, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if res.Equivalent || len(res.Differences) != 2 || res.Differences[0].Dimension != DimensionRecords || res.Differences[0].Path != "vulnerabilities" {
		t.Fatalf("a reordered dependency path compared as %v: %+v", res.Equivalent, res.Differences)
	}
}

func TestPolicyDigestAndValidation(t *testing.T) {
	p := DefaultPolicy()
	q := DefaultPolicy()
	q.VolatileKeys = []string{"started_at", "UpdatedAt", "sealed_at", "finished_at", "duration_ms", "EvaluatedAt", "CreatedAt"}
	if p.Digest() != q.Digest() {
		t.Fatal("key order changed the policy digest")
	}
	q.VolatileKeys = q.VolatileKeys[1:]
	if p.Digest() == q.Digest() {
		t.Fatal("removing a volatile key kept the digest")
	}
	for name, change := range map[string]func(*Policy){
		"version":        func(r *Policy) { r.Version = "scan-equivalence-policy-v2" },
		"ordered keys":   func(r *Policy) { r.OrderedKeys = nil },
		"top-level keys": func(r *Policy) { r.VolatileTopLevelKeys = nil },
		"volatile paths": func(r *Policy) { r.VolatilePaths = []string{"findings.ID"} },
	} {
		r := DefaultPolicy()
		change(&r)
		if r.Digest() == p.Digest() {
			t.Errorf("changing the policy's %s kept the digest", name)
		}
	}
	for name, bad := range map[string]Policy{
		"no version":    {VolatileKeys: []string{"a"}},
		"empty key":     {Version: "v", VolatileKeys: []string{" "}},
		"repeated key":  {Version: "v", OrderedKeys: []string{"steps", "steps"}},
		"repeated root": {Version: "v", VolatileTopLevelKeys: []string{"scan_id", "scan_id"}},
		"repeated path": {Version: "v", VolatilePaths: []string{"findings.ID", "findings.ID"}},
		"empty path":    {Version: "v", VolatilePaths: []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := bad.Validate(); err == nil {
				t.Fatal("want a validation error")
			}
			if _, err := Compare([]byte("{}"), []byte("{}"), bad); err == nil {
				t.Fatal("Compare accepted an invalid policy")
			}
		})
	}
}

// TestEveryScanResultFieldHasADimension keeps the dimension table in step with the result the CLI
// prints. A new field still gets compared, but a reader of the differences should see what it means.
func TestEveryScanResultFieldHasADimension(t *testing.T) {
	typ := reflect.TypeOf(sca.ScanResult{})
	volatile := setOf(DefaultPolicy().VolatileTopLevelKeys)
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		if _, ok := volatile[name]; ok {
			continue
		}
		if DimensionOf(name) == DimensionOther {
			t.Errorf("scan result field %q (%s) has no dimension", name, f.Name)
		}
	}
}
