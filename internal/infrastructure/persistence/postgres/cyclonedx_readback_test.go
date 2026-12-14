package postgres

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// ImportSBOMFile seals the submission and writes both stores. CycloneDX must read
// the normalized scan result, which has no copy of the submitted bytes.
func TestPostgresCycloneDXReadback(t *testing.T) {
	ctx, pool := setupTestDB(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const tenant, eng = "shop", "release"
	ctx = shared.WithTenant(ctx, tenant)
	ensureTestTenantAndEngagement(t, ctx, pool, tenant, eng, "", "")
	clock := &notificationTestClock{at: time.Unix(100, 0).UTC()}
	ids, audit := idgen.RandomID{}, NewAuditLog(pool)
	seals, err := evidenceuc.NewService(NewEvidenceStore(pool), nil, audit, clock, ids)
	check(err)
	artifacts := NewImportedSBOMStore(pool)
	svc := sca.NewService(NewEngagementRepository(pool), nil, nil, NewScanResultStore(pool), nil, nil, seals, ids, ports.Provenance{}, clock, audit, shared.SeverityHigh, 0, nil, nil, nil, nil, nil, nil, nil)
	svc.SetImportedSBOMStore(artifacts)
	source, err := os.ReadFile("testdata/cyclonedx-readback.json")
	check(err)
	replacement := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"widget","bom-ref":"app"}},"components":[{"type":"library","name":"only","purl":"pkg:npm/only@1"}]}`)
	var previous shared.ID
	for i, raw := range [][]byte{source, replacement} {
		filename := fmt.Sprintf("release-%d.json", i)
		digest := fmt.Sprintf("%x", sha256.Sum256(raw))
		res, err := svc.ImportSBOMFile(ctx, "operator", tenant, eng, filename, raw)
		check(err)
		active, err := artifacts.LatestByEngagement(ctx, tenant, eng)
		check(err)
		if active.ID == previous || active.Filename != filename || active.SHA256 != digest || res.Manifest.SBOMSHA256 != digest {
			t.Fatalf("wrong active submission: %+v", active.Metadata())
		}
		previous = active.ID
		report, err := seals.Verify(ctx, eng)
		check(err)
		if !report.Intact || report.Verified != i+1 {
			t.Fatalf("%s: verified %d evidence links, want %d", filename, report.Verified, i+1)
		}
		var submitted, stored any
		check(json.Unmarshal(raw, &submitted))
		check(json.Unmarshal(active.RawJSON, &stored))
		if !reflect.DeepEqual(submitted, stored) {
			t.Fatalf("%s: stored JSON value differs", filename)
		}
		data, err := svc.LatestResult(ctx, eng)
		check(err)
		var result sca.ScanResult
		check(json.Unmarshal(data, &result))
		if result.Manifest.SBOMSHA256 != digest || result.SBOM == nil || len(result.SBOM.Raw) != 0 ||
			result.SBOM.DependencyResolver != "cyclonedx-local-v1" ||
			!reflect.DeepEqual(result.SBOM.Components, res.SBOM.Components) || !reflect.DeepEqual(result.SBOM.Dependencies, res.SBOM.Dependencies) {
			t.Fatalf("%s: normalized scan result changed on readback", filename)
		}
		const checkout, cart, tax = "pkg:npm/checkout@1", "pkg:npm/cart@2", "pkg:npm/tax@3"
		want := []sbom.Dependency{}
		if i == 0 {
			want = []sbom.Dependency{
				{Ref: checkout, DependsOn: []string{cart}},
				{Ref: checkout, DependsOn: []string{tax, cart}},
				{Ref: cart, DependsOn: []string{tax}},
				{Ref: "storefront", ProjectRoot: true, DependsOn: []string{checkout}},
			}
		}
		if active.DependencyCount != len(want) || !reflect.DeepEqual(result.SBOM.Dependencies, want) {
			t.Fatalf("%s: normalized rows %+v, want %+v", filename, result.SBOM.Dependencies, want)
		}

		exported, err := svc.CycloneDX(ctx, eng)
		check(err)
		type component struct {
			Name, Version, PURL, Scope           string
			Ref                                  string `json:"bom-ref"`
			Hashes, Evidence, Licenses, Supplier any
		}
		type document struct {
			Metadata struct {
				Component struct {
					Name, Type string
					Ref        string `json:"bom-ref"`
				}
			}
			Components   []component
			Dependencies []struct {
				Ref       string
				DependsOn []string
			}
		}
		var input, output document
		check(json.Unmarshal(raw, &input))
		check(json.Unmarshal(exported, &output))
		subject := output.Metadata.Component
		if subject.Name != input.Metadata.Component.Name || subject.Type != "application" || subject.Ref == "" {
			t.Fatalf("%s: unexpected subject %+v", filename, subject)
		}
		packages := make(map[string]component)
		for _, c := range input.Components {
			c.Ref = c.PURL
			packages[c.PURL] = c
		}
		for _, c := range output.Components {
			if expected, ok := packages[c.PURL]; !ok || !reflect.DeepEqual(expected, c) {
				t.Fatalf("%s: unexpected or duplicate component %+v", filename, c)
			}
			delete(packages, c.PURL)
		}
		if len(packages) > 0 || active.ComponentCount != len(input.Components) {
			t.Fatalf("%s: missing packages %v", filename, packages)
		}
		rows := map[string][]string{}
		if i == 0 {
			rows = map[string][]string{subject.Ref: {checkout}, checkout: {cart, tax}, cart: {tax}}
		}
		for _, d := range output.Dependencies {
			children, ok := rows[d.Ref]
			if !ok || !reflect.DeepEqual(children, d.DependsOn) {
				t.Fatalf("%s: unexpected or duplicate row %+v, remaining %v", filename, d, rows)
			}
			delete(rows, d.Ref)
		}
		if len(rows) > 0 {
			t.Fatalf("%s: missing rows %v", filename, rows)
		}
	}
}
