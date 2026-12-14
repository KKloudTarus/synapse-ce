package sca

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestCycloneDXImportResolvesDocumentReferences(t *testing.T) {
	const pkg = "pkg:npm/cart@2"
	for _, test := range []struct {
		name, subject string
		root          bool
		parent        string
	}{
		{"application", `{"type":"application","name":"store","bom-ref":"subject"}`, true, "subject"},
		{"library", `{"type":"library","name":"store","version":"1","purl":"pkg:npm/store@1","bom-ref":"subject"}`, false, "pkg:npm/store@1"},
		{"unrelated", `{"type":"application","name":"store","bom-ref":"elsewhere"}`, false, "subject"},
	} {
		t.Run(test.name, func(t *testing.T) {
			doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":` + test.subject + `},
                "components":[null,{"type":"library","name":"cart","version":"2","purl":"pkg:npm/cart@2","bom-ref":"bundle"},
                    {"type":"library","name":"tax","version":"3","bom-ref":"rates"}],
                "dependencies":[{"ref":"subject","dependsOn":["bundle"]},{"ref":"bundle","dependsOn":["rates"]},
                    {"ref":"bundle","dependsOn":["rates","absent"]},{"ref":"rates","dependsOn":["bundle"]}]}`)
			parsed, err := parseCycloneDX(doc)
			if err != nil {
				t.Fatal(err)
			}
			want := []sbom.Dependency{
				{Ref: test.parent, ProjectRoot: test.root, DependsOn: []string{pkg}},
				{Ref: pkg, DependsOn: []string{"tax@3"}},
				{Ref: pkg, DependsOn: []string{"tax@3"}},
				{Ref: "tax@3", DependsOn: []string{pkg}},
			}
			if test.name == "unrelated" {
				want = want[1:]
			}
			if !reflect.DeepEqual(parsed.Dependencies, want) {
				t.Fatalf("imported rows %+v, want %+v", parsed.Dependencies, want)
			}
			result := buildCycloneDX(&sbom.SBOM{Components: parsed.Components, Dependencies: parsed.Dependencies}, parsed.TargetRef, time.Time{})
			refs := map[string]string{}
			for _, c := range result.Components {
				refs[c.Name] = c.BOMRef
			}
			if refs["tax"] == "" || refs["cart"] != pkg {
				t.Fatalf("missing components %v", refs)
			}
			rows := map[string][]string{pkg: {refs["tax"]}, refs["tax"]: {pkg}}
			if test.root {
				rows[result.Metadata.Component.BOMRef] = []string{pkg}
			} else if test.name == "library" {
				rows[test.parent] = []string{pkg}
			}
			for _, dep := range result.Dependencies {
				if children, ok := rows[dep.Ref]; !ok || !reflect.DeepEqual(children, dep.DependsOn) {
					t.Fatalf("unexpected row %+v, remaining %v", dep, rows)
				}
				delete(rows, dep.Ref)
			}
			if len(rows) > 0 {
				t.Fatalf("missing exported rows %v", rows)
			}
		})
	}
}

func TestCycloneDXAmbiguousReferencesDoNotCreateEdges(t *testing.T) {
	parsed, err := parseCycloneDX([]byte(`{
        "bomFormat":"CycloneDX","specVersion":"1.6",
        "metadata":{"component":{"type":"application","name":"store","bom-ref":"subject"}},
        "components":[
            {"name":"a","bom-ref":"same"},{"name":"b","bom-ref":"same"},
            {"name":"c","bom-ref":"subject"},{"name":"leaf","bom-ref":"child"}
        ],
        "dependencies":[
            {"ref":"same","dependsOn":["child"]},{"ref":"subject","dependsOn":["child"]},
            {"ref":"child","dependsOn":["same","subject"]}
        ]
    }`))
	if err != nil {
		t.Fatal(err)
	}
	rows := parsed.Dependencies
	if len(rows) != 1 || rows[0].Ref != "leaf" || len(rows[0].DependsOn) != 0 {
		t.Fatalf("ambiguous relationship %+v", rows)
	}
}

func TestCycloneDXSkippedDeclarationsReserveReferences(t *testing.T) {
	const skipped = `{"name":" ","bom-ref":"reader"}`
	const named = `{"name":"parser","bom-ref":"reader"}`
	const service = `"tools":{"services":[{"name":"parser","bom-ref":"reader"}]}`
	const nested = `{"type":"library","name":"box","components":[{"type":"library","name":"nested","bom-ref":"reader"}]}`
	large := `"tools":{"services":[{"name":"parser","bom-ref":"reader","description":"` + strings.Repeat("x", cdxMaxToolsBytes) + `"}]}`
	for _, tc := range []struct{ name, metadata, components string }{
		{"first", "", skipped + "," + named},
		{"last", "", named + "," + skipped},
		{"legacy", "", skipped + `,{"name":"reader"}`},
		{"subject", `"component":` + skipped, named},
		{"tool", service, skipped},
		{"skipped subject and tool", service + `,"component":{"name":"project","bom-ref":"reader"}`, "null"},
		{"nested and legacy", "", nested + `,{"type":"library","name":"reader"}`},
		{"nested and explicit", "", named + "," + nested},
		{"nested and tool", service, nested},
		{"nested in subject", `"component":` + nested, named},
		{"oversized tools and explicit", large, named},
		{"escaped nested ID", "", strings.Replace(nested, "reader", `read\u0065r`, 1) + "," + named},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := parseCycloneDX([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",
				"metadata":{` + tc.metadata + `},"components":[
				{"name":"app","bom-ref":"a","evidence":{"identity":[{"field":"name","tools":["reader"]}]}},
				{"name":"utils","bom-ref":"u"},` + tc.components + `],
				"dependencies":[{"ref":"reader","dependsOn":["a"]},{"ref":"a","dependsOn":["reader","u"]}]}`))
			if err != nil {
				t.Fatal(err)
			}
			want := []sbom.Dependency{{Ref: "app", DependsOn: []string{"utils"}}}
			if !reflect.DeepEqual(doc.Dependencies, want) {
				t.Errorf("dependencies %+v, want %+v", doc.Dependencies, want)
			}
			ev := doc.Components[0].DeclaredEvidence
			if ev == nil || len(ev.Identity) != 1 || len(ev.Identity[0].Tools) != 0 || len(doc.DeclaredTools)+len(doc.DeclaredToolRefs) != 0 {
				t.Errorf("ambiguous tool attribution: %+v", ev)
			}
		})
	}
}

func TestCycloneDXDocumentLocalGraph(t *testing.T) {
	const prefix = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`
	for _, tc := range []struct {
		name, fields, rows string
		edges              int
	}{
		{"groups", `{"group":"a","name":"mailer","version":"3","bom-ref":"first"},{"group":"b","name":"mailer","version":"3","bom-ref":"second"}`,
			`{"ref":"first","dependsOn":["second"]}`, 1},
		{"undeclared", `{"name":"tax","version":"3","bom-ref":"local-tax"},{"name":"cart","version":"2","bom-ref":"local-cart"}`,
			`{"ref":"tax@3","dependsOn":["local-cart"]},{"ref":"local-cart","dependsOn":["tax@3"]}`, 0},
		{"legacy", `{"name":"cart","version":"2"},{"name":"tax","version":"3","purl":"pkg:npm/tax@3"}`,
			`{"ref":"cart@2","dependsOn":["pkg:npm/tax@3"]}`, 1},
		{"explicit beats legacy", `{"name":"cart","version":"2","bom-ref":"tax@3"},{"name":"tax","version":"3"},{"name":"tip","version":"1","bom-ref":"tip"}`,
			`{"ref":"tax@3","dependsOn":["tip"]}`, 1},
		{"aliases", `{"name":"cart","version":"2","bom-ref":"tax@3"},{"name":"tax","version":"3","bom-ref":"cart@2"}`,
			`{"ref":"tax@3","dependsOn":["cart@2"]}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := parseCycloneDX([]byte(prefix + tc.fields + `],"dependencies":[` + tc.rows + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			doc := buildCycloneDX(&sbom.SBOM{Components: parsed.Components, Dependencies: parsed.Dependencies}, "app", time.Time{})
			var edges [][2]string
			for _, row := range doc.Dependencies {
				for _, child := range row.DependsOn {
					edges = append(edges, [2]string{row.Ref, child})
				}
			}
			a, b := doc.Components[0], doc.Components[len(doc.Components)-1]
			if len(edges) != tc.edges || a.BOMRef == b.BOMRef || tc.edges == 1 && edges[0] != ([2]string{a.BOMRef, b.BOMRef}) {
				t.Fatalf("component refs %q and %q, edges %v", a.BOMRef, b.BOMRef, edges)
			}
			if tc.name == "groups" {
				if a.Group != "a" || b.Group != "b" || a.Name != "mailer" || b.Name != "mailer" {
					t.Fatalf("group attribution %+v", doc.Components)
				}
				idx := indexComponentDependencies(&parsed.SBOM)
				reason, _ := componentDependencyEvidence(idx, parsed.Components[1], nil)
				if reason != "RESOLVED_TRANSITIVE" {
					t.Errorf("wrong dependency attribution %q", reason)
				}
			}
		})
	}
}

func newCycloneDXImportService(t *testing.T) *Service {
	t.Helper()
	eng := engagementWithScope(t, "myrepo")
	eng.TenantID = "tenant-1"
	s := NewService(&fakeEngRepo{eng: eng}, nil, nil, memory.NewScanResultStore(), nil, nil, nil, fakeIDs{}, ports.Provenance{}, fakeClock{t: time.Unix(200, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, nil, nil, nil, nil, nil, nil, nil)
	s.SetImportedSBOMStore(memory.NewImportedSBOMStore())
	return s
}

func TestCycloneDXImportedApplicationAndTools(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		firstParty   bool
	}{
		{"versioned", `"version":"2.0.0","purl":"pkg:npm/shop@2.0.0","licenses":[{"expression":"MIT OR ISC"}],`, true},
		{"evidence", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := newCycloneDXImportService(t)
			const digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
			raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{
			"component":{"type":"application","name":"shop","bom-ref":"subject",` + tc.fields + `
				"scope":"optional","hashes":[{"alg":"SHA-256","content":"` + digest + `"}]},
			"tools":{"components":[{"type":"application","name":"inventory","version":"0.9","bom-ref":"reader"}]}},
			"components":[{"name":"cart","version":"2","bom-ref":"c","purl":"pkg:npm/cart@2",
			"evidence":{"identity":[{"field":"name","tools":["reader"],"methods":[{"technique":"filename","confidence":0}]}]}}],
			"dependencies":[{"ref":"subject","dependsOn":["c"]},{"ref":"c","dependsOn":["subject"]}]}`)
			res, err := s.ImportSBOMFile(ctx, "operator", "tenant-1", "e1", "shop.json", raw)
			if err != nil {
				t.Fatal(err)
			}
			wantCount := 1
			if tc.firstParty {
				wantCount++
			}
			if len(res.SBOM.Components) != wantCount || res.SBOM.Components[0].FirstParty != tc.firstParty {
				t.Fatalf("changed first-party inventory %+v", res.SBOM.Components)
			}
			out, err := s.CycloneDX(ctx, "e1")
			if err != nil {
				t.Fatal(err)
			}
			_, reloaded, ok, err := s.loadImportedSBOM(ctx, "e1", ScanOptions{})
			if err != nil || !ok {
				t.Fatalf("reload %v: %v", ok, err)
			}
			var legacy ScanResult
			if err := json.Unmarshal([]byte(`{"sbom":{"Source":"imported-cyclonedx"}}`), &legacy); err != nil {
				t.Fatal(err)
			}
			current := &ScanResult{SBOM: reloaded}
			mergeCachedScanResult(current, legacy, ScanOptions{Mode: ScanModeLicenses})
			for _, result := range []*ScanResult{res, current, &legacy} {
				data, err := json.Marshal(result.SBOM)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(data, []byte(`"DependencyResolver":"cyclonedx-local-v1"`)) != (result != &legacy) {
					t.Fatalf("unexpected resolver version in %s", data)
				}
			}
			again, err := MarshalCycloneDX(reloaded, reloaded.TargetRef, res.scanTime())
			if err != nil || !bytes.Equal(out, again) {
				t.Fatalf("stored result and active artifact exports differ: %v", err)
			}
			var doc cdxOutDoc
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatal(err)
			}
			app := doc.Metadata.Component
			if len(doc.Components) != 1 || app.Name != "shop" || app.Type != "application" || app.Scope != "optional" || len(app.Hashes) != 1 || app.Hashes[0].Content != digest {
				t.Errorf("application lost its declarations or became a package: %s", out)
			}
			if tc.firstParty && (app.PURL != "pkg:npm/shop@2.0.0" || app.Version != "2.0.0" || len(app.Licenses) != 1 || app.Licenses[0].Expression != "MIT OR ISC") {
				t.Errorf("versioned application %+v", app)
			}
			tools := doc.Metadata.Tools.Components
			if doc.Components[0].Evidence == nil || len(doc.Components[0].Evidence.Identity) != 1 {
				t.Fatalf("missing identity evidence on cart: %s", out)
			}
			id := doc.Components[0].Evidence.Identity[0]
			if len(tools) != 2 || tools[1].Name != "inventory" || tools[1].Version != "0.9" || tools[1].BOMRef == "" || !reflect.DeepEqual(id.Tools, []string{tools[1].BOMRef}) || len(id.Methods) != 1 || id.Methods[0].Confidence == nil || *id.Methods[0].Confidence != 0 {
				t.Errorf("tool attribution %+v, identity %+v", tools, id)
			}
			const cart = "pkg:npm/cart@2"
			want := []cdxOutDependency{{Ref: cart, DependsOn: []string{app.BOMRef}}, {Ref: app.BOMRef, DependsOn: []string{cart}}}
			if !reflect.DeepEqual(doc.Dependencies, want) {
				t.Errorf("dependencies %+v, want %+v", doc.Dependencies, want)
			}
		})
	}
}

func TestCycloneDXBoundsResolvedReferences(t *testing.T) {
	long := "pkg:npm/" + strings.Repeat("a", 64<<10)
	prefix := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","bom-ref":"a","purl":"` + long + `"},`
	for _, suffix := range []string{
		`{"name":"b","bom-ref":"b"}],"dependencies":[{"ref":"b","dependsOn":[` + strings.Repeat(`"a",`, 512) + `"a"]}]}`,
		strings.Repeat(`{"name":"b","evidence":{"identity":[{"field":"name","tools":["a"]}]}},`, 513) + `{"name":"last"}]}`,
	} {
		if _, err := parseCycloneDX([]byte(prefix + suffix)); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("expected a validation error before serializing expanded references, got %v", err)
		}
	}
}

func TestCycloneDXEvidenceToolReferences(t *testing.T) {
	const tool = `{"type":"application","name":"inventory","version":"1","bom-ref":"reader"}`
	const link = "urn:cdx:8da42d54-b1dd-440d-8f09-207f0cd26114/1#reader"
	for _, tc := range []struct {
		name, tools, component string
		local                  bool
	}{
		{"implicit package name", tool, `"name":"reader"`, true},
		{"declared package ref", tool, `"name":"cart","bom-ref":"reader"`, false},
		{"duplicate tools", tool + "," + tool, `"name":"cart"`, false},
		{"padded", tool + strings.Repeat(" ", cdxMaxToolsBytes), `"name":"cart"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",
			"metadata":{"tools":{"components":[` + tc.tools + `]}},
			"components":[{` + tc.component + `,"evidence":{"identity":[{"field":"name","tools":["reader","` + link + `"]},{"field":"version","tools":["reader"]}]}}]}`)
			parsed, err := parseCycloneDX(raw)
			if err != nil {
				t.Fatal(err)
			}
			doc := buildCycloneDX(&parsed.SBOM, "app", time.Time{})
			tools := doc.Metadata.Tools.Components
			ids := doc.Components[0].Evidence.Identity
			if tc.local {
				if len(tools) != 2 || tools[1].BOMRef == "" || !reflect.DeepEqual(ids[0].Tools, []string{tools[1].BOMRef, link}) || !reflect.DeepEqual(ids[1].Tools, []string{tools[1].BOMRef}) {
					t.Fatalf("expected one shared tool declaration: %+v, %+v", tools, ids)
				}
			} else if len(tools) != 1 || !reflect.DeepEqual(ids[0].Tools, []string{link}) || len(ids[1].Tools) != 0 {
				t.Fatalf("attributed an ambiguous or oversized declaration: %+v, %+v", tools, ids)
			}
		})
	}
}

func TestCycloneDXOpaqueReferencesThroughService(t *testing.T) {
	const raw = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{
	"component":{"type":"application","name":"shop","bom-ref":"subject","evidence":{"identity":[{"field":"name","tools":["ref-a "]}]}},
	"tools":{"components":[{"type":"application","name":"reader","bom-ref":"reader"}],
	"services":[{"name":"lookup","group":"inventory","version":"3","bom-ref":"reader "},
	{"name":"other","bom-ref":"unreferenced"}]}},
	"components":[
	{"type":"library","name":"cart","version":"2","bom-ref":"ref-a","purl":"pkg:npm/cart@2",
	"evidence":{"identity":[{"field":"name","tools":["reader","ref-a ","reader ","subject"]}]}},
	{"type":"library","name":"tax","version":"3","bom-ref":"ref-a ","evidence":{"identity":[{"field":"name","tools":["ref-a"]}]}}]`
	const edges = `,"dependencies":[{"ref":"ref-a ","dependsOn":["subject"]},{"ref":"ref-a","dependsOn":["ref-a "]}]`
	for _, graph := range []string{"", edges} {
		data := raw + graph + "}"
		ctx := t.Context()
		s := newCycloneDXImportService(t)
		if _, err := s.ImportSBOMFile(ctx, "operator", "tenant-1", "e1", "shop.json", []byte(data)); err != nil {
			t.Fatal(err)
		}
		out, err := s.CycloneDX(ctx, "e1")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Metadata struct {
				Component cdxOutComponent
				Tools     struct{ Components, Services []cdxOutComponent }
			}
			Components   []cdxOutComponent
			Dependencies []cdxOutDependency
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		tools := doc.Metadata.Tools
		if len(doc.Components) != 2 || len(tools.Components) != 2 || len(tools.Services) != 1 {
			t.Fatalf("unexpected declarations %s", out)
		}
		reader, lookup := tools.Components[1], tools.Services[0]
		if reader.Name != "reader" || lookup.Name != "lookup" || lookup.Group != "inventory" || lookup.Version != "3" || lookup.Type != "" || reader.BOMRef == "" || lookup.BOMRef == "" || reader.BOMRef == lookup.BOMRef {
			t.Fatalf("lost tool attribution %+v", tools)
		}
		cart, tax, subject := doc.Components[0], doc.Components[1], doc.Metadata.Component
		for _, item := range []struct {
			component cdxOutComponent
			want      []string
		}{
			{cart, []string{reader.BOMRef, tax.BOMRef, lookup.BOMRef, subject.BOMRef}},
			{tax, []string{cart.BOMRef}},
			{subject, []string{tax.BOMRef}},
		} {
			ev := item.component.Evidence
			if ev == nil || len(ev.Identity) != 1 || !reflect.DeepEqual(ev.Identity[0].Tools, item.want) {
				t.Fatalf("attribution for %s, want %v, export %s", item.component.Name, item.want, out)
			}
		}
		if graph != "" && !reflect.DeepEqual(doc.Dependencies, []cdxOutDependency{{Ref: cart.BOMRef, DependsOn: []string{tax.BOMRef}}, {Ref: tax.BOMRef, DependsOn: []string{subject.BOMRef}}}) {
			t.Fatalf("opaque package references collapsed %+v", doc.Dependencies)
		}
	}
}

func TestCycloneDXServiceIDsReservePackageAliases(t *testing.T) {
	const lookup = `{"name":"lookup","group":"inventory","version":"3","bom-ref":"reader"}`
	const credit = `,"evidence":{"identity":[{"field":"name","tools":["reader"]}]}`
	for _, tc := range []struct {
		name, services, evidence, packageRef string
		credited                             bool
	}{
		{"dependency only", lookup, "", "", false},
		{"service attribution", lookup, credit, "", true},
		{"duplicate service", lookup + "," + lookup, credit, "", false},
		{"duplicate package ref", lookup, credit, `,"bom-ref":"reader"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","services":[` + tc.services + `],
			"components":[{"type":"library","name":"reader"` + tc.packageRef + `},{"type":"library","name":"tax","bom-ref":"tax"` + tc.evidence + `}],
			"dependencies":[{"ref":"tax","dependsOn":["reader"]},{"ref":"reader","dependsOn":["tax"]}]}`)
			parsed, err := parseCycloneDX(input)
			if err != nil {
				t.Fatal(err)
			}
			if len(parsed.Components) != 2 || len(parsed.Dependencies) != 1 || parsed.Dependencies[0].Ref != "tax" || len(parsed.Dependencies[0].DependsOn) != 0 {
				t.Fatalf("service became a package or package edge: %+v", parsed.Dependencies)
			}
			doc := buildCycloneDX(&parsed.SBOM, "shop", time.Time{})
			services := doc.Metadata.Tools.Services
			var refs []string
			if evidence := doc.Components[1].Evidence; evidence != nil && len(evidence.Identity) > 0 {
				refs = evidence.Identity[0].Tools
			}
			if tc.credited {
				if len(services) != 1 || services[0].Name != "lookup" || services[0].Version != "3" || services[0].Group != "inventory" || services[0].Ref == "" || !reflect.DeepEqual(refs, []string{services[0].Ref}) {
					t.Fatalf("lost service attribution: %+v, %v", services, refs)
				}
			} else if len(services)+len(refs) != 0 {
				t.Fatalf("false service attribution: %+v, %v", services, refs)
			}
		})
	}
}

func TestCycloneDXReferencedComponentTypeThroughService(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
		{"type":"library","name":"tax","bom-ref":"tax","evidence":{"identity":[{"field":"name","tools":["reader"]}]}},
		{"type":"application","name":"inventory","version":"0.9","bom-ref":"reader"},
		{"type":"unsupported","name":"unknown"}]}`)
	ctx := t.Context()
	s := newCycloneDXImportService(t)
	res, err := s.ImportSBOMFile(ctx, "operator", "tenant-1", "e1", "shop.json", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.SBOM.Components) != 3 || res.SBOM.Components[1].FirstParty {
		t.Fatal("component type changed package ownership")
	}
	out, err := s.CycloneDX(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	var doc cdxOutDoc
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 3 || doc.Components[0].Type != "application" || doc.Components[0].Name != "inventory" || doc.Components[2].Type != "library" {
		t.Fatalf("unexpected exported component types: %s", out)
	}
	evidence := doc.Components[1].Evidence
	if evidence == nil || len(evidence.Identity) != 1 || !reflect.DeepEqual(evidence.Identity[0].Tools, []string{doc.Components[0].BOMRef}) {
		t.Fatalf("reader attribution changed: %s", out)
	}
}

func TestCycloneDXLimitsOnlyReferencedServiceIdentities(t *testing.T) {
	prefix := `{"bomFormat":"CycloneDX","specVersion":"1.6","services":[{"bom-ref":"reader","name":"` + strings.Repeat("x", cdxMaxToolsBytes) + `"}],"components":[{"type":"library","name":"tax"`
	if _, err := parseCycloneDX([]byte(prefix + `}]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCycloneDX([]byte(prefix + `,"evidence":{"identity":[{"field":"name","tools":["reader"]}]}}]}`)); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("oversized service identity: %v", err)
	}
}

func TestCycloneDXMetadataIDsCannotBecomePackageEdges(t *testing.T) {
	const prefix = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{`
	const body = `},"components":[{"type":"library","name":"reader"},{"type":"library","name":"tax","bom-ref":"tax","evidence":{"identity":[{"field":"name","tools":["reader"]}]}}],"dependencies":[{"ref":"tax","dependsOn":["reader"]},{"ref":"reader","dependsOn":["tax"]}]}`
	for _, tc := range []struct {
		name, metadata    string
		subject, credited bool
	}{
		{"library subject", `"component":{"type":"library","name":"suite","bom-ref":"reader"}`, true, true},
		{"padded tools", `"tools":{` + strings.Repeat(" ", cdxMaxToolsBytes) + `"services":[{"name":"lookup","bom-ref":"reader"}]}`, false, true},
		{"large tools", `"tools":{"services":[{"name":"lookup","bom-ref":"reader","description":"` + strings.Repeat("x", cdxMaxToolsBytes) + `"}]}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := newCycloneDXImportService(t)
			raw := []byte(prefix + tc.metadata + body)
			res, err := s.ImportSBOMFile(ctx, "operator", "tenant-1", "e1", "inventory.cdx.json", raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.SBOM.Components) != 2 {
				t.Fatalf("metadata became a package: %d", len(res.SBOM.Components))
			}
			output, err := s.CycloneDX(ctx, "e1")
			if err != nil {
				t.Fatal(err)
			}
			var doc cdxOutDoc
			if err := json.Unmarshal(output, &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 2 || doc.Components[0].Name != "reader" || doc.Components[1].Name != "tax" {
				t.Fatalf("wrong package set %s", output)
			}
			reader, tax := doc.Components[0], doc.Components[1]
			var edges [][2]string
			for _, row := range doc.Dependencies {
				for _, child := range row.DependsOn {
					edges = append(edges, [2]string{row.Ref, child})
				}
			}
			var ref string
			if tc.subject {
				subject := doc.Metadata.Component
				if subject.Name != "suite" || subject.Type != "library" || subject.BOMRef == reader.BOMRef {
					t.Fatalf("subject lost: %s", output)
				}
				ref = subject.BOMRef
				want := [][2]string{{tax.BOMRef, ref}, {ref, tax.BOMRef}}
				if !reflect.DeepEqual(edges, want) {
					t.Fatalf("wrong subject edges %v, want %v", edges, want)
				}
			} else {
				if len(edges) != 0 {
					t.Fatalf("service ref became a package edge %v", edges)
				}
				if tc.credited {
					items := doc.Metadata.Tools.Services
					if len(items) != 1 || items[0].Name != "lookup" {
						t.Fatalf("service lost: %s", output)
					}
					ref = items[0].Ref
				}
			}
			if tax.Evidence == nil || len(tax.Evidence.Identity) != 1 {
				t.Fatalf("missing identity %s", output)
			}
			got := tax.Evidence.Identity[0].Tools
			if tc.credited && (ref == "" || !reflect.DeepEqual(got, []string{ref})) || !tc.credited && len(got) != 0 {
				t.Fatalf("incorrect attribution %v, metadata ref %q", got, ref)
			}
		})
	}
}
