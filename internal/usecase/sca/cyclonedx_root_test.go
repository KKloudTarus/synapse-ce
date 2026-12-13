package sca

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestCycloneDXProjectAndWorkspaceEdges(t *testing.T) {
	const (
		app    = "pkg:pub/app@1"
		first  = "pkg:npm/first@1"
		second = "pkg:npm/second@2"
		common = "pkg:npm/common@1"
		nested = "pkg:npm/common@2"
	)
	doc := &sbom.SBOM{
		Components: []sbom.Component{
			{Name: "first", Version: "1", PURL: first},
			{Name: "second", Version: "2", PURL: second},
			{Name: "common", Version: "1", PURL: common},
			{Name: "common", Version: "2", PURL: nested},
			{Name: "isolated", Version: "3", PURL: "pkg:npm/isolated@3"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: app, ProjectRoot: true, DependsOn: []string{second, first, "unknown"}},
			{Ref: app, ProjectRoot: true, DependsOn: []string{common, first}, Scope: sbom.ScopeDevelopment},
			{Ref: first, DependsOn: []string{common, second}},
			{Ref: first, DependsOn: []string{second, common}, Optional: true},
			{Ref: second, DependsOn: []string{nested}},
			{Ref: "pkg:pub/unknown@1", DependsOn: []string{nested}},
		},
	}
	render := func() []byte {
		b, err := MarshalCycloneDX(doc, "app", time.Unix(0, 0).UTC())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	raw := render()
	var got struct {
		Metadata struct {
			Component struct {
				Ref string `json:"bom-ref"`
			}
		}
		Components   []struct{ PURL string }
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	root := got.Metadata.Component.Ref
	if root == "" || root == app || len(got.Components) != 5 {
		t.Fatalf("export %s", raw)
	}
	want := map[string][]string{root: {common, first, second}, first: {common, second}, second: {nested}}
	for _, r := range got.Dependencies {
		children, ok := want[r.Ref]
		if !ok || !slices.Equal(r.DependsOn, children) {
			t.Fatalf("unexpected row %+v, remaining %v", r, want)
		}
		delete(want, r.Ref)
	}
	if len(want) > 0 {
		t.Fatalf("missing rows %v", want)
	}
	slices.Reverse(doc.Dependencies)
	if !bytes.Equal(raw, render()) {
		t.Fatal("reversing rows changed the export")
	}
}

func TestCycloneDXDoesNotInferProjectRoot(t *testing.T) {
	doc := &sbom.SBOM{
		Components:   []sbom.Component{{Name: "leaf", Version: "1", PURL: "pkg:pub/leaf@1"}},
		Dependencies: []sbom.Dependency{{Ref: "pkg:pub/app@1", DependsOn: []string{"pkg:pub/leaf@1"}}},
	}
	if rows := buildCycloneDX(doc, "app", time.Time{}).Dependencies; len(rows) > 0 {
		t.Fatalf("invented parent %+v", rows)
	}
}
