package ownsbom

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestNPMWorkspaceOwnership(t *testing.T) {
	const (
		app    = "pkg:npm/%40org/app@1.0.0"
		lib    = "pkg:npm/%40org/lib@2.0.0"
		common = "pkg:npm/common@1.0.0"
		leaf   = "pkg:npm/leaf@1.0.0"
		nested = "pkg:npm/leaf@2.0.0"
	)
	for _, tc := range []struct {
		name             string
		fromApp, fromLib []string
	}{
		{"shared-sibling", []string{lib, common}, []string{common, leaf}},
		{"nested", []string{lib, nested}, []string{common, leaf}},
		{"moved", []string{lib, common, nested}, []string{leaf}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lock, err := os.ReadFile(filepath.Join("testdata", "workspaces", tc.name, "package-lock.json"))
			if err != nil {
				t.Fatal(err)
			}
			components, deps, err := NPM{}.Parse(context.Background(), ParseInput{Path: "package-lock.json", Content: lock})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, c := range components {
				got = append(got, c.PURL)
			}
			slices.Sort(got)
			want := []string{app, lib, "pkg:npm/adapter@1.1.0", common, "pkg:npm/isolated@1.0.1", leaf, nested, "pkg:npm/optional@1.2.0"}
			if !slices.Equal(got, want) {
				t.Fatalf("components %v, want %v", got, want)
			}
			if len(deps) != 2 || deps[0].Ref != app || deps[1].Ref != lib || !slices.Equal(deps[0].DependsOn, tc.fromApp) || !slices.Equal(deps[1].DependsOn, tc.fromLib) || deps[0].RequestedRanges[lib] != "^2" {
				t.Fatalf("workspace links %+v", deps)
			}
		})
	}
}

func TestNPMWorkspaceLinkTargets(t *testing.T) {
	const lock = `{"lockfileVersion":3,"packages":{
        "": {"workspaces":["packages/*"]},
        "packages/client":{"name":"client","version":"1","dependencies":{"lib":"^2","alias":"*","broken":"*","unnamed":"*","absent":"*"},"optionalDependencies":{"plugin":"^3"}},
        "packages/lib":{"name":"lib","version":"2","devDependencies":{"tool":"*"}},
        "packages/unnamed":{"version":"1"},
        "packages/absent":{"name":"absent"},
        "packages/unused":{"name":"unused","version":"1"},
        "node_modules/client":{"link":true,"resolved":"packages/client"},
        "node_modules/lib":{"link":true,"resolved":"packages/lib"},
        "node_modules/alias":{"link":true,"resolved":"packages/lib","dependencies":{"tool":"*"}},
        "node_modules/broken":{"link":true,"resolved":"packages/missing","version":"1"},
        "node_modules/unnamed":{"link":true,"resolved":"packages/unnamed"},
        "node_modules/absent":{"link":true,"resolved":"packages/absent"},
        "packages/node_modules/plugin":{"version":"3"},
        "node_modules/plugin":{"version":"1"},
        "node_modules/tool":{"version":"4"}
    }}`
	comps, deps, err := NPM{}.Parse(context.Background(), ParseInput{Path: "package-lock.json", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	if len(comps) != 5 || len(deps) != 3 {
		t.Fatalf("components %+v links %+v", comps, deps)
	}
	for i, want := range []struct {
		from, to, scope string
		optional        bool
	}{
		{"pkg:npm/client@1", "pkg:npm/lib@2", sbom.ScopeProduction, false},
		{"pkg:npm/client@1", "pkg:npm/plugin@3", sbom.ScopeProduction, true},
		{"pkg:npm/lib@2", "pkg:npm/tool@4", sbom.ScopeDevelopment, false},
	} {
		d := deps[i]
		if d.Ref != want.from || !slices.Equal(d.DependsOn, []string{want.to}) || d.Scope != want.scope || d.Optional != want.optional {
			t.Fatalf("link %+v, want %+v", d, want)
		}
	}
}
func TestNPMWorkspaceInstallPathsAndLocalRanges(t *testing.T) {
	const lock = `{"packages":{
		"node_modules/owner":{"link":true,"resolved":"packages/owner"},
		"packages/owner":{"name":"owner","version":"1","dependencies":{"child":"file:../sibling"}},
		"node_modules/child":{"version":"2"},
		"node_modules/child/docs":{"version":"3"},
		"not_node_modules/other":{"version":"4"},
		"../node_modules/other":{"version":"5"},
		"node_modules/@scope":{"version":"6"}
	}}`
	comps, deps, err := NPM{}.Parse(context.Background(), ParseInput{Path: "package-lock.json", Content: []byte(lock)})
	if err != nil || len(comps) != 2 || len(deps) != 1 || len(deps[0].RequestedRanges) != 0 || !slices.Equal(deps[0].DependsOn, []string{"pkg:npm/child@2"}) {
		t.Fatalf("unexpected installation or path in output %v %+v %+v", err, comps, deps)
	}
}
