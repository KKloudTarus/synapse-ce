package ownsbom

import (
	"context"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestNPMExplicitRootDependencies(t *testing.T) {
	const lock = `{"lockfileVersion":3,"packages":{
        "":{"name":"@org/root","version":"1","dependencies":{"@org/client":"^1","missing":"*"},"devDependencies":{"tool":"^2"},"optionalDependencies":{"extra":"^1"}},
        "packages/client":{"name":"@org/client","version":"1","dependencies":{"external":"^2"}},
        "node_modules/@org/client":{"resolved":"packages/client","link":true},
        "node_modules/external":{"version":"1"},
        "packages/client/node_modules/external":{"version":"2"},
        "node_modules/extra":{"version":"1"},
        "node_modules/tool":{"version":"2","dev":true}
    }}`
	comps, deps, err := NPM{}.Parse(context.Background(), ParseInput{Path: "package-lock.json", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	if len(comps) != 5 || len(deps) != 4 {
		t.Fatalf("components %+v links %+v", comps, deps)
	}
	const root, client = "pkg:npm/%40org/root@1", "pkg:npm/%40org/client@1"
	for _, row := range deps {
		if (row.Ref == root) != row.ProjectRoot {
			t.Fatalf("root flag %+v", row)
		}
	}
	if !slices.Equal(edgeMap(deps)[client], []string{"pkg:npm/external@2"}) || scopeOf(deps, root, "pkg:npm/tool@2") != sbom.ScopeDevelopment || scopeOf(deps, root, client) != sbom.ScopeProduction {
		t.Fatalf("wrong owner or scope %+v", deps)
	}
	for _, row := range deps {
		if row.Ref == root && row.Optional && slices.Equal(row.DependsOn, []string{"pkg:npm/extra@1"}) {
			return
		}
	}
	t.Fatal("optional relationship missing")
}
