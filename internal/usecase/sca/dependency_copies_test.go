package sca

import (
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
)

const splitPresetPURL = "pkg:npm/preset@1.0.0"

// splitCopiesSBOM is one package version installed twice with different peers, as the Bun parser emits it:
// each copy is its own graph node named by a DependencyRef and keeps the shared PURL.
func splitCopiesSBOM() *sbom.SBOM {
	return &sbom.SBOM{
		Components: []sbom.Component{
			{Name: "web", Version: "1.0.0", PURL: "pkg:npm/web@1.0.0"},
			{Name: "mcp", Version: "1.0.0", PURL: "pkg:npm/mcp@1.0.0"},
			{Name: "preset", Version: "1.0.0", PURL: splitPresetPURL, DependencyRef: "synapse:bun:bun.lock:mcp/preset"},
			{Name: "preset", Version: "1.0.0", PURL: splitPresetPURL, DependencyRef: "synapse:bun:bun.lock:web/preset"},
			{Name: "workerd", Version: "1.0.0", PURL: "pkg:npm/workerd@1.0.0"},
			{Name: "workerd", Version: "2.0.0", PURL: "pkg:npm/workerd@2.0.0"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "pkg:npm/mcp@1.0.0", DependsOn: []string{"synapse:bun:bun.lock:mcp/preset"}},
			{Ref: "pkg:npm/web@1.0.0", DependsOn: []string{"synapse:bun:bun.lock:web/preset"}},
			{Ref: "synapse:bun:bun.lock:mcp/preset", Scope: "peer", DependsOn: []string{"pkg:npm/workerd@1.0.0"}},
			{Ref: "synapse:bun:bun.lock:web/preset", Scope: "peer", DependsOn: []string{"pkg:npm/workerd@2.0.0"}},
		},
	}
}

func TestAttachDependencyPathsFollowsSplitPackageCopies(t *testing.T) {
	vulns := []vulnerability.Vulnerability{
		{ID: "CVE-PEER", Component: "workerd", Version: "1.0.0"},
		{ID: "CVE-COPY", Component: "preset", Version: "1.0.0"},
	}
	attachDependencyPaths(splitCopiesSBOM(), vulns)

	peer := vulns[0]
	if peer.Direct {
		t.Error("a peer reached only through one copy must stay transitive")
	}
	// A path names a split copy by its package, never by its graph node.
	if want := []string{"pkg:npm/mcp@1.0.0", splitPresetPURL, "pkg:npm/workerd@1.0.0"}; !slices.Equal(peer.Path, want) {
		t.Errorf("peer path = %v, want %v", peer.Path, want)
	}
	if want := []string{"pkg:npm/mcp@1.0.0"}; !slices.Equal(peer.Introducers, want) {
		t.Errorf("peer introducers = %v, want %v", peer.Introducers, want)
	}

	copied := vulns[1]
	if copied.Direct || len(copied.Path) != 2 || copied.Path[1] != splitPresetPURL {
		t.Errorf("split package must keep a transitive path named by its package, got direct=%v path=%v", copied.Direct, copied.Path)
	}
	if want := []string{"pkg:npm/mcp@1.0.0", "pkg:npm/web@1.0.0"}; !slices.Equal(copied.Introducers, want) {
		t.Errorf("split package introducers = %v, want every copy's parent %v", copied.Introducers, want)
	}
}

func TestAttachDependencyPathsNamesDirectCopiesOnce(t *testing.T) {
	doc := &sbom.SBOM{
		Components: []sbom.Component{
			{Name: "preset", Version: "1.0.0", PURL: splitPresetPURL, DependencyRef: "synapse:bun:bun.lock:a/preset"},
			{Name: "preset", Version: "1.0.0", PURL: splitPresetPURL, DependencyRef: "synapse:bun:bun.lock:b/preset"},
			{Name: "workerd", Version: "1.0.0", PURL: "pkg:npm/workerd@1.0.0"},
			{Name: "workerd", Version: "2.0.0", PURL: "pkg:npm/workerd@2.0.0"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "synapse:bun:bun.lock:a/preset", DependsOn: []string{"pkg:npm/workerd@1.0.0"}},
			{Ref: "synapse:bun:bun.lock:b/preset", DependsOn: []string{"pkg:npm/workerd@2.0.0"}},
		},
	}
	vulns := []vulnerability.Vulnerability{{ID: "CVE-COPY", Component: "preset", Version: "1.0.0"}}
	attachDependencyPaths(doc, vulns)
	if v := vulns[0]; !v.Direct || !slices.Equal(v.Path, []string{splitPresetPURL}) || !slices.Equal(v.Introducers, []string{splitPresetPURL}) {
		t.Errorf("two direct copies = direct %v path %v introducers %v, want one direct package", v.Direct, v.Path, v.Introducers)
	}
}
