package sca

import (
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
)

// splitCopiesSBOM is one package version installed twice with different peers, as the Bun parser emits it:
// each copy is its own graph node named by a DependencyRef and keeps the shared PURL.
func splitCopiesSBOM() *sbom.SBOM {
	const preset = "pkg:npm/preset@1.0.0"
	return &sbom.SBOM{
		Components: []sbom.Component{
			{Name: "web", Version: "1.0.0", PURL: "pkg:npm/web@1.0.0"},
			{Name: "mcp", Version: "1.0.0", PURL: "pkg:npm/mcp@1.0.0"},
			{Name: "preset", Version: "1.0.0", PURL: preset, DependencyRef: "synapse:bun:bun.lock:mcp/preset"},
			{Name: "preset", Version: "1.0.0", PURL: preset, DependencyRef: "synapse:bun:bun.lock:web/preset"},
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
	if want := []string{"pkg:npm/mcp@1.0.0", "synapse:bun:bun.lock:mcp/preset", "pkg:npm/workerd@1.0.0"}; !slices.Equal(peer.Path, want) {
		t.Errorf("peer path = %v, want %v", peer.Path, want)
	}
	if want := []string{"pkg:npm/mcp@1.0.0"}; !slices.Equal(peer.Introducers, want) {
		t.Errorf("peer introducers = %v, want %v", peer.Introducers, want)
	}

	copied := vulns[1]
	if copied.Direct || len(copied.Path) != 2 {
		t.Errorf("split package must keep a transitive path, got direct=%v path=%v", copied.Direct, copied.Path)
	}
	if want := []string{"pkg:npm/mcp@1.0.0", "pkg:npm/web@1.0.0"}; !slices.Equal(copied.Introducers, want) {
		t.Errorf("split package introducers = %v, want every copy's parent %v", copied.Introducers, want)
	}
}
