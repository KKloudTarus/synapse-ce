package ownsbom

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

type pnpmSnapshotRefs struct {
	byKey map[string]string
	split map[string]bool
}

func (refs pnpmSnapshotRefs) resolve(key string, purls map[string]string) string {
	coord := pnpmCoordinate(key)
	if refs.split[coord] {
		return refs.byKey[key]
	}
	return purls[coord]
}

// A release with multiple reachable snapshots needs a distinct component per
// selected snapshot. Package URLs remain shared for advisory matching.
func pnpmSnapshotComponents(in ParseInput, components []sbom.Component, graph map[string][]pnpmDep, scopes map[string]string, base string) ([]sbom.Component, pnpmSnapshotRefs) {
	byCoordinate := make(map[string][]string)
	for key := range graph {
		if scopes == nil || (scopes[key] != "" && scopes[key] != sbom.ScopeUnknown) {
			coord := pnpmCoordinate(key)
			byCoordinate[coord] = append(byCoordinate[coord], key)
		}
	}
	lockPath := filepath.Base(in.Path)
	if in.Root != "" {
		lockPath = relToTarget(in.Root, in.Path)
	}
	refs := pnpmSnapshotRefs{byKey: make(map[string]string), split: make(map[string]bool)}
	result := make([]sbom.Component, 0, len(components))
	for _, c := range components {
		coord := c.Name + "@" + c.Version
		keys := byCoordinate[coord]
		if len(keys) < 2 {
			result = append(result, c)
			continue
		}
		refs.split[coord] = true
		slices.Sort(keys)
		for _, key := range keys {
			snapshot := c
			snapshot.DependencyRef = pnpmSnapshotRef(lockPath, key)
			snapshot.Scope = base
			if scopes != nil {
				snapshot.Scope = scopes[key]
			}
			refs.byKey[key] = snapshot.DependencyRef
			result = append(result, snapshot)
		}
	}
	return result, refs
}

func pnpmSnapshotRef(lockPath, key string) string {
	digest := sha256.Sum256([]byte(lockPath + "\x00" + key))
	return fmt.Sprintf("%s%x", sbom.PnpmSnapshotRefPrefix, digest)
}
