package ownsbom

import (
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

type pnpmWorkspaceOwner struct {
	component sbom.Component
	importer  *yaml.Node
}

func pnpmWorkspaceOwners(in ParseInput, importers *yaml.Node, scope string) map[string]pnpmWorkspaceOwner {
	if in.Dir == "" || importers == nil {
		return nil
	}
	root, err := os.OpenRoot(in.Dir)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()

	owners := make(map[string]pnpmWorkspaceOwner)
	for dir, importer := range pnpmFields(importers) {
		if dir == "." || !fs.ValidPath(dir) || strings.ContainsAny(dir, ":\\") || !filepath.IsLocal(filepath.FromSlash(dir)) {
			continue
		}
		manifest := filepath.FromSlash(path.Join(dir, "package.json"))
		content := in.readMemberManifest(root, manifest)
		name, version := pnpmManifestIdentity(content)
		if name == "" || version == "" {
			continue
		}
		location := filepath.Join(in.Dir, manifest)
		relative := filepath.ToSlash(manifest)
		if in.Root != "" {
			relative = relToTarget(in.Root, location)
		}
		owners[dir] = pnpmWorkspaceOwner{
			importer: importer,
			component: sbom.Component{
				Name: name, Version: version, PURL: "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + version,
				DependencyRef: sbom.PnpmWorkspaceRefPrefix + url.PathEscape(relative),
				FirstParty:    true, Scope: scope, Location: location, Locations: []string{relative},
			},
		}
	}
	return owners
}

func pnpmWorkspaceTarget(dir, target string, owners map[string]pnpmWorkspaceOwner) string {
	if path.IsAbs(target) || strings.ContainsAny(target, ":\\") {
		return ""
	}
	return owners[path.Join(dir, target)].component.DependencyRef
}
