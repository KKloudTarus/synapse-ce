// Package jarlicense reads Maven coordinates, license declarations and license
// text directly from JARs in the prepared workspace.
package jarlicense

import (
	"archive/zip"
	"bytes"
	"context"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	maxJARs          = 20000    // bound the workspace walk (workspace size is capped upstream)
	maxNestedBytes   = 96 << 20 // read a nested JAR into memory only if under this size
	maxEntriesPerJAR = 100000   // bound entries scanned per archive
	maxLicenseBytes  = 1 << 20  // a LICENSE file is small; cap the read defensively
	maxPropsBytes    = 1 << 20
	maxPomBytes      = 1 << 20 // an embedded pom.xml is small; cap the read defensively
)

// Resolver fills missing component licenses from JAR-embedded license text.
type Resolver struct{}

// New returns a resolver.
func New() *Resolver { return &Resolver{} }

var _ ports.LicenseFileResolver = (*Resolver)(nil)

// Resolve fills a gap or replaces unbound license guesses with the package's
// declarations. Never replace a single existing license or attributed evidence.
func (r *Resolver) Resolve(ctx context.Context, wsDir string, comps []sbom.Component) int {
	if strings.TrimSpace(wsDir) == "" {
		return 0
	}
	type candidate struct {
		index int
		key   string
	}
	var targets []candidate
	for i, c := range comps {
		if len(c.Licenses) == 1 || len(c.LicenseEvidence) > 0 || c.Version == "" {
			continue
		}
		key := c.Name + "@" + c.Version
		if c.PURL != "" {
			purl, _, _ := strings.Cut(c.PURL, "?")
			gav, ok := strings.CutPrefix(purl, "pkg:maven/")
			if !ok {
				continue
			}
			group, av, ok := strings.Cut(gav, "/")
			if !ok || (av != key && group+":"+av != key) {
				continue
			}
			key = group + ":" + av
		}
		targets = append(targets, candidate{i, key})
	}
	if len(targets) == 0 {
		return 0
	}
	index := scanWorkspace(ctx, wsDir)
	count := 0
	for _, target := range targets {
		src, ok := index[target.key]
		c := &comps[target.index]
		if !ok || len(src.Licenses) == 0 || (len(c.Licenses) > 0 && src.LicenseSource != sbom.LicenseSourceManifest) {
			continue
		}
		c.Licenses = src.Licenses
		c.LicenseEvidence = src.LicenseEvidence
		c.LicenseSource = src.LicenseSource
		c.LicenseConfidence = src.LicenseConfidence
		c.LicenseConfidencePct = src.LicenseConfidencePct
		c.UnknownReason = ""
		count++
	}
	return count
}

func scanWorkspace(ctx context.Context, wsDir string) map[string]sbom.Component {
	index := make(map[string]sbom.Component)
	add := func(c sbom.Component) {
		_, artifact, _ := strings.Cut(c.Name, ":")
		for _, key := range []string{c.Name + "@" + c.Version, artifact + "@" + c.Version} {
			prev, ok := index[key]
			if !ok {
				index[key] = c
				continue
			}
			// A bare artifact is usable only when unique. Conflicting copies must
			// never make attribution depend on walk order.
			if prev.PURL != c.PURL || !slices.Equal(prev.Licenses, c.Licenses) {
				index[key] = sbom.Component{}
			}
		}
	}
	count := 0
	_ = filepath.WalkDir(wsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Skip dirs + non-regular files: a symlink ending.jar could redirect zip.OpenReader
		// to an arbitrary host path (mirrors the workspace symlink guard elsewhere).
		if d.IsDir() || !d.Type().IsRegular() || !isJAR(d.Name()) {
			return nil
		}
		if count >= maxJARs {
			return filepath.SkipAll
		}
		count++
		zr, err := zip.OpenReader(path)
		if err != nil {
			return nil
		}
		defer func() { _ = zr.Close() }()
		rel, err := filepath.Rel(wsDir, path)
		if err != nil || !filepath.IsLocal(rel) || len(zr.File) > maxEntriesPerJAR {
			return nil
		}
		name := filepath.ToSlash(rel)
		if c, err := Read(ctx, &zr.Reader, name); err == nil {
			add(c)
		}
		// Retain one level of nested packages for executable JARs and WARs.
		for _, f := range zr.File {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !isJAR(f.Name) || !fs.ValidPath(f.Name) || strings.Contains(f.Name, "\\") {
				continue
			}
			if count >= maxJARs {
				return filepath.SkipAll
			}
			count++
			b, err := memberBytes(f, maxNestedBytes)
			if err != nil {
				continue
			}
			if nested, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
				if c, err := Read(ctx, nested, name+"!"+f.Name); err == nil {
					add(c)
				}
			}
		}
		return nil
	})
	return index
}

func isJAR(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".jar") || strings.HasSuffix(n, ".war") || strings.HasSuffix(n, ".ear")
}

// zipDir returns the directory portion (with trailing slash) of a zip entry path.
func zipDir(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[:i+1]
	}
	return ""
}

// isLicenseEntry matches common license-text file names at any depth in the archive.
func isLicenseEntry(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	for _, p := range []string{"license", "licence", "copying", "unlicense"} {
		if base == p || strings.HasPrefix(base, p+".") {
			return true
		}
	}
	return false
}
