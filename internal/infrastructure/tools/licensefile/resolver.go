// Package licensefile recovers component licenses by classifying the LICENSE / COPYING
// files present in the prepared workspace – the cross-ecosystem equivalent of Trivy's
// `--license-full`, but for ANY language (not just JARs, which jarlicense handles).
//
// It walks the workspace, classifies each license file's TEXT via the shared licensetext
// classifier (google/licensecheck → SPDX id + confidence), and attaches the result to the
// matching component:
// a license file at the workspace root → the project's own (FIRST-PARTY) components,
// not every dependency declared in the root manifest (that would mis-license deps);
// node_modules/<pkg>/LICENSE, vendor/<mod>/LICENSE, packages/<pkg>/LICENSE, etc. →
// the enclosing dependency. Go notices require the exact vendored module path and version.
//
// The offline walk fills missing licenses and compares npm declarations with local evidence.
package licensefile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensetext"
	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	maxFiles        = 50000   // bound the walk (workspace size is capped upstream)
	maxLicenseBytes = 1 << 20 // a LICENSE file is small; cap the read defensively
)

// skipDir names are never worth walking for license files.
var skipDir = map[string]bool{".git": true, ".hg": true, ".svn": true, ".idea": true, ".vscode": true}

// Resolver classifies workspace LICENSE files and fills missing component licenses.
type Resolver struct{}

// New returns a resolver.
func New() *Resolver { return &Resolver{} }

var _ ports.LicenseFileResolver = (*Resolver)(nil)

// Resolve returns the number of previously unlicensed components resolved by this walk.
func (r *Resolver) Resolve(ctx context.Context, wsDir string, comps []sbom.Component) int {
	if strings.TrimSpace(wsDir) == "" {
		return 0
	}
	need := false
	for i := range comps {
		if len(comps[i].Licenses) == 0 || len(comps[i].NPMInstallPaths) != 0 {
			need = true
			break
		}
	}
	if !need {
		return 0
	}

	// Index components for directory matching. A name seen on two components is ambiguous
	// (never guessed). A root-level license file attaches only to FIRST-PARTY components
	// (the project itself) – never to dependencies, which carry their own licenses.
	byName := map[string]int{}
	ambiguous := map[string]bool{}
	root, err := os.OpenRoot(wsDir)
	if err != nil {
		return 0
	}
	defer func() { _ = root.Close() }()
	goModules := goNoticeIndex(root, comps)
	npmDirs := make(map[string]int)
	var firstParty []int
	for i := range comps {
		for _, dir := range comps[i].NPMInstallPaths {
			if prev, ok := npmDirs[dir]; ok && prev != i {
				npmDirs[dir] = -1
			} else {
				npmDirs[dir] = i
			}
		}
		if n := strings.ToLower(strings.TrimSpace(comps[i].Name)); n != "" && allowNameMatch(&comps[i]) {
			if _, ok := byName[n]; ok {
				ambiguous[n] = true
			} else {
				byName[n] = i
			}
		}
		if comps[i].FirstParty {
			firstParty = append(firstParty, i)
		}
	}

	resolved, count := 0, 0
	assigned := map[int]bool{}
	_ = filepath.WalkDir(wsDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if skipDir[d.Name()] {
				return filepath.SkipDir
			}
			if len(npmDirs) != 0 && p != wsDir {
				rel, err := filepath.Rel(wsDir, p)
				if err != nil {
					return nil
				}
				dir := filepath.ToSlash(rel)
				i, ok := npmDirs[dir]
				if !ok && path.Dir(dir) == "packages" {
					i, ok = lookup(byName, ambiguous, path.Base(dir))
					ok = ok && comps[i].Name == path.Base(dir) && slices.Contains(comps[i].NPMInstallPaths, "node_modules/"+comps[i].Name)
				}
				if ok && i >= 0 {
					if count >= maxFiles {
						return filepath.SkipAll
					}
					count++
					c := &comps[i]
					missing := len(c.Licenses) == 0
					if !installedManifest(root, dir+"/package.json", c) {
						npmDirs[dir] = -1
					} else {
						npmDirs[dir] = i
						if missing && len(c.Licenses) > 0 {
							resolved++
						}
					}
				}
			}
			return nil
		}
		// Only regular files: a symlink named LICENSE could redirect the read outside the
		// workspace (e.g. LICENSE -> /etc/passwd). d.Type() comes from the dirent (Lstat),
		// so it identifies the symlink WITHOUT following it – mirrors enry/detector + acquirer.
		if !d.Type().IsRegular() {
			return nil
		}
		if !isLicenseFileName(d.Name()) {
			return nil
		}
		if count >= maxFiles {
			return filepath.SkipAll
		}
		count++

		rel, relErr := filepath.Rel(wsDir, p)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		var targets []int
		i, npm := npmDirs[path.Dir(rel)]
		if npm {
			if i < 0 {
				return nil
			}
			targets = []int{i}
		} else if file, vendor := strings.CutPrefix(rel, "vendor/"); vendor && (goModules != nil || strings.Contains(file, "/") && strings.Contains(strings.SplitN(file, "/", 2)[0], ".")) {
			if i, ok := goModules[path.Dir(file)]; ok && i >= 0 {
				targets = []int{i}
			}
		} else {
			targets = matchComponents(rel, byName, ambiguous, firstParty)
			if len(targets) == 1 && len(comps[targets[0]].NPMInstallPaths) != 0 {
				return nil
			}
		}
		if len(targets) == 0 {
			return nil
		}
		// Skip the read+classify entirely unless a target still needs a license.
		needAny := npm
		for _, i := range targets {
			if len(comps[i].Licenses) == 0 || assigned[i] {
				needAny = true
				break
			}
		}
		if !needAny {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		grants := licensetext.Grants(readCapped(root, rel, info), 0)
		for _, i := range targets {
			c := &comps[i]
			missing := len(c.Licenses) == 0
			if !missing && !assigned[i] && !npm {
				continue
			}
			for _, g := range grants {
				recordGrant(c, rel, g)
			}
			if missing && len(c.Licenses) > 0 {
				assigned[i] = true
				resolved++
			}
		}
		return nil
	})
	return resolved
}

// A directory basename cannot establish ownership for a separate package database or release.
func allowNameMatch(c *sbom.Component) bool {
	kind, _, _ := strings.Cut(c.PURL, "/")
	switch kind {
	case "pkg:golang", "pkg:apk", "pkg:rpm", "pkg:deb":
		return false
	}
	return true
}

// An installed manifest, when present, must confirm the locked package before
// its declaration or its adjacent notices can be attributed to that slot.
func installedManifest(root *os.Root, file string, c *sbom.Component) bool {
	info, err := root.Lstat(file)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	if !info.Mode().IsRegular() {
		return false
	}
	var pkg struct {
		Name, Version string
		License       json.RawMessage
	}
	if json.Unmarshal(readCapped(root, file, info), &pkg) != nil || pkg.Name != c.Name || pkg.Version != c.Version {
		return false
	}
	var value string
	if len(pkg.License) > 0 && json.Unmarshal(pkg.License, &value) == nil {
		c.DeclareLicense(sbom.LicenseSourceManifest, file, value)
	}
	return true
}

func recordGrant(c *sbom.Component, rel string, g licensetext.Grant) {
	c.LicenseEvidence = append(c.LicenseEvidence, sbom.LicenseEvidence{
		Value: g.SPDXID, Source: sbom.LicenseSourceLicenseFile, Path: rel, Confidence: g.Confidence,
		Scope: g.Scope, Expression: g.Expression, StartLine: g.StartLine, EndLine: g.EndLine, Ambiguous: g.Ambiguous,
	})
	if strings.EqualFold(path.Ext(rel), ".docs") {
		return
	}
	id := g.SPDXID
	if g.Expression != "" {
		id = g.Expression
	}
	if !slices.ContainsFunc(c.Licenses, func(l sbom.License) bool { return l.SPDXID == id || l.Name == id }) {
		c.Licenses = append(c.Licenses, sbom.License{SPDXID: id, Name: id})
	}
	if c.LicenseSource == "" {
		c.LicenseSource = sbom.LicenseSourceLicenseFile
	}
	if c.LicenseConfidencePct == 0 {
		c.LicenseConfidencePct = g.Confidence
		if c.LicenseConfidence != "review" {
			c.LicenseConfidence = "declared"
		}
	}
	c.LicenseConfidencePct = min(c.LicenseConfidencePct, g.Confidence)
	if len(c.Licenses) > 1 || g.Ambiguous || g.Scope != "" {
		c.LicenseConfidence = "review"
	}
	c.UnknownReason = ""
}

// matchComponents maps a license file (path relative to the workspace) to component
// indices: a file at the root → the first-party project components; otherwise the
// enclosing dependency by directory name (node_modules/vendor/packages/…), deepest wins.
func matchComponents(rel string, byName map[string]int, ambiguous map[string]bool, firstParty []int) []int {
	rel = filepath.ToSlash(rel)
	dir := strings.Trim(filepath.ToSlash(filepath.Dir(rel)), "/")
	if dir == "" || dir == "." {
		return firstParty // license at the workspace root → the project itself (first-party only)
	}
	segs := strings.Split(dir, "/")
	// node_modules/<pkg> or node_modules/@scope/<pkg>
	for i, s := range segs {
		if s == "node_modules" && i+1 < len(segs) {
			name := segs[i+1]
			if strings.HasPrefix(name, "@") && i+2 < len(segs) {
				name += "/" + segs[i+2]
			}
			if idx, ok := lookup(byName, ambiguous, name); ok {
				return []int{idx}
			}
		}
	}
	// Deepest directory segment that names a component (vendor/<mod>, packages/<pkg>, …).
	for i := len(segs) - 1; i >= 0; i-- {
		if idx, ok := lookup(byName, ambiguous, segs[i]); ok {
			return []int{idx}
		}
	}
	return nil
}

func lookup(byName map[string]int, ambiguous map[string]bool, name string) (int, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || ambiguous[n] {
		return 0, false
	}
	idx, ok := byName[n]
	return idx, ok
}

// isLicenseFileName matches common license-text file names (NOTICE is attribution, not a
// license, so it is intentionally excluded).
func isLicenseFileName(name string) bool {
	base := strings.ToLower(name)
	for _, p := range []string{"license", "licence", "copying", "unlicense"} {
		if base == p || strings.HasPrefix(base, p+".") {
			return true
		}
	}
	return false
}

func readCapped(root *os.Root, rel string, info fs.FileInfo) []byte {
	if info.Size() > maxLicenseBytes {
		return nil
	}
	f, err := fssecurity.OpenWalkFile(root, rel, info)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxLicenseBytes+1))
	if err != nil || len(data) > maxLicenseBytes {
		return nil
	}
	return data
}

// Chain runs multiple license-file resolvers in order (e.g. jarlicense then this
// workspace scanner), summing how many components each resolved. Nil resolvers are skipped.
type Chain struct{ resolvers []ports.LicenseFileResolver }

// NewChain composes resolvers into one ports.LicenseFileResolver.
func NewChain(rs ...ports.LicenseFileResolver) *Chain {
	out := make([]ports.LicenseFileResolver, 0, len(rs))
	for _, r := range rs {
		if r != nil {
			out = append(out, r)
		}
	}
	return &Chain{resolvers: out}
}

var _ ports.LicenseFileResolver = (*Chain)(nil)

func (c *Chain) Resolve(ctx context.Context, wsDir string, comps []sbom.Component) int {
	total := 0
	for _, r := range c.resolvers {
		total += r.Resolve(ctx, wsDir, comps)
	}
	return total
}
