package licensefile

import (
	"cmp"
	"context"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensetext"
)

// goSubfolderNotice is a license file below a vendored module's root. It covers only that
// subfolder, so it is recorded after the walk, once the module's root notice is known.
type goSubfolderNotice struct {
	index    int    // component that owns the module
	rel      string // workspace-relative path of the notice
	sub      string // folder below the module root, slash separated
	info     fs.FileInfo
	packages []string // sorted import paths of the module that the build needs, when modules.txt lists them
}

// shipped reports whether the notice covers code of the shipped module. A folder with a non-shipping name
// counts as shipped when the build needs a package in it or below it.
func (n goSubfolderNotice) shipped() bool {
	folder := strings.TrimSuffix(strings.TrimPrefix(path.Dir(n.rel), "vendor/"), "/"+n.sub)
	for _, segment := range strings.Split(n.sub, "/") {
		folder += "/" + segment
		if nonShippingName(segment) && !holdsPackage(n.packages, folder) {
			return false
		}
	}
	return true
}

// holdsPackage reports whether a sorted list of import paths names folder or a package below it.
func holdsPackage(packages []string, folder string) bool {
	if _, found := slices.BinarySearch(packages, folder); found {
		return true
	}
	i, _ := slices.BinarySearch(packages, folder+"/")
	return i < len(packages) && strings.HasPrefix(packages[i], folder+"/")
}

// goNoticeOwner returns the module that owns a vendored path and the folder below its root.
// The longest listed module path wins, so a nested module keeps its own notices. A path whose
// owner is unknown or ambiguous is not attributed.
func goNoticeOwner(modules map[string]int, dir string) (index int, sub string, ok bool) {
	for candidate := dir; candidate != "." && candidate != ""; candidate = path.Dir(candidate) {
		i, found := modules[candidate]
		if !found {
			continue
		}
		if i < 0 {
			return 0, "", false
		}
		rest := strings.TrimPrefix(strings.TrimPrefix(dir, candidate), "/")
		return i, rest, true
	}
	return 0, "", false
}

// nonShippingName reports whether a folder name stands for tests, test data, fixtures, examples or files
// the Go tool ignores, which are usually not part of the shipped module. Their notices are kept as
// evidence only. Names of common shipped packages, such as testing or spec, are not on the list.
func nonShippingName(folder string) bool {
	lower := strings.ToLower(folder)
	if strings.HasPrefix(lower, "_") || strings.HasPrefix(lower, ".") {
		return true
	}
	switch lower {
	case "test", "tests", "testdata", "fixture", "fixtures", "example", "examples", "sample", "samples", "demo", "demos":
		return true
	}
	return false
}

// unrecognizedLicense stands for a notice whose text matched no known license or was not read.
const unrecognizedLicense = "LicenseRef-unrecognized"

// sourceExt are the extensions of source and template files, such as license.go or LICENSE.tmpl.
var sourceExt = map[string]bool{
	".go": true, ".s": true, ".c": true, ".h": true, ".cc": true, ".cpp": true, ".hpp": true, ".rs": true,
	".java": true, ".kt": true, ".scala": true, ".cs": true, ".swift": true, ".js": true, ".jsx": true,
	".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".vue": true, ".css": true, ".scss": true,
	".py": true, ".rb": true, ".php": true, ".pl": true, ".lua": true, ".sh": true, ".ps1": true,
	".sql": true, ".proto": true, ".tmpl": true, ".tpl": true, ".gotmpl": true, ".j2": true,
}

// unclassifiedNotice decides what to do with a file that yielded no license. listed is false only for a
// source or template file whose text was read; an unread file may hold any license, so it is always
// listed. code is false for a documentation or third-party aggregate notice, which does not license the
// package's code.
func unclassifiedNotice(rel string, read bool) (listed, code bool) {
	_, _, code = licensetext.NoticeName(rel)
	return !read || !sourceExt[strings.ToLower(path.Ext(rel))], code
}

// noticeRank orders the reads, so a byte limit drops the least likely licenses first: files that cover a
// whole package, such as LICENSE or COPYING, then notices for a named part, then tests, test data and examples.
func noticeRank(n goSubfolderNotice) int {
	if !n.shipped() {
		return 2
	}
	if _, part, code := licensetext.NoticeName(n.rel); part != "" || !code {
		return 1
	}
	return 0
}

// markLicenseGap keeps a module out of license coverage: one of its notices is not accounted for.
func markLicenseGap(c *sbom.Component) {
	c.UnknownReason = sbom.ReasonLicenseFileUnrecognized
	if len(c.Licenses) > 0 {
		c.LicenseConfidence = "review"
	}
}

// classifyNotice returns nil as soon as ctx ends. One scan cannot be interrupted, so an abandoned
// scan of at most maxLicenseBytes finishes in the background.
func classifyNotice(ctx context.Context, data []byte) []licensetext.Grant {
	done := make(chan []licensetext.Grant, 1)
	go func() { done <- licensetext.Grants(data, 0) }()
	select {
	case grants := <-done:
		return grants
	case <-ctx.Done():
		return nil
	}
}

// recordGoSubfolderNotices attaches subfolder notices without letting them replace the
// module's main license. A notice for shipped code is recorded as a grant scoped to its
// folder when the module already has a license; otherwise it stays evidence and the module
// stays unknown, because the rest of its files carry no license. A notice that repeats a
// license the module already has is evidence only. Notices in test, test data, fixture and example
// folders are evidence only, unless the build needs a package there. At most budget bytes are read, in the order of noticeRank; a notice that is
// not read or not recognized is listed as such and keeps its module out of license coverage.
func recordGoSubfolderNotices(ctx context.Context, root *os.Root, comps []sbom.Component, notices []goSubfolderNotice, budget int64) {
	slices.SortFunc(notices, func(a, b goSubfolderNotice) int {
		return cmp.Or(noticeRank(a)-noticeRank(b), strings.Compare(a.rel, b.rel))
	})
	hadLicense := make(map[int]bool, len(notices))
	for _, n := range notices {
		if _, seen := hadLicense[n.index]; !seen {
			hadLicense[n.index] = len(comps[n.index].Licenses) > 0
		}
	}
	gaps := map[int]bool{}
	for _, n := range notices {
		c := &comps[n.index]
		shipped := n.shipped()
		var grants []licensetext.Grant
		read := false
		if size := n.info.Size(); ctx.Err() == nil && size <= maxLicenseBytes && size <= budget {
			budget -= size
			data := readCapped(root, n.rel, n.info)
			grants = classifyNotice(ctx, data)
			read = data != nil && ctx.Err() == nil
		}
		if len(grants) == 0 {
			listed, code := unclassifiedNotice(n.rel, read)
			if !listed {
				continue
			}
			c.LicenseEvidence = append(c.LicenseEvidence, sbom.LicenseEvidence{
				Value: unrecognizedLicense, Source: sbom.LicenseSourceLicenseFile, Path: n.rel, Scope: n.sub,
			})
			if shipped && code {
				gaps[n.index] = true
				if hadLicense[n.index] && !hasLicense(c, unrecognizedLicense) {
					c.Licenses = append(c.Licenses, sbom.License{SPDXID: unrecognizedLicense, Name: unrecognizedLicense})
				}
			}
			continue
		}
		for _, g := range grants {
			g.Scope = n.sub
			id := g.SPDXID
			if g.Expression != "" {
				id = g.Expression
			}
			if !shipped || !hadLicense[n.index] || hasLicense(c, id) {
				c.LicenseEvidence = append(c.LicenseEvidence, sbom.LicenseEvidence{
					Value: g.SPDXID, Source: sbom.LicenseSourceLicenseFile, Path: n.rel, Confidence: g.Confidence,
					Scope: g.Scope, Expression: g.Expression, StartLine: g.StartLine, EndLine: g.EndLine, Ambiguous: g.Ambiguous,
				})
				continue
			}
			g.Record(c, n.rel)
		}
		if !hadLicense[n.index] && shipped && c.UnknownReason != sbom.ReasonLicenseFileUnrecognized {
			c.UnknownReason = sbom.ReasonLicenseOnlyInSubfolder
		}
	}
	for i := range gaps {
		markLicenseGap(&comps[i])
	}
}

func hasLicense(c *sbom.Component, id string) bool {
	return slices.ContainsFunc(c.Licenses, func(l sbom.License) bool { return l.SPDXID == id || l.Name == id })
}
