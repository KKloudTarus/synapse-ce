package licensefile

import (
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
	index int    // component that owns the module
	rel   string // workspace-relative path of the notice
	sub   string // folder below the module root, slash separated
	info  fs.FileInfo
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

// nonShippingFolder reports whether a module subfolder holds test data, examples or other
// files the Go tool never builds into the module. Their notices are kept as evidence only.
func nonShippingFolder(sub string) bool {
	for _, segment := range strings.Split(sub, "/") {
		lower := strings.ToLower(segment)
		if strings.HasPrefix(lower, "_") || strings.HasPrefix(lower, ".") {
			return true
		}
		switch lower {
		case "testdata", "example", "examples", "sample", "samples", "demo", "demos":
			return true
		}
	}
	return false
}

// recordGoSubfolderNotices attaches subfolder notices without letting them replace the
// module's main license. A notice for shipped code is recorded as a grant scoped to its
// folder when the module already has a license; otherwise it stays evidence and the module
// stays unknown, because the rest of its files carry no license. Notices in test data and
// example folders are always evidence only.
func recordGoSubfolderNotices(root *os.Root, comps []sbom.Component, notices []goSubfolderNotice) {
	slices.SortFunc(notices, func(a, b goSubfolderNotice) int { return strings.Compare(a.rel, b.rel) })
	hadLicense := make(map[int]bool, len(notices))
	for _, n := range notices {
		if _, seen := hadLicense[n.index]; !seen {
			hadLicense[n.index] = len(comps[n.index].Licenses) > 0
		}
	}
	for _, n := range notices {
		c := &comps[n.index]
		grants := licensetext.Grants(readCapped(root, n.rel, n.info), 0)
		for _, g := range grants {
			g.Scope = n.sub
			if nonShippingFolder(n.sub) || !hadLicense[n.index] {
				c.LicenseEvidence = append(c.LicenseEvidence, sbom.LicenseEvidence{
					Value: g.SPDXID, Source: sbom.LicenseSourceLicenseFile, Path: n.rel, Confidence: g.Confidence,
					Scope: g.Scope, Expression: g.Expression, StartLine: g.StartLine, EndLine: g.EndLine, Ambiguous: g.Ambiguous,
				})
				continue
			}
			g.Record(c, n.rel)
		}
		if len(grants) > 0 && !hadLicense[n.index] && !nonShippingFolder(n.sub) && len(c.Licenses) == 0 {
			c.UnknownReason = sbom.ReasonLicenseOnlyInSubfolder
		}
	}
}
